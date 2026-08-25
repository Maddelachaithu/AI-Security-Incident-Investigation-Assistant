"""Deterministic MITRE ATT&CK mapping from observed incident events only."""

import json
from collections import defaultdict
from pathlib import Path
from typing import Iterable

from investigation.models import SecurityIncident
from mitre.models import CuratedTechnique, MitreTechniqueMatch
from models.security_event import NormalizedSecurityEvent


class MitreMapper:
    """Map only strong, pre-defined evidence patterns to curated technique IDs."""

    def __init__(self, technique_file: Path) -> None:
        self.techniques = self._load_techniques(technique_file)

    @staticmethod
    def _load_techniques(technique_file: Path) -> dict[str, CuratedTechnique]:
        """Load the project's small curated technique subset."""
        try:
            payload = json.loads(technique_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ValueError(f"Unable to load curated MITRE mapping data: {technique_file}") from error
        return {item["technique_id"]: CuratedTechnique.model_validate(item) for item in payload.get("techniques", [])}

    def map_incident(
        self,
        incident: SecurityIncident,
        events: Iterable[NormalizedSecurityEvent],
    ) -> list[MitreTechniqueMatch]:
        """Return only technique matches supported by events referenced by an incident."""
        event_by_id = {event.event_id: event for event in events}
        incident_events = [event_by_id[event_id] for event_id in incident.event_ids if event_id in event_by_id]
        matches = (
            self._map_brute_force(incident_events)
            + self._map_valid_accounts(incident_events)
            + self._map_powershell(incident_events)
            + self._map_create_account(incident_events)
            + self._map_network_service_discovery(incident_events)
        )
        return sorted(matches, key=lambda match: match.technique_id)

    def map_incidents(
        self,
        incidents: Iterable[SecurityIncident],
        events: Iterable[NormalizedSecurityEvent],
    ) -> list[SecurityIncident]:
        """Return incident copies enriched with their potential MITRE mappings."""
        event_list = list(events)
        return [incident.model_copy(update={"mitre_techniques": self.map_incident(incident, event_list)}) for incident in incidents]

    def _match(
        self,
        technique_id: str,
        confidence: int,
        evidence: list[NormalizedSecurityEvent],
        reason: str,
    ) -> MitreTechniqueMatch:
        technique = self.techniques[technique_id]
        return MitreTechniqueMatch(
            technique_id=technique.technique_id,
            technique_name=technique.technique_name,
            confidence=confidence,
            evidence_event_ids=[event.event_id for event in evidence],
            explanation=f"Observed events are consistent with potential {technique.technique_name}; this is not a confirmation of adversary activity.",
            match_reason=reason,
        )

    def _map_brute_force(self, events: list[NormalizedSecurityEvent]) -> list[MitreTechniqueMatch]:
        failures: dict[tuple[str | None, str | None], list[NormalizedSecurityEvent]] = defaultdict(list)
        for event in events:
            if event.log_source == "ssh_auth.log" and event.event_type == "login" and event.raw_event.get("outcome") == "failure":
                failures[(event.source_ip, event.hostname)].append(event)
        for group in failures.values():
            if len(group) >= 4:
                return [self._match(
                    "T1110", 90, group,
                    "Four or more failed SSH authentication events were observed from the same source and host.",
                )]
        return []

    def _map_valid_accounts(self, events: list[NormalizedSecurityEvent]) -> list[MitreTechniqueMatch]:
        failed_contexts = {
            (event.source_ip, event.hostname)
            for event in events
            if event.log_source == "ssh_auth.log" and event.event_type == "login" and event.raw_event.get("outcome") == "failure"
        }
        successes = [
            event for event in events
            if event.log_source == "ssh_auth.log" and event.event_type == "login"
            and event.raw_event.get("outcome") == "success" and (event.source_ip, event.hostname) in failed_contexts
        ]
        if successes:
            supporting_failures = [
                event for event in events
                if event.log_source == "ssh_auth.log" and event.event_type == "login"
                and event.raw_event.get("outcome") == "failure"
                and (event.source_ip, event.hostname) == (successes[0].source_ip, successes[0].hostname)
            ]
            return [self._match(
                "T1078", 65, supporting_failures + successes[:1],
                "A successful SSH login followed repeated failures from the same source; credential compromise is not established by these logs.",
            )]
        return []

    def _map_powershell(self, events: list[NormalizedSecurityEvent]) -> list[MitreTechniqueMatch]:
        evidence = [
            event for event in events
            if event.event_type == "powershell_execution" and "-encodedcommand" in (event.message or "").lower()
        ]
        return [self._match("T1059.001", 95, evidence, "The event explicitly records PowerShell with an encoded-command marker.")] if evidence else []

    def _map_create_account(self, events: list[NormalizedSecurityEvent]) -> list[MitreTechniqueMatch]:
        evidence = [event for event in events if event.event_type == "user_creation"]
        return [self._match("T1136", 90, evidence, "The event explicitly records creation of a new local user account.")] if evidence else []

    def _map_network_service_discovery(self, events: list[NormalizedSecurityEvent]) -> list[MitreTechniqueMatch]:
        attempts: dict[tuple[str | None, str | None], list[NormalizedSecurityEvent]] = defaultdict(list)
        for event in events:
            if event.event_type == "connection_attempt":
                attempts[(event.source_ip, event.destination_ip)].append(event)
        for group in attempts.values():
            ports = {event.destination_port for event in group if event.destination_port is not None}
            if len(ports) >= 5:
                return [self._match(
                    "T1046", 90, group,
                    "One source contacted multiple distinct destination ports on one target in a short observed sequence.",
                )]
        return []
