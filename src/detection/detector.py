"""Explainable, rule-based detection over normalized security events.

The detector only reports patterns already present in its input. It performs no
network activity and takes no response action.
"""

from collections import defaultdict
from datetime import timedelta
from typing import Callable, Iterable

from models.alert import DetectionAlert
from models.security_event import NormalizedSecurityEvent


SSH_FAILURE_THRESHOLD = 4
SSH_FAILURE_WINDOW = timedelta(minutes=5)
SSH_SUCCESS_WINDOW = timedelta(minutes=10)
PRIVILEGED_ACTIVITY_WINDOW = timedelta(minutes=15)
ACCOUNT_CREATION_WINDOW = timedelta(minutes=15)
PORT_SCAN_THRESHOLD = 5
PORT_SCAN_WINDOW = timedelta(minutes=2)


class SecurityDetector:
    """Run deterministic detection rules and return de-duplicated alerts."""

    def detect(self, events: Iterable[NormalizedSecurityEvent]) -> list[DetectionAlert]:
        """Run every detection rule against timestamp-sorted normalized events."""
        ordered_events = sorted(events, key=lambda event: event.timestamp)
        rules: tuple[Callable[[list[NormalizedSecurityEvent]], list[DetectionAlert]], ...] = (
            self._detect_ssh_brute_force,
            self._detect_privileged_activity,
            self._detect_suspicious_powershell,
            self._detect_suspicious_account_creation,
            self._detect_network_reconnaissance,
            self._detect_unusual_outbound_connections,
        )
        alerts = [alert for rule in rules for alert in rule(ordered_events)]
        return self._deduplicate(alerts)

    @staticmethod
    def _deduplicate(alerts: list[DetectionAlert]) -> list[DetectionAlert]:
        """Remove exact duplicate rule/event combinations while retaining order."""
        seen: set[tuple[str, tuple[str, ...]]] = set()
        unique_alerts: list[DetectionAlert] = []
        for alert in alerts:
            key = (alert.rule_id, tuple(alert.event_ids))
            if key not in seen:
                seen.add(key)
                unique_alerts.append(alert)
        return unique_alerts

    @staticmethod
    def _alert_id(rule_id: str, events: list[NormalizedSecurityEvent]) -> str:
        """Create a deterministic alert ID from its rule and first evidence event."""
        return f"{rule_id}-{events[0].event_id.replace(':', '-') }"

    def _detect_ssh_brute_force(self, events: list[NormalizedSecurityEvent]) -> list[DetectionAlert]:
        failures_by_source: dict[tuple[str | None, str | None], list[NormalizedSecurityEvent]] = defaultdict(list)
        for event in events:
            if event.log_source == "ssh_auth.log" and event.event_type == "login" and event.raw_event.get("outcome") == "failure":
                failures_by_source[(event.source_ip, event.hostname)].append(event)

        alerts: list[DetectionAlert] = []
        for (source_ip, hostname), failures in failures_by_source.items():
            window_failures = failures[:SSH_FAILURE_THRESHOLD]
            if len(window_failures) < SSH_FAILURE_THRESHOLD or window_failures[-1].timestamp - window_failures[0].timestamp > SSH_FAILURE_WINDOW:
                continue

            first_failure = window_failures[0]
            successes = [
                event for event in events
                if event.log_source == "ssh_auth.log"
                and event.event_type == "login"
                and event.raw_event.get("outcome") == "success"
                and event.source_ip == source_ip
                and event.hostname == hostname
                and first_failure.timestamp <= event.timestamp <= first_failure.timestamp + SSH_SUCCESS_WINDOW
            ]
            supporting_events = window_failures + successes[:1]
            success_followed = bool(successes)
            alerts.append(DetectionAlert(
                alert_id=self._alert_id("DET-SSH-001", supporting_events),
                rule_id="DET-SSH-001",
                title="Possible SSH Brute Force Followed by Login" if success_followed else "Possible SSH Brute Force",
                severity="high" if success_followed else "medium",
                confidence=0.95 if success_followed else 0.75,
                event_ids=[event.event_id for event in supporting_events],
                source_ip=source_ip,
                hostname=hostname,
                username=successes[0].username if success_followed else None,
                description=(
                    f"{len(window_failures)} failed SSH logins from the same source occurred within "
                    f"{int(SSH_FAILURE_WINDOW.total_seconds() // 60)} minutes"
                    + (", followed by a successful login." if success_followed else ".")
                ),
                evidence=[event.message or event.event_type for event in supporting_events],
                detected_at=supporting_events[-1].timestamp,
            ))
        return alerts

    def _detect_privileged_activity(self, events: list[NormalizedSecurityEvent]) -> list[DetectionAlert]:
        privileged_by_context: dict[tuple[str | None, str | None], list[NormalizedSecurityEvent]] = defaultdict(list)
        for event in events:
            if event.event_type == "privileged_command":
                privileged_by_context[(event.source_ip, event.hostname)].append(event)

        alerts: list[DetectionAlert] = []
        for (source_ip, hostname), privileged_events in privileged_by_context.items():
            first_privileged = privileged_events[0]
            suspicious_authentication = [
                event for event in events
                if event.timestamp <= first_privileged.timestamp
                and first_privileged.timestamp - event.timestamp <= PRIVILEGED_ACTIVITY_WINDOW
                and event.source_ip == source_ip
                and event.hostname == hostname
                and event.log_source == "ssh_auth.log"
                and event.event_type == "login"
                and event.raw_event.get("outcome") in {"failure", "success"}
            ]
            failures = [event for event in suspicious_authentication if event.raw_event.get("outcome") == "failure"]
            successes = [event for event in suspicious_authentication if event.raw_event.get("outcome") == "success"]
            if len(failures) < SSH_FAILURE_THRESHOLD or not successes:
                continue
            evidence_events = failures + successes[:1] + privileged_events
            alerts.append(DetectionAlert(
                alert_id=self._alert_id("DET-PRIV-001", evidence_events),
                rule_id="DET-PRIV-001",
                title="Privileged Activity After Suspicious SSH Authentication",
                severity="high",
                confidence=0.90,
                event_ids=[event.event_id for event in evidence_events],
                source_ip=source_ip,
                hostname=hostname,
                username=first_privileged.username,
                description="One or more privileged commands were logged after repeated failed SSH logins and a successful login from the same source.",
                evidence=[event.message or event.event_type for event in evidence_events],
                detected_at=privileged_events[-1].timestamp,
            ))
        return alerts

    def _detect_suspicious_powershell(self, events: list[NormalizedSecurityEvent]) -> list[DetectionAlert]:
        keywords = ("-encodedcommand", "download", "invoke-webrequest", "unusual command")
        alerts: list[DetectionAlert] = []
        for event in events:
            message = (event.message or "").lower()
            if event.event_type != "powershell_execution" or not any(keyword in message for keyword in keywords):
                continue
            alerts.append(DetectionAlert(
                alert_id=self._alert_id("DET-PS-001", [event]),
                rule_id="DET-PS-001",
                title="Suspicious PowerShell Execution",
                severity="high",
                confidence=0.90,
                event_ids=[event.event_id],
                source_ip=event.source_ip,
                hostname=event.hostname,
                username=event.username,
                description="The event explicitly records PowerShell execution with a suspicious command indicator. The command was not executed by this application.",
                evidence=[event.message or event.event_type],
                detected_at=event.timestamp,
            ))
        return alerts

    def _detect_suspicious_account_creation(self, events: list[NormalizedSecurityEvent]) -> list[DetectionAlert]:
        alerts: list[DetectionAlert] = []
        for account_event in events:
            if account_event.event_type != "user_creation":
                continue
            preceding_powershell = [
                event for event in events
                if event.event_type == "powershell_execution"
                and event.hostname == account_event.hostname
                and event.source_ip == account_event.source_ip
                and event.timestamp <= account_event.timestamp
                and account_event.timestamp - event.timestamp <= ACCOUNT_CREATION_WINDOW
                and "-encodedcommand" in (event.message or "").lower()
            ]
            evidence_events = preceding_powershell[-1:] + [account_event]
            correlated = bool(preceding_powershell)
            alerts.append(DetectionAlert(
                alert_id=self._alert_id("DET-ACCOUNT-001", evidence_events),
                rule_id="DET-ACCOUNT-001",
                title="Account Created After Suspicious PowerShell Activity" if correlated else "New Account Created",
                severity="high" if correlated else "medium",
                confidence=0.90 if correlated else 0.60,
                event_ids=[event.event_id for event in evidence_events],
                source_ip=account_event.source_ip,
                hostname=account_event.hostname,
                username=account_event.username,
                description=(
                    "A new account was created shortly after a suspicious PowerShell event on the same host and source."
                    if correlated else "A new account creation event was observed without correlated suspicious activity."
                ),
                evidence=[event.message or event.event_type for event in evidence_events],
                detected_at=account_event.timestamp,
            ))
        return alerts

    def _detect_network_reconnaissance(self, events: list[NormalizedSecurityEvent]) -> list[DetectionAlert]:
        candidates: dict[tuple[str | None, str | None], list[NormalizedSecurityEvent]] = defaultdict(list)
        for event in events:
            if event.event_type == "connection_attempt" and event.source_ip and event.destination_ip:
                candidates[(event.source_ip, event.destination_ip)].append(event)

        alerts: list[DetectionAlert] = []
        for (source_ip, destination_ip), attempts in candidates.items():
            ports = {event.destination_port for event in attempts if event.destination_port is not None}
            if len(ports) < PORT_SCAN_THRESHOLD or attempts[-1].timestamp - attempts[0].timestamp > PORT_SCAN_WINDOW:
                continue
            alerts.append(DetectionAlert(
                alert_id=self._alert_id("DET-NET-RECON-001", attempts),
                rule_id="DET-NET-RECON-001",
                title="Port-Scanning-Like Network Reconnaissance",
                severity="high",
                confidence=0.90,
                event_ids=[event.event_id for event in attempts],
                source_ip=source_ip,
                destination_ip=destination_ip,
                hostname=attempts[0].hostname,
                description=f"One source contacted {len(ports)} distinct destination ports within {int(PORT_SCAN_WINDOW.total_seconds() // 60)} minutes.",
                evidence=[event.message or event.event_type for event in attempts],
                detected_at=attempts[-1].timestamp,
            ))
        return alerts

    def _detect_unusual_outbound_connections(self, events: list[NormalizedSecurityEvent]) -> list[DetectionAlert]:
        connections_by_destination: dict[tuple[str | None, str | None, str | None, int | None], list[NormalizedSecurityEvent]] = defaultdict(list)
        for event in events:
            if event.event_type == "outbound_connection" and event.raw_event.get("outcome") == "suspicious":
                connections_by_destination[(event.source_ip, event.destination_ip, event.hostname, event.destination_port)].append(event)

        alerts: list[DetectionAlert] = []
        for (source_ip, destination_ip, hostname, _), connection_events in connections_by_destination.items():
            alerts.append(DetectionAlert(
                alert_id=self._alert_id("DET-NET-OUTBOUND-001", connection_events),
                rule_id="DET-NET-OUTBOUND-001",
                title="Unusual Outbound Connection",
                severity="medium",
                confidence=0.90 if len(connection_events) > 1 else 0.80,
                event_ids=[event.event_id for event in connection_events],
                source_ip=source_ip,
                destination_ip=destination_ip,
                hostname=hostname,
                description="The log explicitly labels this as a simulated suspicious outbound connection. This rule does not claim the destination is malicious.",
                evidence=[event.message or event.event_type for event in connection_events],
                detected_at=connection_events[-1].timestamp,
            ))
        return alerts
