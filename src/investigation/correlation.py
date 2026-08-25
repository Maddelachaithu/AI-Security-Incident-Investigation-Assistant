"""Deterministic alert correlation into evidence-backed investigation incidents."""

from datetime import timedelta
from typing import Iterable

from detection.detector import PRIVILEGED_ACTIVITY_WINDOW
from investigation.models import SecurityIncident
from investigation.timeline import build_timeline
from models.alert import DetectionAlert
from models.security_event import NormalizedSecurityEvent


CORRELATION_WINDOW: timedelta = PRIVILEGED_ACTIVITY_WINDOW
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class IncidentCorrelator:
    """Group alerts only when they have strong, explainable relationships."""

    def correlate(
        self,
        alerts: Iterable[DetectionAlert],
        events: Iterable[NormalizedSecurityEvent],
    ) -> list[SecurityIncident]:
        """Create incidents from related alerts and the events they reference."""
        ordered_alerts = sorted(alerts, key=lambda alert: (alert.detected_at, alert.alert_id))
        event_by_id = {event.event_id: event for event in events}
        clusters = self._build_clusters(ordered_alerts)

        incidents = [self._build_incident(index, cluster, event_by_id) for index, cluster in enumerate(clusters, start=1)]
        return sorted(incidents, key=lambda incident: (incident.first_seen, incident.incident_id))

    def _build_clusters(self, alerts: list[DetectionAlert]) -> list[list[DetectionAlert]]:
        """Create alert clusters using shared evidence or two matching context fields."""
        clusters: list[list[DetectionAlert]] = []
        for alert in alerts:
            related_clusters = [cluster for cluster in clusters if any(self._alerts_are_related(alert, member) for member in cluster)]
            if not related_clusters:
                clusters.append([alert])
                continue

            merged_cluster = [alert]
            for cluster in related_clusters:
                merged_cluster.extend(cluster)
                clusters.remove(cluster)
            clusters.append(sorted(merged_cluster, key=lambda item: (item.detected_at, item.alert_id)))
        return clusters

    @staticmethod
    def _alerts_are_related(left: DetectionAlert, right: DetectionAlert) -> bool:
        """Return true only for evidence overlap or strong context overlap in time."""
        if set(left.event_ids) & set(right.event_ids):
            return True

        if abs(left.detected_at - right.detected_at) > CORRELATION_WINDOW:
            return False

        same_source_and_host = bool(
            left.source_ip and left.source_ip == right.source_ip and left.hostname and left.hostname == right.hostname
        )
        same_source_and_destination = bool(
            left.source_ip and left.source_ip == right.source_ip
            and left.destination_ip and left.destination_ip == right.destination_ip
        )
        same_user_and_host = bool(
            left.username and left.username == right.username and left.hostname and left.hostname == right.hostname
        )
        return same_source_and_host or same_source_and_destination or same_user_and_host

    def _build_incident(
        self,
        index: int,
        alerts: list[DetectionAlert],
        event_by_id: dict[str, NormalizedSecurityEvent],
    ) -> SecurityIncident:
        event_ids = self._unique(item for alert in alerts for item in alert.event_ids)
        incident_events = [event_by_id[event_id] for event_id in event_ids if event_id in event_by_id]
        timeline = build_timeline(incident_events)
        if not timeline:
            raise ValueError("An incident cannot be created without referenced events")

        severity = max((alert.severity for alert in alerts), key=lambda value: SEVERITY_ORDER[value])
        source_ips = self._unique(alert.source_ip for alert in alerts if alert.source_ip)
        destination_ips = self._unique(alert.destination_ip for alert in alerts if alert.destination_ip)
        hosts = self._unique(alert.hostname for alert in alerts if alert.hostname)
        usernames = self._unique(alert.username for alert in alerts if alert.username)
        return SecurityIncident(
            incident_id=f"INC-{index:04d}",
            title=self._title_for(alerts),
            severity=severity,
            confidence=max(alert.confidence for alert in alerts),
            first_seen=timeline[0].timestamp,
            last_seen=timeline[-1].timestamp,
            alert_ids=[alert.alert_id for alert in alerts],
            event_ids=[entry.event_id for entry in timeline],
            source_ips=source_ips,
            destination_ips=destination_ips,
            affected_hosts=hosts,
            usernames=usernames,
            summary=self._summary_for(alerts),
            evidence=[f"{entry.event_id}: {entry.description}" for entry in timeline],
            timeline=timeline,
        )

    @staticmethod
    def _unique(values: Iterable[str]) -> list[str]:
        """Return values in their observed order with duplicates removed."""
        return list(dict.fromkeys(values))

    @staticmethod
    def _title_for(alerts: list[DetectionAlert]) -> str:
        rule_ids = {alert.rule_id for alert in alerts}
        if {"DET-SSH-001", "DET-PRIV-001"} <= rule_ids:
            return "Suspicious SSH Authentication and Privileged Activity"
        if {"DET-PS-001", "DET-ACCOUNT-001"} <= rule_ids:
            return "Suspicious PowerShell Activity and Account Creation"
        if "DET-NET-RECON-001" in rule_ids:
            return "Network Reconnaissance Activity"
        return "Unusual Outbound Connection"

    @staticmethod
    def _summary_for(alerts: list[DetectionAlert]) -> str:
        rule_ids = {alert.rule_id for alert in alerts}
        if {"DET-SSH-001", "DET-PRIV-001"} <= rule_ids:
            return "Multiple failed SSH authentication attempts from the same source were followed by a successful login and subsequent privileged activity."
        if {"DET-PS-001", "DET-ACCOUNT-001"} <= rule_ids:
            return "A suspicious PowerShell event was followed by creation of a new account on the same host and source."
        if "DET-NET-RECON-001" in rule_ids:
            return "Multiple destination ports were contacted by one source within a short interval, which is consistent with network reconnaissance activity."
        return "The log explicitly records a simulated suspicious outbound connection; no causal link to other activity is asserted."
