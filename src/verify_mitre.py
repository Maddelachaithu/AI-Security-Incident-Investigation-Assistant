"""Offline verification for Phase 9 evidence-based MITRE mapping."""

from config import settings
from detection.detector import SecurityDetector
from investigation.correlation import IncidentCorrelator
from investigation.risk import IncidentRiskAssessor
from logs.parser import LogParser
from mitre.mapper import MitreMapper


def main() -> int:
    """Build incidents, calculate risk, and display their deterministic mappings."""
    events = LogParser().parse_directory(settings.logs_directory)
    alerts = SecurityDetector().detect(events)
    incidents = IncidentCorrelator().correlate(alerts, events)
    IncidentRiskAssessor().assess(incidents, alerts)
    mapped_incidents = MitreMapper(settings.mitre_techniques_file).map_incidents(incidents, events)
    for incident in mapped_incidents:
        print(f"\n[{incident.incident_id}] {incident.title}")
        if not incident.mitre_techniques:
            print("No curated MITRE technique mapping is supported by this incident's available evidence.")
        for match in incident.mitre_techniques:
            print(f"- {match.technique_id} | {match.technique_name} | confidence={match.confidence}%")
            print(f"  Evidence: {', '.join(match.evidence_event_ids)}")
            print(f"  Reason: {match.match_reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
