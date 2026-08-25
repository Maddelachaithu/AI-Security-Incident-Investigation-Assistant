"""Command-line verification for Phase 5 incident correlation."""

from config import settings
from detection.detector import SecurityDetector
from investigation.correlation import IncidentCorrelator
from logs.parser import LogParser


def main() -> int:
    """Build and print correlated investigation incidents from the safe dataset."""
    parse_report = LogParser().parse_with_report(settings.logs_directory)
    if parse_report.errors:
        print(f"Cannot verify incidents: {len(parse_report.errors)} parsing errors found.")
        return 1

    alerts = SecurityDetector().detect(parse_report.events)
    incidents = IncidentCorrelator().correlate(alerts, parse_report.events)
    print(f"Total events: {len(parse_report.events)}")
    print(f"Total alerts: {len(alerts)}")
    print(f"Total correlated incidents: {len(incidents)}")
    for incident in incidents:
        print(f"\n[{incident.incident_id}] {incident.title}")
        print(f"Severity: {incident.severity.upper()} | Confidence: {incident.confidence:.0%}")
        print(f"First seen: {incident.first_seen.isoformat()} | Last seen: {incident.last_seen.isoformat()}")
        print(f"Alert IDs: {', '.join(incident.alert_ids)}")
        print(f"Event IDs: {', '.join(incident.event_ids)}")
        print(f"Affected hosts: {', '.join(incident.affected_hosts) or 'None'}")
        print(f"Source IPs: {', '.join(incident.source_ips) or 'None'}")
        print("Timeline:")
        for entry in incident.timeline:
            print(f"- {entry.timestamp.isoformat()} | {entry.event_id} | {entry.description}")
        print("Evidence:")
        for item in incident.evidence:
            print(f"- {item}")
        print(f"Summary: {incident.summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
