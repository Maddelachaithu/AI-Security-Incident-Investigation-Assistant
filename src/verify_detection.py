"""Command-line verification for the Phase 4 detection engine."""

from config import settings
from detection.detector import SecurityDetector
from logs.parser import LogParser


def main() -> int:
    """Parse the simulated dataset and print every generated alert."""
    parse_report = LogParser().parse_with_report(settings.logs_directory)
    if parse_report.errors:
        print(f"Cannot verify detection: {len(parse_report.errors)} parsing errors found.")
        return 1

    alerts = SecurityDetector().detect(parse_report.events)
    print(f"Normalized events: {len(parse_report.events)}")
    print(f"Total alerts: {len(alerts)}")
    for alert in alerts:
        print(f"\n[{alert.alert_id}] {alert.rule_id} — {alert.title}")
        print(f"Severity: {alert.severity.upper()} | Confidence: {alert.confidence:.0%}")
        print(f"Event IDs: {', '.join(alert.event_ids)}")
        print("Evidence:")
        for item in alert.evidence:
            print(f"- {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
