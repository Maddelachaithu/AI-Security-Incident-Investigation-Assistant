"""Command-line verification for Phase 6 incident risk assessment."""

from config import settings
from detection.detector import SecurityDetector
from investigation.correlation import IncidentCorrelator
from investigation.risk import IncidentRiskAssessor
from logs.parser import LogParser


def main() -> int:
    """Build incidents and print their explainable risk assessments."""
    parse_report = LogParser().parse_with_report(settings.logs_directory)
    if parse_report.errors:
        print(f"Cannot verify risk: {len(parse_report.errors)} parsing errors found.")
        return 1

    alerts = SecurityDetector().detect(parse_report.events)
    incidents = IncidentCorrelator().correlate(alerts, parse_report.events)
    assessments = IncidentRiskAssessor().assess(incidents, alerts)
    assessment_by_incident = {assessment.incident_id: assessment for assessment in assessments}
    for incident in incidents:
        assessment = assessment_by_incident[incident.incident_id]
        print(f"\n[{incident.incident_id}] {incident.title}")
        print(f"Risk score: {assessment.risk_score} | Risk level: {assessment.risk_level.upper()}")
        print(f"Confidence: {assessment.confidence}% | Priority: {assessment.recommended_priority}")
        print("Contributing factors:")
        for factor in assessment.contributing_factors:
            print(f"- {factor}")
        print(f"Explanation: {assessment.explanation}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
