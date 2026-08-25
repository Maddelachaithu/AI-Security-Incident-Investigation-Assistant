"""Offline-safe verification for the Phase 7 LiteLLM investigation layer."""

from config import settings
from detection.detector import SecurityDetector
from investigation.correlation import IncidentCorrelator
from investigation.risk import IncidentRiskAssessor
from llm.client import LiteLLMInvestigator, LLMResponseError
from logs.parser import LogParser


def main() -> int:
    """Show prompt generation without credentials or validate one live report if configured."""
    parse_report = LogParser().parse_with_report(settings.logs_directory)
    if parse_report.errors:
        print(f"Cannot verify LLM integration: {len(parse_report.errors)} parsing errors found.")
        return 1

    alerts = SecurityDetector().detect(parse_report.events)
    incidents = IncidentCorrelator().correlate(alerts, parse_report.events)
    assessments = IncidentRiskAssessor().assess(incidents, alerts)
    incident, assessment = incidents[0], assessments[0]
    investigator = LiteLLMInvestigator()

    if not investigator.configured:
        print("LLM analysis is not configured. No external API request was made.")
        prompt = investigator.generate_prompt(incident, assessment)
        print(f"Prompt generated for {incident.incident_id} with {len(incident.event_ids)} evidence events.")
        print("Set LLM_MODEL and LLM_API_KEY in .env to enable a live investigation.")
        return 0

    try:
        report = investigator.investigate(incident, assessment)
    except LLMResponseError as error:
        print(f"LLM analysis was not accepted: {error}")
        return 1

    print(f"LLM investigation report for {incident.incident_id}:")
    print(report.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
