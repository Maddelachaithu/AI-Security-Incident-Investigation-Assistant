"""End-to-end orchestration for the security incident investigation pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from config import settings
from detection.detector import SecurityDetector
from investigation.correlation import IncidentCorrelator
from investigation.risk import IncidentRiskAssessor
from llm.client import LiteLLMInvestigator
from logs.parser import LogParser
from mitre.mapper import MitreMapper
from rag.ingest import chunk_documents, load_knowledge_documents
from rag.retriever import ChromaKnowledgeStore


class InvestigationPipeline:
    """Run the complete project pipeline while reusing the Phase 1-9 modules."""

    def __init__(
        self,
        parser: LogParser | None = None,
        detector: SecurityDetector | None = None,
        correlator: IncidentCorrelator | None = None,
        risk_assessor: IncidentRiskAssessor | None = None,
        mitre_mapper: MitreMapper | None = None,
        llm_client: LiteLLMInvestigator | None = None,
    ) -> None:
        self.parser = parser or LogParser()
        self.detector = detector or SecurityDetector()
        self.correlator = correlator or IncidentCorrelator()
        self.risk_assessor = risk_assessor or IncidentRiskAssessor()
        self.mitre_mapper = mitre_mapper or MitreMapper(settings.mitre_techniques_file)
        self.llm_client = llm_client or LiteLLMInvestigator()

    def run(self, log_directory: Path, knowledge_directory: Path | None = None) -> dict[str, Any]:
        """Build normalized events, alerts, incidents, risk, MITRE labels, and knowledge for each incident."""
        parse_report = self.parser.parse_with_report(log_directory)
        events = parse_report.events
        alerts = self.detector.detect(events)
        incidents = self.correlator.correlate(alerts, events)
        risk_assessments = self.risk_assessor.assess(incidents, alerts)
        mapped_incidents = self.mitre_mapper.map_incidents(incidents, events)

        knowledge_path = knowledge_directory or settings.knowledge_base_directory
        documents = load_knowledge_documents(knowledge_path)
        chunks = chunk_documents(documents)

        chroma_path = settings.chroma_directory
        chroma_path.mkdir(parents=True, exist_ok=True)
        knowledge_store = ChromaKnowledgeStore(persistent_path=chroma_path)
        knowledge_store.index(chunks)

        risk_by_incident = {assessment.incident_id: assessment for assessment in risk_assessments}
        knowledge_by_incident: dict[str, list[Any]] = {}
        ai_reports: dict[str, Any] = {}

        for incident in mapped_incidents:
            retrieved_knowledge = knowledge_store.retrieve_for_incident(incident, limit=3)
            knowledge_by_incident[incident.incident_id] = retrieved_knowledge

            risk = risk_by_incident.get(incident.incident_id)
            if risk is None:
                ai_reports[incident.incident_id] = None
                continue

            if not self.llm_client.configured:
                ai_reports[incident.incident_id] = None
                continue

            try:
                report = self.llm_client.investigate(incident, risk, retrieved_knowledge)
                ai_reports[incident.incident_id] = report.model_dump(mode="json")
            except Exception:
                ai_reports[incident.incident_id] = None

        return {
            "parse_errors": parse_report.errors,
            "events": events,
            "alerts": alerts,
            "incidents": mapped_incidents,
            "risk_assessments": risk_assessments,
            "mitre_mappings": {incident.incident_id: incident.mitre_techniques for incident in mapped_incidents},
            "knowledge_by_incident": knowledge_by_incident,
            "ai_reports": ai_reports,
        }
