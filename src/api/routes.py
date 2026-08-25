"""FastAPI route definitions for the investigation pipeline."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, HTTPException, status

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from config import settings
from investigation.pipeline import InvestigationPipeline
from api.models import (
    APIIncidentDetails,
    APIStats,
    AlertSummary,
    EventSummary,
    HealthResponse,
    IncidentSummary,
    InvestigationRequest,
    InvestigationResponse,
)

router = APIRouter()
_pipeline = InvestigationPipeline()
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def _as_iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _serialize_event(event: object) -> dict:
    return {
        "event_id": event.event_id,
        "timestamp": event.timestamp.isoformat(),
        "log_source": event.log_source,
        "event_type": event.event_type,
        "severity": event.severity,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "source_port": event.source_port,
        "destination_port": event.destination_port,
        "username": event.username,
        "hostname": event.hostname,
        "process": event.process,
        "command": event.command,
        "message": event.message,
    }


def _serialize_alert(alert: object) -> dict:
    return {
        "alert_id": alert.alert_id,
        "rule_id": alert.rule_id,
        "title": alert.title,
        "severity": alert.severity,
        "confidence": alert.confidence,
        "event_ids": alert.event_ids,
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "hostname": alert.hostname,
        "username": alert.username,
        "description": alert.description,
        "evidence": alert.evidence,
        "detected_at": alert.detected_at.isoformat(),
    }


def _serialize_incident(incident: object, risk_lookup: dict | None = None, knowledge_lookup: dict | None = None, ai_lookup: dict | None = None) -> dict:
    incident_id = incident.incident_id
    risk = (risk_lookup or {}).get(incident_id)
    knowledge = (knowledge_lookup or {}).get(incident_id, [])
    ai_report = (ai_lookup or {}).get(incident_id)

    payload = {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "severity": incident.severity,
        "confidence": incident.confidence,
        "status": incident.status,
        "first_seen": incident.first_seen.isoformat(),
        "last_seen": incident.last_seen.isoformat(),
        "alert_ids": incident.alert_ids,
        "event_ids": incident.event_ids,
        "source_ips": incident.source_ips,
        "destination_ips": incident.destination_ips,
        "affected_hosts": incident.affected_hosts,
        "usernames": incident.usernames,
        "summary": incident.summary,
        "evidence": incident.evidence,
        "timeline": [
            {"timestamp": entry.timestamp.isoformat(), "event_id": entry.event_id, "event_type": entry.event_type, "description": entry.description}
            for entry in incident.timeline
        ],
        "mitre_techniques": [match.model_dump(mode="json") for match in incident.mitre_techniques],
    }
    if risk is not None:
        payload.update({
            "risk_score": risk.risk_score,
            "risk_level": risk.risk_level,
            "recommended_priority": risk.recommended_priority,
            "contributing_factors": risk.contributing_factors,
            "risk_explanation": risk.explanation,
        })
    if knowledge:
        payload["retrieved_knowledge"] = [
            {"query": item.query, "source_file": item.source_file, "topic": item.topic, "chunk_id": item.chunk_id, "relevance_score": item.relevance_score, "retrieved_text": item.retrieved_text}
            for item in knowledge
        ]
    if ai_report is not None:
        payload["ai_investigation"] = ai_report
    return payload


def _cached_result() -> dict:
    result = _pipeline.run(Path(settings.logs_directory))
    return result


def _project_directory(value: str | None, default: Path) -> Path:
    """Resolve an input directory while preventing access outside the project."""
    candidate = (PROJECT_ROOT / value if value else default).resolve()
    try:
        candidate.relative_to(PROJECT_ROOT)
    except ValueError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Directory must be inside the project.") from error
    if not candidate.is_dir():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Requested directory does not exist.")
    return candidate


@router.get("/health", response_model=HealthResponse)
def health() -> dict:
    """Simple health check endpoint."""
    return {"status": "healthy"}


@router.get("/api/incidents", response_model=list[IncidentSummary])
def read_incidents() -> list[dict]:
    """Return all detected/correlated incidents."""
    result = _cached_result()
    incidents = result["incidents"]
    risk_by_id = {assessment.incident_id: assessment for assessment in result["risk_assessments"]}
    return [
        IncidentSummary(
            incident_id=incident.incident_id,
            title=incident.title,
            severity=incident.severity,
            confidence=incident.confidence,
            first_seen=_as_iso(incident.first_seen),
            last_seen=_as_iso(incident.last_seen),
            summary=incident.summary,
            source_ips=incident.source_ips,
            affected_hosts=incident.affected_hosts,
            usernames=incident.usernames,
            alert_ids=incident.alert_ids,
            risk_score=risk_by_id.get(incident.incident_id).risk_score if incident.incident_id in risk_by_id else None,
            risk_level=risk_by_id.get(incident.incident_id).risk_level if incident.incident_id in risk_by_id else None,
            recommended_priority=risk_by_id.get(incident.incident_id).recommended_priority if incident.incident_id in risk_by_id else None,
        ).model_dump(mode="json")
        for incident in incidents
    ]


@router.get("/api/incidents/{incident_id}", response_model=APIIncidentDetails)
def read_incident(incident_id: str) -> dict:
    """Return a single incident and its full evidence."""
    result = _cached_result()
    incidents_by_id = {incident.incident_id: incident for incident in result["incidents"]}
    risk_by_id = {assessment.incident_id: assessment for assessment in result["risk_assessments"]}
    knowledge_by_id = {incident_id: items for incident_id, items in result["knowledge_by_incident"].items()}
    ai_by_id = {incident_id: report for incident_id, report in result["ai_reports"].items() if report is not None}
    incident = incidents_by_id.get(incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {incident_id} not found.")
    return APIIncidentDetails(**_serialize_incident(incident, risk_by_id, knowledge_by_id, ai_by_id)).model_dump(mode="json")


@router.post("/api/investigate", response_model=InvestigationResponse)
def investigate(payload: InvestigationRequest | None = None) -> dict:
    """Run the complete investigation pipeline and return a structured result."""
    request = payload or InvestigationRequest()
    log_directory = _project_directory(request.log_directory, settings.logs_directory)
    knowledge_directory = _project_directory(request.knowledge_directory, settings.knowledge_base_directory)

    try:
        result = InvestigationPipeline().run(log_directory, knowledge_directory)
    except Exception as error:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Investigation pipeline failed safely.") from error

    incidents = result["incidents"]
    alerts = result["alerts"]
    events = result["events"]
    risk_assessments = result["risk_assessments"]
    mitre_mapped = sum(1 for incident in incidents if getattr(incident, "mitre_techniques", None))
    rag_hits = sum(len(items) for items in result["knowledge_by_incident"].values())
    ai_report_count = sum(1 for value in result["ai_reports"].values() if value is not None)
    risk_by_id = {assessment.incident_id: assessment for assessment in risk_assessments}
    knowledge_by_id = {incident_id: items for incident_id, items in result["knowledge_by_incident"].items()}
    ai_by_id = {incident_id: report for incident_id, report in result["ai_reports"].items() if report is not None}

    stats = APIStats(
        total_events=len(events),
        total_alerts=len(alerts),
        total_incidents=len(incidents),
        critical_incidents=sum(1 for incident in incidents if incident.severity == "critical"),
        high_incidents=sum(1 for incident in incidents if incident.severity == "high"),
        medium_incidents=sum(1 for incident in incidents if incident.severity == "medium"),
        low_incidents=sum(1 for incident in incidents if incident.severity == "low"),
        mitre_mapped_incidents=mitre_mapped,
        rag_retrieval_hits=rag_hits,
        ai_reports_generated=ai_report_count,
    )

    return InvestigationResponse(
        status="success",
        events_count=len(events),
        alerts_count=len(alerts),
        incidents_count=len(incidents),
        risk_assessments_count=len(risk_assessments),
        mitre_mapped_incidents=mitre_mapped,
        rag_retrieval_hits=rag_hits,
        ai_reports_generated=ai_report_count,
        incidents=[_serialize_incident(incident, risk_by_id, knowledge_by_id, ai_by_id) for incident in incidents],
        alerts=[_serialize_alert(alert) for alert in alerts],
        events=[_serialize_event(event) for event in events],
        stats=stats,
    ).model_dump(mode="json")


@router.get("/api/alerts", response_model=list[AlertSummary])
def read_alerts() -> list[dict]:
    """Return all detected security alerts."""
    result = _cached_result()
    return [
        AlertSummary(
            alert_id=alert.alert_id,
            rule_id=alert.rule_id,
            title=alert.title,
            severity=alert.severity,
            confidence=alert.confidence,
            source_ip=alert.source_ip,
            destination_ip=alert.destination_ip,
            hostname=alert.hostname,
            username=alert.username,
            description=alert.description,
            detected_at=alert.detected_at.isoformat(),
        ).model_dump(mode="json")
        for alert in result["alerts"]
    ]


@router.get("/api/events", response_model=list[EventSummary])
def read_events() -> list[dict]:
    """Return normalized security events."""
    result = _cached_result()
    return [_serialize_event(event) for event in result["events"]]


@router.get("/api/stats", response_model=APIStats)
def read_stats() -> dict:
    """Return aggregated counts for the current dataset."""
    result = _cached_result()
    incidents = result["incidents"]
    alerts = result["alerts"]
    events = result["events"]
    mitre_mapped = sum(1 for incident in incidents if incident.mitre_techniques)
    rag_hits = sum(len(items) for items in result["knowledge_by_incident"].values())
    ai_report_count = sum(1 for value in result["ai_reports"].values() if value is not None)

    return APIStats(
        total_events=len(events),
        total_alerts=len(alerts),
        total_incidents=len(incidents),
        critical_incidents=sum(1 for incident in incidents if incident.severity == "critical"),
        high_incidents=sum(1 for incident in incidents if incident.severity == "high"),
        medium_incidents=sum(1 for incident in incidents if incident.severity == "medium"),
        low_incidents=sum(1 for incident in incidents if incident.severity == "low"),
        mitre_mapped_incidents=mitre_mapped,
        rag_retrieval_hits=rag_hits,
        ai_reports_generated=ai_report_count,
    ).model_dump(mode="json")


__all__ = ["router"]
