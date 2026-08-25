"""Pydantic request and response models for the FastAPI backend."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class InvestigationRequest(BaseModel):
    """Optional request payload for running the investigation pipeline."""

    log_directory: str | None = Field(default="data/logs", max_length=260, description="Path to the directory that contains log files.")
    knowledge_directory: str | None = Field(default=None, max_length=260, description="Optional local knowledge base directory.")


class HealthResponse(BaseModel):
    """Health-check response model."""

    status: Literal["healthy"] = "healthy"


class IncidentSummary(BaseModel):
    """Lightweight incident description for collection endpoints."""

    incident_id: str
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float
    first_seen: str
    last_seen: str
    summary: str
    source_ips: list[str]
    affected_hosts: list[str]
    usernames: list[str]
    alert_ids: list[str]
    risk_score: int | None = None
    risk_level: Literal["low", "medium", "high", "critical"] | None = None
    recommended_priority: Literal["Immediate", "High", "Normal", "Low"] | None = None


class AlertSummary(BaseModel):
    """Alert description returned by the API."""

    alert_id: str
    rule_id: str
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float
    source_ip: str | None = None
    destination_ip: str | None = None
    hostname: str | None = None
    username: str | None = None
    description: str
    detected_at: str


class EventSummary(BaseModel):
    """Normalized event description returned by the API."""

    event_id: str
    timestamp: str
    log_source: str
    event_type: str
    severity: str
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    username: str | None = None
    hostname: str | None = None
    process: str | None = None
    command: str | None = None
    message: str | None = None


class APIIncidentDetails(BaseModel):
    """Full incident details returned by the API."""

    incident_id: str
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float
    status: Literal["open"] = "open"
    first_seen: str
    last_seen: str
    alert_ids: list[str]
    event_ids: list[str]
    source_ips: list[str]
    destination_ips: list[str]
    affected_hosts: list[str]
    usernames: list[str]
    summary: str
    evidence: list[str]
    timeline: list[dict[str, Any]]
    mitre_techniques: list[dict[str, Any]] = Field(default_factory=list)
    risk_score: int | None = None
    risk_level: Literal["low", "medium", "high", "critical"] | None = None
    recommended_priority: Literal["Immediate", "High", "Normal", "Low"] | None = None
    contributing_factors: list[str] = Field(default_factory=list)
    risk_explanation: str | None = None
    retrieved_knowledge: list[dict[str, Any]] = Field(default_factory=list)
    ai_investigation: dict[str, Any] | None = None


class APIStats(BaseModel):
    """Summary statistics for the project dataset."""

    total_events: int
    total_alerts: int
    total_incidents: int
    critical_incidents: int
    high_incidents: int
    medium_incidents: int
    low_incidents: int
    mitre_mapped_incidents: int
    rag_retrieval_hits: int
    ai_reports_generated: int


class InvestigationResponse(BaseModel):
    """Result payload for a full investigation run."""

    status: str
    events_count: int
    alerts_count: int
    incidents_count: int
    risk_assessments_count: int
    mitre_mapped_incidents: int
    rag_retrieval_hits: int
    ai_reports_generated: int
    incidents: list[dict[str, Any]]
    alerts: list[dict[str, Any]]
    events: list[dict[str, Any]]
    stats: APIStats
