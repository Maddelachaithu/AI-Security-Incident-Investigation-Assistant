"""Models for correlated investigation incidents."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from mitre.models import MitreTechniqueMatch


class TimelineEntry(BaseModel):
    """One observed event in an incident's chronological timeline."""

    timestamp: datetime
    event_id: str
    event_type: str
    description: str


class SecurityIncident(BaseModel):
    """A correlated group of alerts with its original observed evidence."""

    incident_id: str
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0.0, le=1.0)
    status: Literal["open"] = "open"
    first_seen: datetime
    last_seen: datetime
    alert_ids: list[str]
    event_ids: list[str]
    source_ips: list[str]
    destination_ips: list[str]
    affected_hosts: list[str]
    usernames: list[str]
    summary: str
    evidence: list[str]
    timeline: list[TimelineEntry]
    mitre_techniques: list[MitreTechniqueMatch] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    """An explainable, deterministic risk assessment for one incident."""

    incident_id: str
    risk_score: int = Field(ge=0, le=100)
    risk_level: Literal["low", "medium", "high", "critical"]
    confidence: int = Field(ge=0, le=100)
    contributing_factors: list[str]
    explanation: str
    recommended_priority: Literal["Immediate", "High", "Normal", "Low"]
