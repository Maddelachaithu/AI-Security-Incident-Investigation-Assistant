"""Pydantic model for explainable rule-based security alerts."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class DetectionAlert(BaseModel):
    """An alert produced solely from observed normalized events."""

    alert_id: str
    rule_id: str
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0.0, le=1.0)
    event_ids: list[str]
    source_ip: str | None = None
    destination_ip: str | None = None
    hostname: str | None = None
    username: str | None = None
    description: str
    evidence: list[str]
    detected_at: datetime
