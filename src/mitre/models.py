"""Structured models for curated MITRE ATT&CK mappings."""

from pydantic import BaseModel, Field


class CuratedTechnique(BaseModel):
    """One technique from the local project-curated MITRE subset."""

    technique_id: str
    technique_name: str
    description: str
    relevant_indicators: list[str]
    source: str
    reference_url: str


class MitreTechniqueMatch(BaseModel):
    """A cautious technique match tied to the events that support it."""

    technique_id: str
    technique_name: str
    confidence: int = Field(ge=0, le=100)
    evidence_event_ids: list[str]
    explanation: str
    match_reason: str
