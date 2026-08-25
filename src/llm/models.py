"""Validated structured output from the LLM investigation layer."""

from pydantic import BaseModel, Field


class AIInvestigationReport(BaseModel):
    """Cautious investigation output grounded in the supplied incident context."""

    investigation_summary: str = Field(min_length=1)
    observed_evidence: list[str]
    analysis: list[str]
    potential_attack_type: str = Field(min_length=1)
    key_risk_factors: list[str]
    recommended_investigation_steps: list[str]
    confidence_statement: str = Field(min_length=1)
