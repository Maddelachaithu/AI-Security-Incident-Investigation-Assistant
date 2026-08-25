"""LiteLLM client with safe configuration and strict JSON response handling."""

import json
from collections.abc import Callable
from typing import Any

from pydantic import ValidationError

from config import settings
from investigation.models import RiskAssessment, SecurityIncident
from llm.models import AIInvestigationReport
from llm.prompts import build_investigation_messages
from rag.knowledge_base import RetrievedKnowledge


class LLMConfigurationError(RuntimeError):
    """Raised when an investigation is requested without a usable LLM setup."""


class LLMResponseError(RuntimeError):
    """Raised when an LLM response cannot be validated as the expected JSON."""


class LiteLLMInvestigator:
    """Use LiteLLM without coupling investigation code to a particular provider."""

    def __init__(
        self,
        model: str | None = None,
        api_key: str | None = None,
        provider: str | None = None,
        completion_function: Callable[..., Any] | None = None,
    ) -> None:
        self.model = model if model is not None else settings.llm_model
        self.api_key = api_key if api_key is not None else settings.llm_api_key
        self.provider = provider if provider is not None else settings.llm_provider
        self._completion = completion_function or self._default_completion

    @property
    def configured(self) -> bool:
        """Return whether this instance has the minimum safe connection details."""
        return bool(self.model and self.api_key)

    @property
    def configured_model(self) -> str | None:
        """Return LiteLLM's provider/model notation without modifying credentials."""
        if not self.model:
            return None
        if self.provider and "/" not in self.model:
            return f"{self.provider}/{self.model}"
        return self.model

    def generate_prompt(
        self,
        incident: SecurityIncident,
        risk: RiskAssessment,
        retrieved_knowledge: list[RetrievedKnowledge] | None = None,
    ) -> list[dict[str, str]]:
        """Expose prompt generation for local inspection and offline verification."""
        return build_investigation_messages(incident, risk, retrieved_knowledge)

    def investigate(
        self,
        incident: SecurityIncident,
        risk: RiskAssessment,
        retrieved_knowledge: list[RetrievedKnowledge] | None = None,
    ) -> AIInvestigationReport:
        """Request and strictly validate an evidence-bound investigation report."""
        if not self.configured:
            raise LLMConfigurationError(
                "LLM analysis is unavailable: configure LLM_MODEL and LLM_API_KEY in .env."
            )
        try:
            response = self._completion(
                model=self.configured_model,
                messages=self.generate_prompt(incident, risk, retrieved_knowledge),
                api_key=self.api_key,
                response_format={"type": "json_object"},
            )
            content = self._content_from_response(response)
        except LLMResponseError:
            raise
        except Exception as error:
            raise LLMResponseError(
                "LLM request failed. Check the configured provider and model without exposing credentials."
            ) from error
        return self._validate_report(content)

    @staticmethod
    def _default_completion(**kwargs: Any) -> Any:
        """Import LiteLLM only for a configured live request, not offline checks."""
        from litellm import completion

        return completion(**kwargs)

    @staticmethod
    def _content_from_response(response: Any) -> str:
        """Extract the first assistant message from LiteLLM or a mock response."""
        try:
            choices = response["choices"] if isinstance(response, dict) else response.choices
            message = choices[0]["message"] if isinstance(choices[0], dict) else choices[0].message
            content = message["content"] if isinstance(message, dict) else message.content
        except (AttributeError, IndexError, KeyError, TypeError) as error:
            raise LLMResponseError("LLM response did not contain an assistant message.") from error
        if not isinstance(content, str):
            raise LLMResponseError("LLM response content was not text.")
        return content

    @staticmethod
    def _validate_report(content: str) -> AIInvestigationReport:
        """Reject invalid JSON or JSON that does not match the report schema."""
        try:
            payload = json.loads(content)
        except json.JSONDecodeError as error:
            raise LLMResponseError("LLM returned invalid JSON; structured analysis was not accepted.") from error
        try:
            return AIInvestigationReport.model_validate(payload)
        except ValidationError as error:
            raise LLMResponseError("LLM JSON did not match the required investigation report schema.") from error
