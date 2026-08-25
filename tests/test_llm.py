"""Offline tests for the LiteLLM investigation integration."""

import json
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from detection.detector import SecurityDetector  # noqa: E402
from investigation.correlation import IncidentCorrelator  # noqa: E402
from investigation.risk import IncidentRiskAssessor  # noqa: E402
from llm.client import LLMConfigurationError, LLMResponseError, LiteLLMInvestigator  # noqa: E402
from logs.parser import LogParser  # noqa: E402


VALID_REPORT = {
    "investigation_summary": "Observed SSH failures were followed by a login and privileged activity.",
    "observed_evidence": ["Multiple failed SSH logins", "Successful SSH login", "Privileged command event"],
    "analysis": ["The sequence is consistent with possible unauthorized access, but the logs alone are not conclusive."],
    "potential_attack_type": "Possible password-guessing activity followed by access",
    "key_risk_factors": ["Successful login after failures", "Privileged activity"],
    "recommended_investigation_steps": ["Review account activity", "Preserve relevant logs"],
    "confidence_statement": "Moderate confidence based on the supplied log sequence.",
}


class LiteLLMInvestigatorTests(unittest.TestCase):
    """Confirm validation and safety behavior without making provider requests."""

    @classmethod
    def setUpClass(cls) -> None:
        events = LogParser().parse_directory(PROJECT_ROOT / "data" / "logs")
        alerts = SecurityDetector().detect(events)
        incidents = IncidentCorrelator().correlate(alerts, events)
        assessments = IncidentRiskAssessor().assess(incidents, alerts)
        cls.incident = incidents[0]
        cls.risk = assessments[0]

    @staticmethod
    def _valid_completion(**_: object) -> dict:
        return {"choices": [{"message": {"content": json.dumps(VALID_REPORT)}}]}

    def test_valid_structured_response_is_accepted(self) -> None:
        client = LiteLLMInvestigator(model="test/model", api_key="test-key", completion_function=self._valid_completion)
        report = client.investigate(self.incident, self.risk)
        self.assertEqual(report.potential_attack_type, VALID_REPORT["potential_attack_type"])

    def test_invalid_json_is_rejected_gracefully(self) -> None:
        def invalid_completion(**_: object) -> dict:
            return {"choices": [{"message": {"content": "not json"}}]}

        client = LiteLLMInvestigator(model="test/model", api_key="secret-key", completion_function=invalid_completion)
        with self.assertRaises(LLMResponseError) as context:
            client.investigate(self.incident, self.risk)
        self.assertNotIn("secret-key", str(context.exception))

    def test_missing_configuration_is_handled_gracefully(self) -> None:
        client = LiteLLMInvestigator(model="", api_key="", completion_function=self._valid_completion)
        self.assertFalse(client.configured)
        with self.assertRaises(LLMConfigurationError):
            client.investigate(self.incident, self.risk)

    def test_api_keys_are_not_exposed_in_errors(self) -> None:
        def failing_completion(**_: object) -> dict:
            raise RuntimeError("provider refused secret-value")

        client = LiteLLMInvestigator(model="test/model", api_key="secret-value", completion_function=failing_completion)
        with self.assertRaises(LLMResponseError) as context:
            client.investigate(self.incident, self.risk)
        self.assertNotIn("secret-value", str(context.exception))

    def test_prompt_includes_incident_evidence(self) -> None:
        client = LiteLLMInvestigator(model="test/model", api_key="test-key", completion_function=self._valid_completion)
        prompt = client.generate_prompt(self.incident, self.risk)
        self.assertIn(self.incident.event_ids[0], prompt[1]["content"])
        self.assertIn(self.incident.evidence[0], prompt[1]["content"])

    def test_prompt_instructs_model_not_to_hallucinate(self) -> None:
        prompt = LiteLLMInvestigator().generate_prompt(self.incident, self.risk)
        self.assertIn("Do not\ninvent", prompt[0]["content"])
        self.assertIn("Do not fabricate MITRE ATT&CK technique IDs", prompt[0]["content"])


if __name__ == "__main__":
    unittest.main()
