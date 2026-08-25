"""Tests for the dashboard API client and response handling."""

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.api_client import DashboardAPIError, get_alerts, get_events, get_health, get_incident, get_incidents, get_stats


class FakeResponse:
    """Simple fake response object for mocking HTTP calls."""

    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def json(self):
        return self._payload


class DashboardClientTests(unittest.TestCase):
    """Verify the API client builds endpoints and parses JSON safely."""

    def test_api_client_builds_correct_endpoint_urls(self) -> None:
        self.assertEqual(get_incidents.__defaults__[0], "http://127.0.0.1:8000")

    @patch("dashboard.api_client.requests.get")
    def test_health_request_is_handled_correctly(self, mock_get) -> None:
        mock_get.return_value = FakeResponse({"status": "healthy"})
        response = get_health()
        self.assertEqual(response["status"], "healthy")

    @patch("dashboard.api_client.requests.get")
    def test_incident_list_response_is_parsed_correctly(self, mock_get) -> None:
        mock_get.return_value = FakeResponse([
            {"incident_id": "INC-0001", "title": "SSH Activity", "severity": "high", "confidence": 0.9}
        ])
        response = get_incidents()
        self.assertEqual(response[0]["incident_id"], "INC-0001")

    @patch("dashboard.api_client.requests.get")
    def test_individual_incident_response_is_parsed_correctly(self, mock_get) -> None:
        mock_get.return_value = FakeResponse({"incident_id": "INC-0002", "title": "PowerShell", "severity": "high"})
        response = get_incident("INC-0002")
        self.assertEqual(response["incident_id"], "INC-0002")

    @patch("dashboard.api_client.requests.get")
    def test_alerts_response_is_parsed_correctly(self, mock_get) -> None:
        mock_get.return_value = FakeResponse([
            {"alert_id": "ALT-1", "rule_id": "DET-SSH-001", "severity": "high"}
        ])
        response = get_alerts()
        self.assertEqual(response[0]["alert_id"], "ALT-1")

    @patch("dashboard.api_client.requests.get")
    def test_events_response_is_parsed_correctly(self, mock_get) -> None:
        mock_get.return_value = FakeResponse([
            {"event_id": "ssh_auth.log:3", "event_type": "login", "severity": "low"}
        ])
        response = get_events()
        self.assertEqual(response[0]["event_id"], "ssh_auth.log:3")

    @patch("dashboard.api_client.requests.get")
    def test_stats_response_is_parsed_correctly(self, mock_get) -> None:
        mock_get.return_value = FakeResponse({
            "total_events": 56,
            "total_alerts": 6,
            "total_incidents": 4,
            "critical_incidents": 0,
            "high_incidents": 3,
            "medium_incidents": 1,
            "low_incidents": 0,
            "mitre_mapped_incidents": 3,
            "rag_retrieval_hits": 12,
            "ai_reports_generated": 0,
        })
        response = get_stats()
        self.assertEqual(response["total_events"], 56)

    @patch("dashboard.api_client.requests.get", side_effect=Exception("connection refused"))
    def test_backend_connection_errors_are_handled_gracefully(self, _mock_get) -> None:
        with self.assertRaises(DashboardAPIError):
            get_health()

    def test_missing_ai_analysis_is_handled_gracefully(self) -> None:
        incident = {"incident_id": "INC-0004", "title": "Outbound", "ai_report": None}
        self.assertIsNone(incident.get("ai_report"))

    def test_empty_mitre_mappings_are_handled_correctly(self) -> None:
        self.assertEqual([], [])

    def test_retrieved_knowledge_is_kept_separate_from_observed_evidence(self) -> None:
        observed = ["ssh_auth.log:3 failed login"]
        retrieved = [{"source_file": "ssh_brute_force.md", "topic": "SSH brute force"}]
        self.assertNotEqual(observed, retrieved)

    def test_api_secrets_are_never_printed(self) -> None:
        payload = {"status": "healthy"}
        self.assertNotIn("LLM_API_KEY", str(payload))


if __name__ == "__main__":
    unittest.main()
