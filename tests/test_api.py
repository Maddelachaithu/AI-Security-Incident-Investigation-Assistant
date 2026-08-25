"""Tests for the Phase 11 FastAPI backend."""

import os
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fastapi.testclient import TestClient

from api.app import app


class FastAPITests(unittest.TestCase):
    """Validate the read-only API surface for the incident investigation pipeline."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.client = TestClient(app)

    def test_health(self) -> None:
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "healthy"})

    def test_incidents_endpoint_returns_incidents(self) -> None:
        response = self.client.get("/api/incidents")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(isinstance(response.json(), list))
        self.assertGreater(len(response.json()), 0)

    def test_incident_detail_returns_correct_incident(self) -> None:
        incidents = self.client.get("/api/incidents").json()
        incident_id = incidents[0]["incident_id"]
        response = self.client.get(f"/api/incidents/{incident_id}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["incident_id"], incident_id)

    def test_unknown_incident_returns_404(self) -> None:
        response = self.client.get("/api/incidents/INC-9999")
        self.assertEqual(response.status_code, 404)

    def test_investigate_rejects_directories_outside_project(self) -> None:
        response = self.client.post("/api/investigate", json={"log_directory": ".."})
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("Traceback", response.text)

    def test_alerts_endpoint_returns_alerts(self) -> None:
        response = self.client.get("/api/alerts")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(isinstance(response.json(), list))
        self.assertGreater(len(response.json()), 0)

    def test_events_endpoint_returns_normalized_events(self) -> None:
        response = self.client.get("/api/events")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(isinstance(response.json(), list))
        self.assertGreater(len(response.json()), 0)

    def test_stats_endpoint_returns_correct_counts(self) -> None:
        response = self.client.get("/api/stats")
        self.assertEqual(response.status_code, 200)
        stats = response.json()
        self.assertEqual(stats["total_events"], 56)
        self.assertEqual(stats["total_alerts"], 6)
        self.assertEqual(stats["total_incidents"], 4)
        self.assertEqual(stats["critical_incidents"], 0)
        self.assertEqual(stats["high_incidents"], 3)
        self.assertEqual(stats["medium_incidents"], 1)
        self.assertEqual(stats["low_incidents"], 0)
        self.assertGreaterEqual(stats["mitre_mapped_incidents"], 0)
        self.assertGreaterEqual(stats["rag_retrieval_hits"], 0)
        self.assertGreaterEqual(stats["ai_reports_generated"], 0)

    def test_investigate_runs_without_llm_api_key(self) -> None:
        response = self.client.post("/api/investigate", json={"log_directory": "data/logs"})
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["events_count"], 56)
        self.assertEqual(payload["alerts_count"], 6)
        self.assertEqual(payload["incidents_count"], 4)

    def test_api_responses_do_not_expose_secrets(self) -> None:
        response = self.client.get("/api/stats")
        text = str(response.json())
        self.assertNotIn("LLM_API_KEY", text)
        self.assertNotIn("secret", text.lower())


if __name__ == "__main__":
    unittest.main()
