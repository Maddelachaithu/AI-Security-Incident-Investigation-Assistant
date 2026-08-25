"""Offline end-to-end verification for the complete investigation application."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from api.app import app  # noqa: E402
from dashboard.api_client import get_alerts, get_events, get_health, get_incidents, get_stats  # noqa: E402
from config import settings  # noqa: E402
from investigation.pipeline import InvestigationPipeline  # noqa: E402
from llm.client import LiteLLMInvestigator, LLMConfigurationError  # noqa: E402
from logs.parser import LogParser  # noqa: E402


def _client_request(test_client: TestClient, method: str, url: str, **kwargs: object):
    """Adapt the dashboard client's requests call to an in-process API client."""
    path = url.split("8000", 1)[-1] or "/"
    kwargs.pop("timeout", None)
    return test_client.request(method, path, **kwargs)


def main() -> int:
    """Verify each pipeline boundary without making a paid LLM request."""
    parser = LogParser()
    parse_report = parser.parse_with_report(settings.logs_directory)
    assert len(parse_report.events) == 56, len(parse_report.events)

    result = InvestigationPipeline().run(settings.logs_directory)
    assert len(result["events"]) == 56
    assert len(result["alerts"]) == 6
    assert len(result["incidents"]) == 4
    assert len(result["risk_assessments"]) == 4
    assert result["mitre_mappings"]
    assert sum(len(items) for items in result["knowledge_by_incident"].values()) > 0

    offline_llm = LiteLLMInvestigator(model="", api_key="")
    try:
        offline_llm.investigate(result["incidents"][0], result["risk_assessments"][0])
    except LLMConfigurationError:
        pass
    else:
        raise AssertionError("Missing LLM configuration was not rejected")

    api_client = TestClient(app)
    assert api_client.get("/health").json()["status"] == "healthy"
    assert api_client.get("/api/stats").json()["total_events"] == 56
    assert api_client.get("/api/incidents").status_code == 200
    assert api_client.get("/api/alerts").status_code == 200
    assert api_client.get("/api/events").status_code == 200

    with patch("dashboard.api_client.requests.get", side_effect=lambda url, **kwargs: _client_request(api_client, "GET", url, **kwargs)):
        assert get_health()["status"] == "healthy"
        assert len(get_incidents()) == 4
        assert len(get_alerts()) == 6
        assert len(get_events()) == 56
        assert get_stats()["total_incidents"] == 4

    print("Final verification passed.")
    print("Events: 56 | Alerts: 6 | Incidents: 4 | RAG: working | MITRE: working | LLM: optional")
    print("API: working in-process | Dashboard API client: working")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
