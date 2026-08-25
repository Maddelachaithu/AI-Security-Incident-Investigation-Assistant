"""Reusable API client for the Streamlit dashboard."""

from __future__ import annotations

import os
from typing import Any

import requests

API_BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")
REQUEST_TIMEOUT = 10


class DashboardAPIError(RuntimeError):
    """Raised when a dashboard API request fails or the backend is unavailable."""


def _build_url(path: str, base_url: str | None = None) -> str:
    """Build a full API URL without hard-coded credentials or business logic."""
    return f"{(base_url or API_BASE_URL).rstrip('/')}{path}"


def _request_json(method: str, path: str, base_url: str | None = None, **kwargs: Any) -> Any:
    """Perform a request and transform connection or HTTP failures into a friendly dashboard error."""
    try:
        request = getattr(requests, method.lower(), requests.request)
        response = request(url=_build_url(path, base_url), timeout=REQUEST_TIMEOUT, **kwargs)
        if hasattr(response, "raise_for_status"):
            response.raise_for_status()
    except Exception as error:
        raise DashboardAPIError(f"Backend unavailable. Start FastAPI with: python -m uvicorn src.api.app:app --reload") from error
    try:
        return response.json()
    except ValueError as error:
        raise DashboardAPIError("Backend returned an invalid JSON response.") from error


def get_health(base_url: str = API_BASE_URL) -> dict[str, Any]:
    return _request_json("GET", "/health", base_url)


def get_incidents(base_url: str = API_BASE_URL) -> list[dict[str, Any]]:
    return _request_json("GET", "/api/incidents", base_url)


def get_incident(incident_id: str, base_url: str = API_BASE_URL) -> dict[str, Any]:
    return _request_json("GET", f"/api/incidents/{incident_id}", base_url)


def get_alerts(base_url: str = API_BASE_URL) -> list[dict[str, Any]]:
    return _request_json("GET", "/api/alerts", base_url)


def get_events(base_url: str = API_BASE_URL) -> list[dict[str, Any]]:
    return _request_json("GET", "/api/events", base_url)


def get_stats(base_url: str = API_BASE_URL) -> dict[str, Any]:
    return _request_json("GET", "/api/stats", base_url)
