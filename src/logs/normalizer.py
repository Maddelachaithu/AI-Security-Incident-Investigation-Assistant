"""Convert source-specific JSON events into common security events."""

from typing import Any

from models.security_event import NormalizedSecurityEvent


OUTCOME_SEVERITY = {
    "success": "info",
    "allowed": "info",
    "failure": "low",
    "blocked": "low",
    "error": "medium",
    "suspicious": "medium",
}


def _extract_command(message: str | None) -> str | None:
    """Return the explicitly logged command text, when a source provides it."""
    if message and "executed:" in message:
        return message.split("executed:", maxsplit=1)[1].strip()
    return None


def _infer_process(event: dict[str, Any]) -> str | None:
    """Map the dataset's PowerShell event type to its process name."""
    if event.get("event_type") == "powershell_execution":
        return "powershell.exe"
    return None


def normalize_event(event: dict[str, Any], log_source: str, line_number: int) -> NormalizedSecurityEvent:
    """Normalize one source event while retaining every original field."""
    message = event.get("message")
    return NormalizedSecurityEvent(
        event_id=f"{log_source}:{line_number}",
        timestamp=event["timestamp"],
        log_source=log_source,
        event_type=event["event_type"],
        severity=OUTCOME_SEVERITY.get(event.get("outcome"), "info"),
        source_ip=event.get("source_ip"),
        destination_ip=event.get("destination_ip"),
        source_port=event.get("source_port"),
        destination_port=event.get("destination_port"),
        username=event.get("user"),
        hostname=event.get("host") or event.get("source_host") or event.get("destination_host") or event.get("sensor"),
        process=_infer_process(event),
        command=_extract_command(message),
        message=message,
        raw_event=event,
    )
