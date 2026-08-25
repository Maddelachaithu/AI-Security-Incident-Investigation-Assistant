"""Common security-event model shared by all log sources."""

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class NormalizedSecurityEvent(BaseModel):
    """A source-independent representation of one observed log event."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    timestamp: datetime
    log_source: str
    event_type: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    username: str | None = None
    hostname: str | None = None
    process: str | None = None
    command: str | None = None
    message: str | None = None
    raw_event: dict[str, Any]

    @field_validator("timestamp", mode="before")
    @classmethod
    def normalize_timestamp(cls, value: datetime | str) -> datetime:
        """Convert timestamps to timezone-aware UTC datetimes."""
        if isinstance(value, str):
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
