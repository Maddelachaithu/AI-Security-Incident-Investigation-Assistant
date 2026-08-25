"""Timeline construction from the original normalized events."""

from models.security_event import NormalizedSecurityEvent
from investigation.models import TimelineEntry


def build_timeline(events: list[NormalizedSecurityEvent]) -> list[TimelineEntry]:
    """Return chronologically ordered entries that retain every event ID."""
    return [
        TimelineEntry(
            timestamp=event.timestamp,
            event_id=event.event_id,
            event_type=event.event_type,
            description=event.message or event.event_type,
        )
        for event in sorted(events, key=lambda event: (event.timestamp, event.event_id))
    ]
