"""Safe JSON Lines parser for the project's simulated security logs."""

import json
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import ValidationError

from logs.normalizer import normalize_event
from models.security_event import NormalizedSecurityEvent


@dataclass(frozen=True)
class ParseError:
    """A non-fatal problem encountered while reading a log line."""

    file_name: str
    line_number: int
    message: str


@dataclass
class ParseReport:
    """Parsed events and the errors recorded while processing them."""

    events: list[NormalizedSecurityEvent] = field(default_factory=list)
    errors: list[ParseError] = field(default_factory=list)


class LogParser:
    """Read all JSON Lines files in a directory without stopping at bad lines."""

    def __init__(self) -> None:
        self.errors: list[ParseError] = []

    def parse_directory(self, log_directory: Path) -> list[NormalizedSecurityEvent]:
        """Return normalized events from every `.log` file in a directory."""
        self.errors = []
        if not log_directory.is_dir():
            self.errors.append(ParseError(log_directory.name, 0, f"Log directory not found: {log_directory}"))
            return []

        events: list[NormalizedSecurityEvent] = []
        for log_file in sorted(log_directory.glob("*.log")):
            events.extend(self.parse_file(log_file))
        return events

    def parse_file(self, log_file: Path) -> list[NormalizedSecurityEvent]:
        """Return normalized events from one log file."""
        events: list[NormalizedSecurityEvent] = []
        try:
            lines = log_file.read_text(encoding="utf-8").splitlines()
        except OSError as error:
            self.errors.append(ParseError(log_file.name, 0, f"Unable to read file: {error}"))
            return events

        for line_number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                raw_event = json.loads(line)
                if not isinstance(raw_event, dict):
                    raise ValueError("JSON line must contain an object")
                events.append(normalize_event(raw_event, log_file.name, line_number))
            except (json.JSONDecodeError, KeyError, TypeError, ValueError, ValidationError) as error:
                self.errors.append(ParseError(log_file.name, line_number, str(error)))
        return events

    def parse_with_report(self, log_directory: Path) -> ParseReport:
        """Return parsed events together with non-fatal parsing errors."""
        return ParseReport(events=self.parse_directory(log_directory), errors=list(self.errors))
