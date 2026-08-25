"""Tests for Phase 3 parsing and normalization."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from logs.parser import LogParser  # noqa: E402


class LogParserTests(unittest.TestCase):
    """Verify JSON Lines parsing and source-field normalization."""

    def setUp(self) -> None:
        self.log_directory = PROJECT_ROOT / "data" / "logs"

    def test_valid_event_is_normalized(self) -> None:
        parser = LogParser()
        events = parser.parse_file(self.log_directory / "ssh_auth.log")

        self.assertEqual(len(events), 14)
        event = events[0]
        self.assertEqual(event.log_source, "ssh_auth.log")
        self.assertEqual(event.username, "analyst")
        self.assertEqual(event.hostname, "server-01.lab.example")
        self.assertEqual(event.timestamp.isoformat(), "2026-08-25T09:00:12+00:00")
        self.assertEqual(event.raw_event["service"], "sshd")

    def test_malformed_json_does_not_stop_parsing(self) -> None:
        log_file = Path("mixed.log")
        contents = (
            '{"timestamp":"2026-08-25T09:00:00Z","event_type":"login","outcome":"success"}\n'
            "not valid json\n"
        )
        with patch.object(Path, "read_text", return_value=contents):
            parser = LogParser()
            events = parser.parse_file(log_file)

        self.assertEqual(len(events), 1)
        self.assertEqual(len(parser.errors), 1)
        self.assertEqual(parser.errors[0].line_number, 2)

    def test_all_simulated_logs_are_processed(self) -> None:
        report = LogParser().parse_with_report(self.log_directory)

        self.assertEqual(len(report.events), 56)
        self.assertEqual(report.errors, [])
        self.assertEqual({event.log_source for event in report.events}, {
            "application.log", "network.log", "ssh_auth.log", "windows_security.log"
        })


if __name__ == "__main__":
    unittest.main()
