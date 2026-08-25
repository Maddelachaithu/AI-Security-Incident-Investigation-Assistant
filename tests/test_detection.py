"""Tests for deterministic Phase 4 security detection rules."""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from detection.detector import SecurityDetector  # noqa: E402
from logs.parser import LogParser  # noqa: E402


class SecurityDetectorTests(unittest.TestCase):
    """Confirm required suspicious patterns are detected from normalized events."""

    @classmethod
    def setUpClass(cls) -> None:
        log_directory = PROJECT_ROOT / "data" / "logs"
        cls.events = LogParser().parse_directory(log_directory)
        cls.alerts = SecurityDetector().detect(cls.events)

    def _alerts_for_rule(self, rule_id: str):
        return [alert for alert in self.alerts if alert.rule_id == rule_id]

    def test_ssh_brute_force_detection(self) -> None:
        alert = self._alerts_for_rule("DET-SSH-001")[0]
        self.assertEqual(alert.source_ip, "192.168.50.23")
        self.assertGreaterEqual(len(alert.event_ids), 4)

    def test_ssh_brute_force_followed_by_successful_login(self) -> None:
        alert = self._alerts_for_rule("DET-SSH-001")[0]
        self.assertEqual(alert.title, "Possible SSH Brute Force Followed by Login")
        self.assertEqual(alert.severity, "high")
        self.assertIn("ssh_auth.log:9", alert.event_ids)

    def test_suspicious_powershell_detection(self) -> None:
        alert = self._alerts_for_rule("DET-PS-001")[0]
        self.assertEqual(alert.severity, "high")
        self.assertIn("EncodedCommand", alert.evidence[0])

    def test_suspicious_account_creation(self) -> None:
        alert = self._alerts_for_rule("DET-ACCOUNT-001")[0]
        self.assertEqual(alert.severity, "high")
        self.assertIn("windows_security.log:7", alert.event_ids)

    def test_network_reconnaissance_detection(self) -> None:
        alert = self._alerts_for_rule("DET-NET-RECON-001")[0]
        self.assertEqual(alert.source_ip, "198.51.100.77")
        self.assertGreaterEqual(len(alert.event_ids), 5)

    def test_benign_activity_does_not_generate_critical_alerts(self) -> None:
        self.assertFalse(any(alert.severity == "critical" for alert in self.alerts))


if __name__ == "__main__":
    unittest.main()
