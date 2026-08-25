"""Tests for deterministic Phase 5 incident correlation."""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from detection.detector import SecurityDetector  # noqa: E402
from investigation.correlation import IncidentCorrelator  # noqa: E402
from logs.parser import LogParser  # noqa: E402


class IncidentCorrelationTests(unittest.TestCase):
    """Verify evidence-based grouping and timeline construction."""

    @classmethod
    def setUpClass(cls) -> None:
        events = LogParser().parse_directory(PROJECT_ROOT / "data" / "logs")
        alerts = SecurityDetector().detect(events)
        cls.alerts = alerts
        cls.incidents = IncidentCorrelator().correlate(alerts, events)

    def _incident_with_rule(self, rule_id: str):
        alert = next(alert for alert in self.alerts if alert.rule_id == rule_id)
        return next(incident for incident in self.incidents if alert.alert_id in incident.alert_ids)

    def test_related_ssh_alerts_are_correlated(self) -> None:
        incident = self._incident_with_rule("DET-SSH-001")
        self.assertIn("DET-PRIV-001-ssh_auth.log-3", incident.alert_ids)
        self.assertEqual(incident.severity, "high")

    def test_powershell_and_account_creation_are_correlated(self) -> None:
        incident = self._incident_with_rule("DET-PS-001")
        self.assertEqual(len(incident.alert_ids), 2)
        self.assertIn("DET-ACCOUNT-001-windows_security.log-5", incident.alert_ids)

    def test_unrelated_network_alerts_are_not_merged(self) -> None:
        reconnaissance = self._incident_with_rule("DET-NET-RECON-001")
        outbound = self._incident_with_rule("DET-NET-OUTBOUND-001")
        self.assertNotEqual(reconnaissance.incident_id, outbound.incident_id)

    def test_timeline_is_chronological(self) -> None:
        for incident in self.incidents:
            timestamps = [entry.timestamp for entry in incident.timeline]
            self.assertEqual(timestamps, sorted(timestamps))

    def test_original_event_ids_are_preserved(self) -> None:
        ssh_incident = self._incident_with_rule("DET-SSH-001")
        self.assertIn("ssh_auth.log:3", ssh_incident.event_ids)
        self.assertTrue(any(item.startswith("ssh_auth.log:3:") for item in ssh_incident.evidence))

    def test_incident_severity_is_derived_from_related_alerts(self) -> None:
        outbound = self._incident_with_rule("DET-NET-OUTBOUND-001")
        self.assertEqual(outbound.severity, "medium")

    def test_incident_ids_are_unique(self) -> None:
        incident_ids = [incident.incident_id for incident in self.incidents]
        self.assertEqual(len(incident_ids), len(set(incident_ids)))


if __name__ == "__main__":
    unittest.main()
