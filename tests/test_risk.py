"""Tests for deterministic Phase 6 incident risk assessment."""

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from detection.detector import SecurityDetector  # noqa: E402
from investigation.correlation import IncidentCorrelator  # noqa: E402
from investigation.models import SecurityIncident, TimelineEntry  # noqa: E402
from investigation.risk import IncidentRiskAssessor  # noqa: E402
from logs.parser import LogParser  # noqa: E402


class IncidentRiskTests(unittest.TestCase):
    """Verify scoring, confidence, explanations, and priorities."""

    @classmethod
    def setUpClass(cls) -> None:
        events = LogParser().parse_directory(PROJECT_ROOT / "data" / "logs")
        cls.alerts = SecurityDetector().detect(events)
        cls.incidents = IncidentCorrelator().correlate(cls.alerts, events)
        cls.assessments = IncidentRiskAssessor().assess(cls.incidents, cls.alerts)
        cls.by_id = {assessment.incident_id: assessment for assessment in cls.assessments}

    def _assessment_for_title(self, text: str):
        incident = next(incident for incident in self.incidents if text in incident.title)
        return self.by_id[incident.incident_id]

    def test_ssh_risk_is_higher_than_outbound_risk(self) -> None:
        ssh = self._assessment_for_title("SSH")
        outbound = self._assessment_for_title("Outbound")
        self.assertGreater(ssh.risk_score, outbound.risk_score)

    def test_critical_scores_are_capped_at_100(self) -> None:
        critical = [assessment for assessment in self.assessments if assessment.risk_level == "critical"]
        self.assertTrue(critical)
        self.assertTrue(all(assessment.risk_score <= 100 for assessment in critical))

    def test_low_risk_activity_is_not_critical_without_evidence(self) -> None:
        timestamp = datetime(2026, 8, 25, tzinfo=timezone.utc)
        low_incident = SecurityIncident(
            incident_id="INC-TEST-LOW",
            title="Low evidence activity",
            severity="low",
            confidence=0.10,
            first_seen=timestamp,
            last_seen=timestamp,
            alert_ids=[],
            event_ids=["test:1"],
            source_ips=[], destination_ips=[], affected_hosts=[], usernames=[],
            summary="Minimal evidence.", evidence=["test:1"],
            timeline=[TimelineEntry(timestamp=timestamp, event_id="test:1", event_type="test", description="Minimal event")],
        )
        assessment = IncidentRiskAssessor().assess([low_incident], [])[0]
        self.assertNotEqual(assessment.risk_level, "critical")

    def test_risk_levels_match_score_ranges(self) -> None:
        for assessment in self.assessments:
            if assessment.risk_score >= 75:
                self.assertEqual(assessment.risk_level, "critical")
            elif assessment.risk_score >= 50:
                self.assertEqual(assessment.risk_level, "high")
            elif assessment.risk_score >= 25:
                self.assertEqual(assessment.risk_level, "medium")
            else:
                self.assertEqual(assessment.risk_level, "low")

    def test_confidence_is_a_percentage(self) -> None:
        self.assertTrue(all(0 <= assessment.confidence <= 100 for assessment in self.assessments))

    def test_contributing_factors_and_explanation_exist(self) -> None:
        ssh = self._assessment_for_title("SSH")
        self.assertTrue(ssh.contributing_factors)
        self.assertIn("rated", ssh.explanation)

    def test_recommended_priority_matches_risk_level(self) -> None:
        expected = {"critical": "Immediate", "high": "High", "medium": "Normal", "low": "Low"}
        for assessment in self.assessments:
            self.assertEqual(assessment.recommended_priority, expected[assessment.risk_level])


if __name__ == "__main__":
    unittest.main()
