"""Tests for the end-to-end Phase 10 investigation pipeline."""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from investigation.pipeline import InvestigationPipeline  # noqa: E402


class InvestigationPipelineTests(unittest.TestCase):
    """Verify the orchestration layer reuses the working Phase 1-9 logic."""

    def test_pipeline_builds_incidents_and_risk_assessments(self) -> None:
        result = InvestigationPipeline().run(PROJECT_ROOT / "data" / "logs")
        self.assertEqual(len(result["events"]), 56)
        self.assertEqual(len(result["alerts"]), 6)
        self.assertEqual(len(result["incidents"]), 4)
        self.assertEqual(len(result["risk_assessments"]), 4)
        self.assertEqual(len(result["mitre_mappings"]), 4)
        self.assertEqual(len(result["knowledge_by_incident"]), 4)

    def test_pipeline_exposes_optional_ai_reports_without_api_key(self) -> None:
        result = InvestigationPipeline().run(PROJECT_ROOT / "data" / "logs")
        self.assertEqual(len(result["ai_reports"]), 4)
        self.assertTrue(all(report is None for report in result["ai_reports"].values()))


if __name__ == "__main__":
    unittest.main()
