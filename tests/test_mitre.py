"""Tests for deterministic, evidence-based MITRE technique mapping."""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from config import settings  # noqa: E402
from detection.detector import SecurityDetector  # noqa: E402
from investigation.correlation import IncidentCorrelator  # noqa: E402
from logs.parser import LogParser  # noqa: E402
from mitre.mapper import MitreMapper  # noqa: E402


class MitreMapperTests(unittest.TestCase):
    """Validate supported mappings, evidence preservation, and deterministic output."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.events = LogParser().parse_directory(PROJECT_ROOT / "data" / "logs")
        alerts = SecurityDetector().detect(cls.events)
        cls.incidents = IncidentCorrelator().correlate(alerts, cls.events)
        cls.mapper = MitreMapper(settings.mitre_techniques_file)
        cls.mapped_incidents = cls.mapper.map_incidents(cls.incidents, cls.events)

    def _incident(self, text: str):
        return next(incident for incident in self.mapped_incidents if text in incident.title)

    def test_ssh_brute_force_maps_to_brute_force(self) -> None:
        technique_ids = {match.technique_id for match in self._incident("SSH").mitre_techniques}
        self.assertIn("T1110", technique_ids)

    def test_powershell_maps_to_powershell(self) -> None:
        technique_ids = {match.technique_id for match in self._incident("PowerShell").mitre_techniques}
        self.assertIn("T1059.001", technique_ids)

    def test_network_reconnaissance_maps_to_network_service_discovery(self) -> None:
        technique_ids = {match.technique_id for match in self._incident("Reconnaissance").mitre_techniques}
        self.assertIn("T1046", technique_ids)

    def test_evidence_event_ids_are_preserved(self) -> None:
        brute_force = next(match for match in self._incident("SSH").mitre_techniques if match.technique_id == "T1110")
        self.assertIn("ssh_auth.log:3", brute_force.evidence_event_ids)

    def test_unsupported_outbound_activity_is_not_mapped(self) -> None:
        self.assertEqual(self._incident("Outbound").mitre_techniques, [])

    def test_technique_confidence_is_bounded(self) -> None:
        matches = [match for incident in self.mapped_incidents for match in incident.mitre_techniques]
        self.assertTrue(all(0 <= match.confidence <= 100 for match in matches))

    def test_technique_ids_come_from_curated_data(self) -> None:
        curated_ids = set(self.mapper.techniques)
        mapped_ids = {match.technique_id for incident in self.mapped_incidents for match in incident.mitre_techniques}
        self.assertTrue(mapped_ids <= curated_ids)

    def test_mapping_is_deterministic(self) -> None:
        repeated = self.mapper.map_incidents(self.incidents, self.events)
        self.assertEqual(
            [incident.mitre_techniques for incident in self.mapped_incidents],
            [incident.mitre_techniques for incident in repeated],
        )


if __name__ == "__main__":
    unittest.main()
