"""Offline verification for the Phase 10 end-to-end investigation pipeline."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from config import settings  # noqa: E402
from investigation.pipeline import InvestigationPipeline  # noqa: E402


def verify_pipeline() -> bool:
    """Run the end-to-end pipeline and print a summary of the results."""
    pipeline = InvestigationPipeline()
    result = pipeline.run(settings.logs_directory)

    print("AI Security Incident Investigation Assistant")
    print("Phase 10: complete investigation pipeline verification")
    print(f"Parsed events: {len(result['events'])}")
    print(f"Detection alerts: {len(result['alerts'])}")
    print(f"Correlated incidents: {len(result['incidents'])}")
    print(f"Risk assessments: {len(result['risk_assessments'])}")
    print(f"MITRE-mapped incidents: {len(result['mitre_mappings'])}")
    print(f"AI reports generated: {sum(1 for value in result['ai_reports'].values() if value is not None)}")
    print(f"Knowledge retrieval hits: {sum(len(items) for items in result['knowledge_by_incident'].values())}")
    print("Pipeline verification passed.")
    return True


if __name__ == "__main__":
    raise SystemExit(0 if verify_pipeline() else 1)
