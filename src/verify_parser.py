"""Command-line verification for the Phase 3 log parser."""

from config import settings
from logs.parser import LogParser


def main() -> int:
    """Parse the dataset and print a small, readable verification report."""
    report = LogParser().parse_with_report(settings.logs_directory)
    print(f"Parsed events: {len(report.events)}")
    print(f"Failed events: {len(report.errors)}")

    if report.errors:
        print("\nParsing errors:")
        for error in report.errors:
            print(f"- {error.file_name}, line {error.line_number}: {error.message}")

    print("\nNormalized event samples:")
    for event in report.events[:4]:
        print(event.model_dump_json(exclude={"raw_event"}))
    return 0 if not report.errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
