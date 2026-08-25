"""Entry point for the AI Security Incident Investigation Assistant.

Phase 1 verifies that the local project environment and planned data locations are
ready. Log parsing and incident detection will be added in later phases.
"""

from config import settings


def check_project_setup() -> bool:
    """Print the current configuration and verify required directories exist."""
    required_directories = (settings.logs_directory, settings.knowledge_base_directory)
    missing_directories = [path for path in required_directories if not path.is_dir()]

    print("AI Security Incident Investigation Assistant")
    print("Phase 1: project setup verification")
    print(f"Project root: {settings.project_root}")
    print(f"Logs directory: {settings.logs_directory}")
    print(f"Knowledge base directory: {settings.knowledge_base_directory}")
    print(f"LLM configured: {'yes' if settings.llm_configured else 'no'}")

    if missing_directories:
        print("\nSetup check failed. Missing directories:")
        for directory in missing_directories:
            print(f"- {directory}")
        return False

    print("\nSetup check passed. The project is ready for Phase 2 simulated logs.")
    return True


if __name__ == "__main__":
    raise SystemExit(0 if check_project_setup() else 1)
