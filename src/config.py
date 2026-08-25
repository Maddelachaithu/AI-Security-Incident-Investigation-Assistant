"""Central configuration loaded from environment variables.

Secrets are never stored in source code. Future LLM work will read optional
provider settings from the local .env file.
"""

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    """Paths and optional LLM settings used throughout the application."""

    project_root: Path = PROJECT_ROOT
    logs_directory: Path = PROJECT_ROOT / "data" / "logs"
    knowledge_base_directory: Path = PROJECT_ROOT / "data" / "knowledge_base"
    chroma_directory: Path = PROJECT_ROOT / "chroma_db"
    mitre_techniques_file: Path = PROJECT_ROOT / "data" / "knowledge_base" / "mitre_techniques.json"
    llm_provider: str | None = os.getenv("LLM_PROVIDER") or None
    llm_model: str | None = os.getenv("LLM_MODEL") or None
    llm_api_key: str | None = os.getenv("LLM_API_KEY") or None

    @property
    def llm_configured(self) -> bool:
        """Return true when a model and API key are available for LiteLLM."""
        return bool(self.llm_model and self.llm_api_key)


settings = Settings()
