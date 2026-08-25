"""Offline tests for local knowledge ingestion, ChromaDB, and prompt boundaries."""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from detection.detector import SecurityDetector  # noqa: E402
from investigation.correlation import IncidentCorrelator  # noqa: E402
from investigation.risk import IncidentRiskAssessor  # noqa: E402
from llm.client import LiteLLMInvestigator  # noqa: E402
from logs.parser import LogParser  # noqa: E402
from rag.ingest import chunk_documents, load_knowledge_documents  # noqa: E402
from rag.retriever import ChromaKnowledgeStore, EMBEDDING_DIMENSION, LocalHashingEmbedder  # noqa: E402


class LocalRAGTests(unittest.TestCase):
    """Verify the complete local RAG path without an external LLM API."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.documents = load_knowledge_documents(PROJECT_ROOT / "data" / "knowledge_base")
        cls.chunks = chunk_documents(cls.documents)
        cls.store = ChromaKnowledgeStore(collection_name="test_local_cybersecurity_knowledge")
        cls.store.index(cls.chunks)

    def test_knowledge_documents_are_loaded(self) -> None:
        self.assertEqual(len(self.documents), 7)
        self.assertTrue(all(document.topic for document in self.documents))

    def test_documents_are_chunked(self) -> None:
        self.assertGreater(len(self.chunks), len(self.documents))
        self.assertTrue(all(chunk.chunk_id and chunk.source_file for chunk in self.chunks))

    def test_local_embeddings_are_generated(self) -> None:
        vector = LocalHashingEmbedder().embed(["ssh authentication investigation"])[0]
        self.assertEqual(len(vector), EMBEDDING_DIMENSION)
        self.assertNotEqual(sum(abs(value) for value in vector), 0)

    def test_vector_store_is_created(self) -> None:
        self.assertEqual(self.store.collection.count(), len(self.chunks))

    def test_relevant_knowledge_is_retrieved(self) -> None:
        results = self.store.retrieve("multiple failed SSH login attempts and successful login")
        self.assertTrue(results)
        self.assertEqual(results[0].source_file, "ssh_brute_force.md")

    def test_retrieval_returns_metadata(self) -> None:
        result = self.store.retrieve("encoded PowerShell investigation")[0]
        self.assertEqual(result.query, "encoded PowerShell investigation")
        self.assertTrue(result.source_file and result.topic and result.chunk_id)

    def test_retrieval_works_without_external_llm(self) -> None:
        results = self.store.retrieve("network port scanning reconnaissance")
        self.assertTrue(results)
        self.assertEqual(results[0].source_file, "network_reconnaissance.md")

    def test_empty_or_invalid_queries_are_handled_gracefully(self) -> None:
        self.assertEqual(self.store.retrieve(""), [])
        self.assertEqual(self.store.retrieve("   "), [])
        self.assertEqual(self.store.retrieve("valid query", limit=0), [])

    def test_llm_prompt_distinguishes_evidence_from_knowledge(self) -> None:
        events = LogParser().parse_directory(PROJECT_ROOT / "data" / "logs")
        alerts = SecurityDetector().detect(events)
        incident = IncidentCorrelator().correlate(alerts, events)[0]
        risk = IncidentRiskAssessor().assess([incident], alerts)[0]
        knowledge = self.store.retrieve("SSH brute force investigation", limit=1)
        prompt = LiteLLMInvestigator().generate_prompt(incident, risk, knowledge)[1]["content"]
        self.assertIn("OBSERVED INCIDENT EVIDENCE", prompt)
        self.assertIn("RETRIEVED SECURITY KNOWLEDGE", prompt)
        self.assertIn(knowledge[0].source_file, prompt)

    def test_incident_context_can_drive_retrieval(self) -> None:
        events = LogParser().parse_directory(PROJECT_ROOT / "data" / "logs")
        alerts = SecurityDetector().detect(events)
        incident = IncidentCorrelator().correlate(alerts, events)[0]
        results = self.store.retrieve_for_incident(incident)
        self.assertTrue(results)
        self.assertIn("ssh_brute_force.md", {result.source_file for result in results})


if __name__ == "__main__":
    unittest.main()
