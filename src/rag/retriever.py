"""Offline local embeddings and ChromaDB similarity retrieval."""

import hashlib
import math
import re
from pathlib import Path

import chromadb

from investigation.models import SecurityIncident
from rag.knowledge_base import KnowledgeChunk, RetrievedKnowledge


EMBEDDING_DIMENSION = 256
COLLECTION_NAME = "local_cybersecurity_knowledge"


class LocalHashingEmbedder:
    """A deterministic local bag-of-words embedding with no model download or API."""

    def embed(self, texts: list[str]) -> list[list[float]]:
        """Return normalized fixed-size vectors for supplied text."""
        vectors: list[list[float]] = []
        for text in texts:
            vector = [0.0] * EMBEDDING_DIMENSION
            for token in re.findall(r"[a-z0-9]+", text.lower()):
                digest = hashlib.sha256(token.encode("utf-8")).digest()
                index = int.from_bytes(digest[:4], "big") % EMBEDDING_DIMENSION
                vector[index] += 1.0 if digest[4] % 2 == 0 else -1.0
            magnitude = math.sqrt(sum(value * value for value in vector))
            vectors.append([value / magnitude for value in vector] if magnitude else vector)
        return vectors


class ChromaKnowledgeStore:
    """Persistent or in-memory ChromaDB storage using explicitly local embeddings."""

    def __init__(self, persistent_path: Path | None = None, collection_name: str = COLLECTION_NAME) -> None:
        self.client = (
            chromadb.PersistentClient(path=str(persistent_path))
            if persistent_path is not None
            else chromadb.EphemeralClient()
        )
        self.collection = self.client.get_or_create_collection(name=collection_name)
        self.embedder = LocalHashingEmbedder()

    def index(self, chunks: list[KnowledgeChunk]) -> int:
        """Upsert knowledge chunks and return the resulting collection count."""
        if not chunks:
            return self.collection.count()
        self.collection.upsert(
            ids=[chunk.chunk_id for chunk in chunks],
            documents=[chunk.text for chunk in chunks],
            metadatas=[{
                "source_file": chunk.source_file,
                "topic": chunk.topic,
                "chunk_id": chunk.chunk_id,
            } for chunk in chunks],
            embeddings=self.embedder.embed([chunk.text for chunk in chunks]),
        )
        return self.collection.count()

    def retrieve(self, query: str, limit: int = 3) -> list[RetrievedKnowledge]:
        """Return the most similar local knowledge chunks, or none for blank input."""
        if not query or not query.strip() or limit <= 0 or self.collection.count() == 0:
            return []
        results = self.collection.query(
            query_embeddings=self.embedder.embed([query]),
            n_results=min(limit, self.collection.count()),
            include=["documents", "metadatas", "distances"],
        )
        documents = results.get("documents", [[]])[0]
        metadata_items = results.get("metadatas", [[]])[0]
        distances = results.get("distances", [[]])[0]
        ids = results.get("ids", [[]])[0]
        return [
            RetrievedKnowledge(
                query=query,
                source_file=metadata["source_file"],
                topic=metadata["topic"],
                chunk_id=metadata.get("chunk_id", chunk_id),
                relevance_score=round(1 / (1 + distance), 4),
                retrieved_text=document,
            )
            for chunk_id, document, metadata, distance in zip(ids, documents, metadata_items, distances)
        ]

    def retrieve_for_incident(self, incident: SecurityIncident, limit: int = 3) -> list[RetrievedKnowledge]:
        """Retrieve guidance using only the selected incident's own observed context."""
        observed_text = " ".join(entry.description for entry in incident.timeline)
        query = f"{incident.title}. {incident.summary}. Observed events: {observed_text}"
        return self.retrieve(query, limit)
