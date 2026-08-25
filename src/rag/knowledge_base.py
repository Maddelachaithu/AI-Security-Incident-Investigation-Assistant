"""Pydantic models for local knowledge documents and retrieval results."""

from pydantic import BaseModel, Field


class KnowledgeDocument(BaseModel):
    """One curated local cybersecurity knowledge document."""

    source_file: str
    topic: str
    text: str


class KnowledgeChunk(BaseModel):
    """A searchable portion of a local knowledge document."""

    chunk_id: str
    source_file: str
    topic: str
    text: str


class RetrievedKnowledge(BaseModel):
    """A knowledge chunk returned by local vector similarity search."""

    query: str
    source_file: str
    topic: str
    chunk_id: str
    relevance_score: float = Field(ge=0.0, le=1.0)
    retrieved_text: str
