"""Load and chunk the small, curated local cybersecurity knowledge base."""

from pathlib import Path

from rag.knowledge_base import KnowledgeChunk, KnowledgeDocument


def load_knowledge_documents(directory: Path) -> list[KnowledgeDocument]:
    """Read local Markdown documents and derive their topics from first headings."""
    if not directory.is_dir():
        raise FileNotFoundError(f"Knowledge base directory not found: {directory}")
    documents: list[KnowledgeDocument] = []
    for path in sorted(directory.glob("*.md")):
        text = path.read_text(encoding="utf-8").strip()
        if not text:
            continue
        first_line = text.splitlines()[0].strip()
        topic = first_line.lstrip("# ").strip() or path.stem.replace("_", " ")
        documents.append(KnowledgeDocument(source_file=path.name, topic=topic, text=text))
    return documents


def chunk_documents(documents: list[KnowledgeDocument], chunk_size: int = 500, overlap: int = 80) -> list[KnowledgeChunk]:
    """Split documents into overlapping, metadata-preserving character chunks."""
    if chunk_size <= 0 or overlap < 0 or overlap >= chunk_size:
        raise ValueError("chunk_size must be positive and overlap must be smaller than chunk_size")
    chunks: list[KnowledgeChunk] = []
    for document in documents:
        start = 0
        index = 1
        while start < len(document.text):
            body = document.text[start:start + chunk_size].strip()
            if body:
                chunks.append(KnowledgeChunk(
                    chunk_id=f"{document.source_file}:{index}",
                    source_file=document.source_file,
                    topic=document.topic,
                    text=f"Topic: {document.topic}\n{body}",
                ))
            start += chunk_size - overlap
            index += 1
    return chunks
