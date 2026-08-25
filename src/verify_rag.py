"""Offline verification for the Phase 8 local RAG pipeline."""

from config import settings
from rag.ingest import chunk_documents, load_knowledge_documents
from rag.retriever import ChromaKnowledgeStore


QUERIES = (
    "investigation after multiple failed SSH logins followed by successful login",
    "suspicious encoded PowerShell followed by account creation",
    "network reconnaissance and port scanning investigation",
)


def main() -> int:
    """Build/update the local ChromaDB store and display example retrievals."""
    documents = load_knowledge_documents(settings.knowledge_base_directory)
    chunks = chunk_documents(documents)
    store = ChromaKnowledgeStore(settings.chroma_directory)
    indexed_count = store.index(chunks)
    print("Embedding/vector store: deterministic local hashing embeddings + ChromaDB")
    print(f"Knowledge documents: {len(documents)}")
    print(f"Knowledge chunks: {len(chunks)}")
    print(f"Indexed chunks: {indexed_count}")
    successful_queries = 0
    for query in QUERIES:
        results = store.retrieve(query)
        successful_queries += int(bool(results))
        print(f"\nQuery: {query}")
        for item in results:
            print(f"- {item.source_file} | {item.topic} | score={item.relevance_score}")
            print(f"  {item.retrieved_text[:180].replace(chr(10), ' ')}...")
    print(f"\nSuccessful retrieval demonstrations: {successful_queries}/{len(QUERIES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
