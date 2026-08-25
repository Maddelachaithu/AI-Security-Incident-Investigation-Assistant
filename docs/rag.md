# RAG

Markdown files in `data/knowledge_base/` are loaded as `KnowledgeDocument` objects and split into overlapping `KnowledgeChunk` records with source and topic metadata. The chunks are indexed in the local `chroma_db/` store using the project's local embedding approach.

Each incident retrieves up to three relevant chunks. Retrieval is advisory security knowledge, not incident evidence. The API and dashboard preserve that distinction, and prompts explicitly tell the optional LLM not to treat retrieved guidance as an observed event.

RAG works offline and does not require an LLM API key.
