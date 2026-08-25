# Architecture

The application is a deterministic investigation pipeline with optional AI analysis:

```text
JSONL logs -> parser -> normalized events -> detector -> alerts
           -> correlator -> incidents -> risk -> MITRE mapping
           -> local Chroma retrieval -> optional LiteLLM report
           -> FastAPI -> Streamlit dashboard
```

`InvestigationPipeline` orchestrates the existing components. Detection, correlation, risk scoring, and MITRE mapping are deterministic. RAG provides general guidance and is represented separately from observed evidence. FastAPI serializes the pipeline for read-only dashboard access.

The API accepts only project-local investigation directories and performs no remediation or command execution.
