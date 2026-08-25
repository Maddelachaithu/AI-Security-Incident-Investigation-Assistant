# API

Start the local service with:

```powershell
python -m uvicorn src.api.app:app --reload
```

Endpoints:

- `GET /health` returns service health.
- `GET /api/incidents` lists incident summaries.
- `GET /api/incidents/{incident_id}` returns one incident, timeline, evidence, risk, MITRE, RAG, and optional AI fields.
- `GET /api/alerts` returns detection alerts.
- `GET /api/events` returns normalized events.
- `GET /api/stats` returns aggregate counts.
- `POST /api/investigate` runs the pipeline. Optional `log_directory` and `knowledge_directory` values must resolve inside the project directory.

FastAPI's generated reference is available at `http://127.0.0.1:8000/docs`. The API is intended for local, read-only analyst use; it has no remediation or command execution endpoint.
