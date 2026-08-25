# AI Security Incident Investigation Assistant

## Overview

This local prototype turns simulated security logs into normalized events, detections, correlated incidents, explainable risk assessments, evidence-based MITRE ATT&CK mappings, retrieved guidance, and optional AI investigation reports.

## Problem Statement

Security analysts often need to connect scattered log records, prioritize the resulting incidents, and preserve the distinction between observed evidence and analyst inference. This project demonstrates that workflow with deterministic, inspectable components and an optional LLM layer.

## Features

- Security log ingestion and event normalization
- Rule-based threat detection and incident correlation
- Investigation timelines and explainable risk scoring
- Curated MITRE ATT&CK mapping
- Local RAG-based cybersecurity knowledge retrieval
- Optional LiteLLM integration and AI-assisted investigation
- FastAPI REST API and Streamlit SOC dashboard

## Architecture

```text
Security Logs
		|
	Parser
		|
Normalized Events
		|
 Detection
		|
	Alerts
		|
 Correlation
		|
Risk Assessment
		|
	MITRE + RAG
		|
		LLM
		|
Investigation Report
		|
	FastAPI
		|
SOC Dashboard
```

## Technology Stack

Python, FastAPI, Uvicorn, Streamlit, Pydantic, LiteLLM, ChromaDB, Pandas, Requests, and python-dotenv.

## Project Structure

- `src/` contains pipeline, parsing, detection, investigation, MITRE, RAG, LLM, and API modules.
- `data/logs/` contains simulated JSON Lines security logs.
- `data/knowledge_base/` contains curated Markdown guidance and MITRE data.
- `dashboard/` contains the Streamlit app and API client.
- `tests/` contains the unittest suite.
- `docs/` contains concise architecture and component documentation.

## Installation

From Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Running the Project

Start the API in one terminal:

```powershell
python -m uvicorn src.api.app:app --reload
```

Start the dashboard in another:

```powershell
streamlit run dashboard/app.py
```

## API

- `GET /health` checks service health.
- `GET /api/incidents` lists correlated incidents.
- `GET /api/incidents/{incident_id}` returns incident evidence and analysis context.
- `GET /api/alerts` lists detection alerts.
- `GET /api/events` lists normalized events.
- `GET /api/stats` returns aggregate counts.
- `POST /api/investigate` runs the pipeline for project-local log and knowledge directories.

Interactive OpenAPI documentation is available at `/docs` while FastAPI is running.

## LLM Configuration

The LLM is optional. The deterministic pipeline and local RAG retrieval work without an external provider. To enable optional analysis, place values in an untracked `.env` file:

```text
LLM_MODEL=your-provider/model-name
LLM_API_KEY=your-api-key
```

Use placeholders in documentation and never commit real credentials.

## RAG

The application loads Markdown documents from `data/knowledge_base/`, splits them into metadata-preserving chunks, indexes them in the local Chroma store, and retrieves relevant guidance for each incident. Retrieved knowledge is kept separate from observed log evidence.

## MITRE ATT&CK

Mappings are produced by deterministic evidence patterns against the curated `mitre_techniques.json` subset. The LLM is instructed not to invent technique IDs.

## Security Considerations

The application is read-only and provides no automatic remediation. It never executes commands found in logs, and the LLM has no command execution tools. Secrets are loaded from environment variables, API errors do not return provider details, and evidence, retrieved knowledge, and inference remain separate. API investigation paths are restricted to the project directory.

## Testing

```powershell
python -m unittest discover -s tests -v
python src/final_verification.py
```

## Limitations

The dataset and knowledge base are simulated and curated. Embeddings use a local prototype approach, LLM analysis is optional, there is no production SIEM integration or authentication, and the system does not perform autonomous response.

## Future Improvements

Potential follow-up work includes real SIEM connectors, stronger embeddings, a larger knowledge base, authentication/RBAC, production deployment, real-time streaming, and an analyst feedback loop.

## License

No license file is currently included. Add a license before publishing or distributing the project.
