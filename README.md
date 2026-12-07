# SentriOps — Phases 1–6

SentriOps is an evidence-driven Agentic Engineering / SRE Incident Resolution project.

- **Phase 1 (Engineering Environment):** Containerized FastAPI + PostgreSQL setup with structured logging, health checks, Pytest suite, and reversible incident scripts.
- **Phase 2 (Incident Detection & Evidence Collection):** Deterministic monitoring rules, fingerprint-based deduplication, factual evidence collection with secret redaction, PostgreSQL persistence (`incidents` & `evidence` tables), and inspection APIs.
- **Phase 3 (SIE + Gemini Integration Foundation):** Official `sie-sdk` embedding/reranking boundary, deterministic evidence indexing (`indexed_evidence`), official `google-genai` limited evidence-grounded analysis (`incident_analyses`), and `/ai/*` APIs.
- **Phase 4 (Evidence-Grounded Incident Diagnosis Agent):** Controlled diagnosis pipeline (`POST /diagnosis/{id}`, `GET /diagnosis/{id}`, `GET /diagnosis/{id}/history`), separation of observed facts/inferences/hypotheses/unknowns, strict DB evidence & certainty validation, preserved diagnosis history (`incident_diagnoses`), and reproducible evaluation.
- **Phase 5 (MCP Tool Integration & Controlled Execution):** Official `mcp` Python SDK server & client (`MCPServer`, `stdio` / `inprocess` transports), allowlisted read-only tools (`GET /tools`, `/investigation/{id}/run`, `/investigation/{id}`, `/investigation/{id}/executions`), and persisted audit trails (`investigations`, `tool_executions`).
- **Phase 6 (Safety, Human Approval & Audit Framework):** Server-side `SafetyPolicyService` (`READ_ONLY`, `LOW_RISK`, `MUTATING`, `HIGH_RISK`, `BLOCKED`), human approval workflow with argument-hash integrity & TTL (`/approvals/*`), execution gate in `ToolExecutionService`, and SHA-256 hash-linked `audit_ledger` (`/audit`, `/audit/verify`).

> **Scope:** Phases 1–6 establish safe, human-approved, auditable engineering operations. Phase 7 will cover controlled remediation and post-action verification.

## Project Structure

```text
sentriops/
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                        # FastAPI app, lifespan, 5xx middleware
│   │   ├── config.py                      # Validated environment & threshold settings
│   │   ├── database.py                    # PostgreSQL connection & SELECT 1 probe
│   │   ├── logging_config.py              # Structured logging, ring buffer, secret redaction
│   │   ├── metrics.py                     # In-memory HTTP 5xx tracker
│   │   ├── migrations.py                  # Versioned SQL migration runner
│   │   ├── models/
│   │   │   ├── __init__.py
│   │   │   └── incident.py                # Pydantic schemas for incidents, evidence, monitoring
│   │   ├── repositories/
│   │   │   ├── __init__.py
│   │   │   └── incident_repository.py     # PostgreSQL + DB-outage buffer persistence
│   │   ├── routes/
│   │   │   ├── __init__.py
│   │   │   ├── health.py                  # GET /health
│   │   │   ├── incidents.py               # GET /incidents, /{id}, /{id}/evidence
│   │   │   └── monitoring.py              # POST /monitoring/run, GET /monitoring/status
│   │   └── services/
│   │       ├── __init__.py
│   │       ├── health_service.py          # Application + DB health evaluation
│   │       ├── evidence_service.py        # Factual evidence collector & sanitizer
│   │       └── monitoring_service.py      # Non-overlapping monitoring & detection engine
│   ├── migrations/
│   │   └── 001_create_incidents_and_evidence.sql
│   ├── tests/                             # Phase 1 & Phase 2 Pytest suites
│   ├── requirements.txt
│   └── Dockerfile
├── scripts/
│   ├── compose_helper.py                  # Allowlisted Docker Compose wrapper
│   ├── inject_incident.py                 # Controlled incident injection
│   └── reset_incident.py                  # Reversible recovery script
├── logs/                                  # Mounted host log & pending buffer directory
├── docs/
│   ├── PHASE_1_ARCHITECTURE.md
│   ├── PHASE_1_SETUP.md
│   └── PHASE_2_INCIDENT_DETECTION.md
├── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

## Quick Start

1. Copy `.env.example` to `.env`:
   ```bash
   cd sentriops
   cp .env.example .env
   ```
   *(Note: `.env.example` sets `POSTGRES_HOST_PORT=5433` so it does not conflict if another local PostgreSQL instance already uses host port `5432`.)*
2. Build and start PostgreSQL + FastAPI:
   ```bash
   docker-compose up -d --build
   ```
3. Run database migrations (also verified automatically on API startup):
   ```bash
   docker-compose exec api python -m app.migrations
   ```
4. Verify endpoints:
   ```bash
   curl -i http://localhost:8000/
   curl -i http://localhost:8000/health
   curl -i http://localhost:8000/monitoring/status
   curl -X POST http://localhost:8000/monitoring/run
   curl -i http://localhost:8000/incidents
   ```
5. Start and open the Phase 8 Web Dashboard (`frontend/`):
   ```bash
   cd frontend
   copy .env.example .env
   npm install
   npm run dev
   ```
   Open `http://127.0.0.1:5173` in a browser (with the backend running on `http://localhost:8000`).

6. Run backend & frontend tests:
   ```bash
   docker-compose exec api pytest -v
   docker-compose exec -e RUN_LIVE_DB_TEST=1 api pytest -v
   cd frontend && npm test && npm run build
   ```

## Service Testing Module

SentriOps includes an authorized **Service Testing** workflow integrated with Human Approvals, Audit Ledger, Incident Management, SIE retrieval, Gemini diagnosis, and the MCP tool allowlist:

- **Authorization & SSRF Guardrails:** Targets registered via `POST /service-testing/services` require `ownership_confirmed=true`, reject cloud metadata / private / loopback IPs unless explicitly allowlisted, and create a pending Phase 6 approval request (`authorize_service_target`). Executing checks (`POST /service-testing/services/{service_id}/run`) is blocked (`403`) until human approval is granted in the **Human Approval Queue**, and can be revoked anytime via `POST /service-testing/services/{service_id}/revoke`.
- **Safe Non-Destructive Checks:** Performs bounded read-only health checks, HTTP status verification, round-trip latency measurements, and HTTPS SSL certificate expiry inspection persisted in PostgreSQL (`monitored_services` and `service_test_runs` via migration `007_create_service_testing.sql`).
- **Incident & AI Integration:** Failed or degraded runs automatically upsert an open incident, store factual `service_check_result` evidence, invoke SIE indexing/retrieval + Gemini diagnosis (`auto_diagnose_on_failure`), and resolve open incidents when checks recover.
- **MCP Allowlist:** Exposes `run_registered_service_test` (`READ_ONLY`) strictly for already-authorized targets.
- **Dashboard Navigation:** Accessible under **Service Testing** (`/service-testing`) immediately below **System Status** in the left navigation rail.

## Documentation

- [Phase 1 Architecture](docs/PHASE_1_ARCHITECTURE.md)
- [Phase 1 Setup & Operations Guide](docs/PHASE_1_SETUP.md)
- [Phase 2 Incident Detection & Evidence Collection](docs/PHASE_2_INCIDENT_DETECTION.md)
- [Phase 3 SIE + Gemini Integration Foundation](docs/PHASE_3_AI_INTEGRATION.md)
- [Phase 4 Evidence-Grounded Incident Diagnosis Agent](docs/PHASE_4_DIAGNOSIS_AGENT.md)
- [Phase 5 MCP Tool Integration & Controlled Execution](docs/PHASE_5_MCP_TOOL_EXECUTION.md)
- [Phase 6 Safety Policy, Human Approval & Audit Framework](docs/PHASE_6_SAFETY_APPROVAL_AUDIT.md)
- [Phase 7 Controlled Remediation & Recovery Verification](docs/PHASE_7_REMEDIATION_VERIFICATION.md)
- [Phase 8 Dashboard & Agent Observability](docs/PHASE_8_DASHBOARD.md)
