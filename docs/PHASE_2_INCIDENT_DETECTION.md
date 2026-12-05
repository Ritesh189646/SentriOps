# SentriOps — Phase 2: Incident Detection & Evidence Collection

This document explains how SentriOps monitors system health, detects failures without duplicate noise, collects factual evidence, and exposes incidents through the API.

## 1. How Monitoring Works

- When the FastAPI application starts, a lightweight background task runs a monitoring cycle every `MONITORING_INTERVAL_SECONDS` (default: `30` seconds).
- Blocking checks (database queries and log reads) run in a worker thread (`anyio.to_thread.run_sync`) so monitoring never freezes API requests.
- A non-blocking lock prevents overlapping monitoring cycles: if a cycle is already running, a concurrent `POST /monitoring/run` returns HTTP `409 Conflict`, and scheduled ticks skip cleanly.
- Monitoring is **strictly read-only**: it never restarts containers, edits `.env`, or executes shell commands.
- You can disable the background loop by setting `MONITORING_ENABLED=false` while still running manual cycles via `POST /monitoring/run`.

## 2. How an Incident Is Detected

Each monitoring cycle evaluates four deterministic rules using configurable thresholds from `.env`:

| Rule Fingerprint | Signal Checked | Trigger Condition | Severity |
| --- | --- | --- | --- |
| `postgres:connectivity_unavailable` | PostgreSQL `SELECT 1` probe | Database is unreachable | `critical` |
| `app:health_unhealthy` | Application health evaluation | Health status is unhealthy while DB is connected | `high` |
| `app:repeated_error_logs` | In-memory application log ring buffer | `ERROR`/`CRITICAL` count in `ERROR_LOG_WINDOW_SECONDS` >= `ERROR_LOG_THRESHOLD` | `high` |
| `app:http_5xx_spike` | HTTP response middleware metrics | 5xx count in `HTTP_5XX_WINDOW_SECONDS` >= `HTTP_5XX_THRESHOLD` | `high` |

When a previously active failure clears (for example, PostgreSQL responds again), the monitoring cycle marks the matching `open` incident as `resolved`, records `resolved_at`, and attaches a `recovery_verification` evidence item.

## 3. How Deduplication Works

Every rule uses a stable `fingerprint` (such as `postgres:connectivity_unavailable`):

- If **no** `open` incident exists for that fingerprint, the system creates a new incident row (`first_seen_at`, `last_seen_at`, `status="open"`) and collects initial evidence.
- If an `open` incident **already** exists for that fingerprint, no duplicate incident is created—only `last_seen_at` and `updated_at` are refreshed.
- PostgreSQL also enforces a partial unique index (`uq_incidents_open_fingerprint`) on `(fingerprint) WHERE status = 'open'` as database-level protection.

## 4. What Evidence Is Collected

When a new incident is created, the evidence collector gathers facts (never guesses or AI diagnoses) from four sources:

1. **`detection_summary`** (`incident_detector`): detection timestamp, incident type, severity, rule that fired, sanitized error messages, and safe database target (`host:port/db`).
2. **`health_snapshot`** (`health_service`): application health status (`healthy`/`unhealthy`), database connectivity (`connected`/`disconnected`), and sanitized failure detail.
3. **`application_logs`** (`log_collector`): recent lines from `LOG_FILE` (or the in-memory ring buffer), capped at `EVIDENCE_LOG_LINES`.
4. **`http_5xx_metrics`** (`request_metrics`): HTTP 5xx count and recent 5xx paths/timestamps in `HTTP_5XX_WINDOW_SECONDS`.

### Secret Redaction & Honest Missing-Source Handling

- Every log line, error message, and evidence payload passes through `sanitize_text` / `sanitize_structure`, replacing passwords, PostgreSQL DSN credentials, and Bearer tokens with `***`.
- If a source is unavailable (for example, a missing log file with an empty buffer), SentriOps records `{"available": false, "reason": "..."}` rather than fabricating data.

## 5. Where Evidence Is Stored

- **Primary storage (PostgreSQL):**
  - `incidents` table (`id`, `fingerprint`, `title`, `description`, `severity`, `status`, `source`, `first_seen_at`, `last_seen_at`, `resolved_at`, `created_at`, `updated_at`)
  - `evidence` table (`id`, `incident_id` foreign key -> `incidents.id`, `evidence_type`, `source`, `content` as `JSONB`, `collected_at`)
  - Schema changes are managed via versioned SQL scripts in `backend/migrations/` and tracked in `schema_migrations`.
- **Graceful outage buffer:**
  - If PostgreSQL itself is down when an incident is detected, the API buffers the incident and its evidence locally (in memory and `PENDING_INCIDENTS_FILE`, e.g., `/app/logs/pending_incidents.json`) so they are immediately visible via `/incidents`.
  - As soon as PostgreSQL comes back online, the repository flushes buffered records into PostgreSQL before marking the outage incident `resolved`.

## 6. How to Inspect Incidents Using the API

| Endpoint | Purpose |
| --- | --- |
| `GET /incidents` | List incidents (optional `?status=open` or `?status=resolved`, `?limit=50&offset=0`) |
| `GET /incidents/{incident_id}` | Fetch details for one incident |
| `GET /incidents/{incident_id}/evidence` | Fetch all evidence items collected for that incident |
| `POST /monitoring/run` | Manually trigger one monitoring cycle and return its summary |
| `GET /monitoring/status` | View monitoring config, running state, cycle count, and last run timestamp |

## 7. How to Trigger a Test Incident and Restore Afterward

1. **Ensure the stack is running and healthy:**
   ```bash
   docker-compose up -d --build
   curl -i http://localhost:8000/health
   ```
2. **Trigger Incident 1 (PostgreSQL unavailable):**
   ```bash
   python scripts/inject_incident.py --scenario db-unavailable
   ```
3. **Run one monitoring cycle manually:**
   ```bash
   curl -X POST http://localhost:8000/monitoring/run
   ```
4. **Inspect the created incident and collected evidence:**
   ```bash
   curl http://localhost:8000/incidents
   curl http://localhost:8000/incidents/<INCIDENT_ID>/evidence
   ```
5. **Restore PostgreSQL:**
   ```bash
   python scripts/reset_incident.py --scenario db-unavailable
   ```
6. **Confirm recovery (`status` becomes `resolved`):**
   ```bash
   curl -X POST http://localhost:8000/monitoring/run
   curl http://localhost:8000/incidents/<INCIDENT_ID>
   ```
