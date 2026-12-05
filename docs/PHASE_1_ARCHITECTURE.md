# SentriOps — Phase 1 Architecture

This document explains how the Phase 1 engineering environment works in simple terms. Phase 1 provides a clean, containerized backend and database that can be started, monitored, intentionally broken, and restored.

## 1. Components and Responsibilities

| Component | Location | Responsibility |
| --- | --- | --- |
| **FastAPI Backend (`api`)** | `backend/app/` | Serves HTTP endpoints (`GET /` and `GET /health`), validates environment settings, checks PostgreSQL connectivity, and writes structured logs. |
| **PostgreSQL Database (`postgres`)** | `docker-compose.yml` | Runs PostgreSQL 16 in a container with persistent storage (`postgres_data` volume) so data is kept across restarts. |
| **Incident Scripts** | `scripts/` | Safely simulate failures (`inject_incident.py`) and restore the system (`reset_incident.py`) without deleting volumes or user data. |
| **Application Logs** | `logs/` | Stores rotating log files (`sentriops.log`) mapped from inside the `api` container (`/app/logs`) to your host machine. |
| **Pytest Suite** | `backend/tests/` | Verifies endpoints, health-check failure behavior, configuration validation, database checks, and incident script safety. |

### Inside `backend/app/`

- **`config.py`**: Loads settings from `.env` / environment variables using Pydantic. Rejects invalid ports, missing passwords, or unknown log levels on startup.
- **`logging_config.py`**: Formats every log line with timestamp, level, service name (`api`), and message—while automatically masking passwords and connection-string secrets.
- **`database.py`**: Opens a short-lived PostgreSQL connection using `psycopg` and runs `SELECT 1`. If the database is unreachable, it logs a sanitized error and reports `disconnected`.
- **`services/health_service.py`**: Combines application info and database check results into a clear status (`healthy` with HTTP `200`, or `unhealthy` with HTTP `503`).
- **`routes/health.py` & `main.py`**: Expose `GET /` and `GET /health` and handle lifecycle startup/shutdown logging.

## 2. How FastAPI Communicates with PostgreSQL

When Docker Compose starts both containers, it automatically creates a private virtual network for them:

```text
[ Your Browser / curl ]
          |
          v  http://localhost:8000
+------------------------+         TCP port 5432          +-------------------------+
|   api container        |  -------------------------->   |   postgres container    |
|   (FastAPI + psycopg)  |     hostname: "postgres"       |   (PostgreSQL 16)       |
+------------------------+                                +-------------------------+
          |                                                           |
          v                                                           v
   ./logs/sentriops.log                               Docker volume: postgres_data
```

- Inside Docker, the `api` container connects to `POSTGRES_HOST=postgres` and `POSTGRES_PORT=5432`. Docker's built-in DNS resolves the name `postgres` to the database container.
- Your host machine can also reach PostgreSQL on `localhost:5432` (for local tools or `psql`) and the API on `localhost:8000`.
- Credentials (`POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`) are read from `.env` and are never hardcoded in source code.

## 3. How Docker Compose Runs the Environment

`docker-compose.yml` coordinates both containers:

1. **Starts `postgres` first** with a Docker `healthcheck` (`pg_isready`).
2. **Waits until `postgres` is healthy**: `api` uses `depends_on: postgres: condition: service_healthy`, so FastAPI does not start until PostgreSQL is ready to accept connections.
3. **Preserves data**: `postgres_data` is a named Docker volume attached to `/var/lib/postgresql/data`. Stopping or restarting containers does **not** erase database data.
4. **No silent auto-repair**: Both services use `restart: "no"` so that when an incident is injected, the failure stays visible for investigation until you explicitly restore it.

## 4. How Logs and Health Checks Work

### Structured Logs

Logs follow this consistent format:

```text
2026-12-02 10:30:00 ERROR api Database connection failed for target postgres:5432/sentri_ops: Database connection refused (OperationalError)
```

Logs go to two places simultaneously:
1. **Container stdout** (viewable with `docker-compose logs -f api`).
2. **Host file** (`./logs/sentriops.log`, automatically rotated at 5 MB).

A built-in `SensitiveDataFilter` redacts passwords and credential patterns before any log line is written.

### Health Checks

- **`GET /health` (Application-level)**: Every time you call `/health`, the API runs `SELECT 1` against PostgreSQL.
  - Database reachable -> HTTP `200` with `{"status": "healthy", "application": "sentriops", "database": "connected"}`.
  - Database unavailable -> HTTP `503` with `{"status": "unhealthy", "application": "sentriops", "database": "disconnected", "detail": "..."}`.
- **Docker Container Health Checks**:
  - `postgres` runs `pg_isready` every 5 seconds.
  - `api` probes `http://127.0.0.1:8000/health` every 10 seconds, so `docker-compose ps` also reflects when the service becomes unhealthy.
