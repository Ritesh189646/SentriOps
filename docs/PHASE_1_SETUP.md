# SentriOps — Phase 1 Setup & Operations Guide

This guide walks you through starting, checking, breaking, testing, and restoring the Phase 1 engineering environment.

## 1. Prerequisites

- **Docker Desktop** (or Docker Engine + Docker Compose v2 / `docker-compose`)
- **Python 3.12+** (for running the incident scripts and optional local Pytest runs)
- **curl** (or a web browser / PowerShell `Invoke-RestMethod`) to check endpoints

> **Note on Compose commands:** Depending on your setup, you will use either `docker compose` (with a space) or `docker-compose` (with a hyphen). The examples below use `docker-compose`; replace with `docker compose` if you prefer the Docker CLI plugin.

## 2. Environment Setup

Move into the project folder:

```bash
cd sentriops
```

Create your local `.env` file from the template (skip if `.env` already exists):

- **macOS / Linux / Git Bash:**
  ```bash
  cp .env.example .env
  ```
- **Windows PowerShell:**
  ```powershell
  Copy-Item .env.example .env
  ```

Open `.env` and review the settings. For local development, `.env.example` provides safe placeholder values—never commit `.env` to git (it is already listed in `.gitignore`).

## 3. Start the System

Validate the Compose file, build the backend image, and start both containers in the background:

```bash
docker-compose config
docker-compose up -d --build
```

Check container status (wait until both `postgres` and `api` show `(healthy)`):

```bash
docker-compose ps
```

## 4. Check Application Health and Logs

Check the root endpoint:

```bash
curl -i http://localhost:8000/
```

Check the health endpoint:

```bash
curl -i http://localhost:8000/health
```

Expected healthy response (`HTTP 200`):

```json
{
  "status": "healthy",
  "application": "sentriops",
  "database": "connected"
}
```

View live application logs:

```bash
docker-compose logs -f api
```

You can also read the persisted log file at `logs/sentriops.log`.

## 5. Connect to PostgreSQL Directly

To open an interactive `psql` shell inside the running PostgreSQL container:

```bash
docker-compose exec postgres psql -U sentri_user -d sentri_ops
```

Inside `psql`, run `\dt` or `SELECT 1;` to test queries, and type `\q` to exit.

From a host database client (DBeaver, pgAdmin, etc.), connect using:
- **Host:** `localhost`
- **Port:** `5432`
- **Database, Username, Password:** values from your `.env` file

## 6. Simulate Incidents (Safe & Reversible)

You can preview any script action first by adding `--dry-run`.

### Incident 1: PostgreSQL Unavailable

Stop the PostgreSQL container without deleting volumes or data:

```bash
python scripts/inject_incident.py --scenario db-unavailable
```

Verify the failure:

```bash
curl -i http://localhost:8000/health
```

You should receive **`HTTP 503`** with `"status": "unhealthy"` and `"database": "disconnected"`, and see an `ERROR` entry in `logs/sentriops.log` / `docker-compose logs api`.

### Incident 2: Configuration Error

Back up `.env` to `.env.backup` and inject an invalid `POSTGRES_HOST` (or use `--fault invalid-port`), then recreate the `api` container so it loads the broken config:

```bash
python scripts/inject_incident.py --scenario config-error --fault invalid-host --restart-api
```

Verify the failure:

```bash
curl -i http://localhost:8000/health
```

You should receive **`HTTP 503`** reporting that the database host could not be resolved.

## 7. Restore the System (Recovery)

Run the recovery script to restore `.env` (if backed up), recreate `api` if needed, and start PostgreSQL:

```bash
python scripts/reset_incident.py --scenario all --restart-api
```

Or recover a single scenario:

- After Incident 1 (`db-unavailable`):
  ```bash
  python scripts/reset_incident.py --scenario db-unavailable
  ```
- After Incident 2 (`config-error`):
  ```bash
  python scripts/reset_incident.py --scenario config-error --restart-api
  ```

Wait a few seconds for PostgreSQL's health check to pass, then confirm recovery:

```bash
curl -i http://localhost:8000/health
```

You should see **`HTTP 200`** and `"status": "healthy"` again.

## 8. Stop the Environment (Without Losing Data)

```bash
docker-compose down
```

> **Important:** Avoid `docker-compose down -v` unless you intentionally want to wipe the `postgres_data` database volume.

## 9. Run Tests

### Option A: Inside the running API container (recommended)

```bash
docker-compose exec api pytest -v
```

To also run the live PostgreSQL connectivity test inside the container:

```bash
docker-compose exec -e RUN_LIVE_DB_TEST=1 api pytest -v
```

### Option B: Locally in a Python virtual environment

```bash
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux:        source .venv/bin/activate
pip install -r requirements.txt
pytest -v
```
