"""Official MCP SDK server exposing read-only allowlisted engineering tools."""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from mcp.server import MCPServer

from app.config import get_settings
from app.database import check_database_connection, get_connection
from app.logging_config import get_log_ring_buffer, sanitize_structure, sanitize_text
from app.repositories.incident_repository import get_incident_repository
from app.services.health_service import evaluate_health

mcp_server = MCPServer("sentriops-tools")

_BACKEND_ROOT = Path(__file__).resolve().parent.parent.parent


def _parse_log_timestamp(line: str) -> datetime | None:
    """Parse leading 'YYYY-MM-DD HH:MM:SS' timestamp from formatted log lines."""
    if len(line) < 19:
        return None
    try:
        dt = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


@mcp_server.tool()
def get_application_health() -> dict[str, Any]:
    """Return read-only FastAPI application health and PostgreSQL connectivity status."""
    settings = get_settings()
    status_code, report = evaluate_health(settings)
    db_status = check_database_connection(settings)
    return {
        "http_status": status_code,
        "application_status": report.status,
        "application": report.application,
        "database": db_status.status,
        "database_connected": db_status.connected,
        "detail": sanitize_text(report.detail or "", secrets=settings.get_all_secrets())
        if report.detail
        else None,
    }


@mcp_server.tool()
def get_incident_details(incident_id: str) -> dict[str, Any]:
    """Return read-only metadata, current status, and timestamps for an incident."""
    settings = get_settings()
    parsed_id = UUID(incident_id)
    repo = get_incident_repository()
    incident = repo.get_incident(settings, parsed_id)
    if incident is None:
        return {"found": False, "incident_id": str(parsed_id)}
    return {
        "found": True,
        "incident": incident.model_dump(mode="json"),
    }


@mcp_server.tool()
def get_incident_evidence(incident_id: str, limit: int = 20) -> dict[str, Any]:
    """Return bounded, sanitized Phase 2 evidence records for an incident."""
    settings = get_settings()
    parsed_id = UUID(incident_id)
    bounded_limit = max(1, min(limit, 50))
    repo = get_incident_repository()
    evidence = repo.list_evidence(settings, parsed_id)
    if evidence is None:
        return {"found": False, "incident_id": str(parsed_id), "items": []}

    secrets = settings.get_all_secrets()
    sliced = evidence[:bounded_limit]
    return {
        "found": True,
        "incident_id": str(parsed_id),
        "total_count": len(evidence),
        "returned_count": len(sliced),
        "items": [
            {
                "evidence_id": str(ev.id),
                "evidence_type": ev.evidence_type,
                "source": ev.source,
                "collected_at": ev.collected_at.isoformat(),
                "content": sanitize_structure(ev.content, secrets=secrets),
            }
            for ev in sliced
        ],
    }


@mcp_server.tool()
def get_recent_application_logs(
    limit: int = 30,
    minutes: int = 60,
    level: str = "ALL",
) -> dict[str, Any]:
    """Return recent sanitized application logs within a bounded time window."""
    settings = get_settings()
    secrets = settings.get_all_secrets()
    max_lines = min(max(1, limit), settings.investigation_max_log_lines)
    bounded_minutes = min(max(1, minutes), 1440)
    normalized_level = level.upper()
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=bounded_minutes)

    matched_lines: list[str] = []
    source = "in_memory_ring_buffer"

    if settings.log_file:
        log_path = Path(settings.log_file)
        if log_path.exists():
            source = str(log_path)
            try:
                raw_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                for line in raw_lines:
                    ts = _parse_log_timestamp(line)
                    if ts is not None and ts < cutoff:
                        continue
                    if normalized_level != "ALL" and f" {normalized_level} " not in line:
                        continue
                    matched_lines.append(sanitize_text(line, secrets=secrets))
            except OSError as exc:
                return {
                    "available": False,
                    "source": source,
                    "reason": f"Could not read log file ({type(exc).__name__})",
                    "lines": [],
                }

    if not matched_lines:
        entries = get_log_ring_buffer().recent_entries(limit=500)
        for entry in entries:
            if entry.timestamp < cutoff:
                continue
            if normalized_level != "ALL" and entry.level != normalized_level:
                continue
            matched_lines.append(sanitize_text(entry.formatted, secrets=secrets))

    tail = matched_lines[-max_lines:]
    return {
        "available": True,
        "source": source,
        "window_minutes": bounded_minutes,
        "level_filter": normalized_level,
        "line_count": len(tail),
        "lines": tail,
    }


@mcp_server.tool()
def run_predefined_diagnostic(check_name: str) -> dict[str, Any]:
    """Run one fixed allowlisted read-only diagnostic check with timeout and bounded output."""
    settings = get_settings()
    secrets = settings.get_all_secrets()

    if check_name == "database_ping":
        db_status = check_database_connection(settings)
        return {
            "check_name": check_name,
            "passed": db_status.connected,
            "database_status": db_status.status,
            "error": sanitize_text(db_status.error, secrets=secrets)
            if db_status.error
            else None,
        }

    if check_name == "migrations_status":
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT version, applied_at FROM schema_migrations ORDER BY version ASC;"
                    )
                    rows = cur.fetchall()
            return {
                "check_name": check_name,
                "passed": True,
                "applied_migrations": [
                    {"version": row[0], "applied_at": row[1].isoformat()} for row in rows
                ],
            }
        except Exception as exc:
            return {
                "check_name": check_name,
                "passed": False,
                "error": sanitize_text(f"Migration check failed ({type(exc).__name__})", secrets=secrets),
            }

    if check_name == "pytest_health_check":
        test_target = _BACKEND_ROOT / "tests" / "test_health.py"
        if not test_target.exists():
            return {
                "check_name": check_name,
                "passed": False,
                "error": "Predefined test file tests/test_health.py not found",
            }
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", str(test_target), "-q"],
                cwd=_BACKEND_ROOT,
                capture_output=True,
                text=True,
                timeout=settings.mcp_tool_timeout_seconds,
                shell=False,
                check=False,
            )
            combined = sanitize_text((proc.stdout + "\n" + proc.stderr).strip(), secrets=secrets)
            return {
                "check_name": check_name,
                "passed": proc.returncode == 0,
                "exit_code": proc.returncode,
                "output_tail": "\n".join(combined.splitlines()[-20:]),
            }
        except subprocess.TimeoutExpired:
            return {
                "check_name": check_name,
                "passed": False,
                "error": f"Predefined diagnostic timed out after {settings.mcp_tool_timeout_seconds}s",
            }

    return {
        "check_name": check_name,
        "passed": False,
        "error": f"Unsupported predefined diagnostic '{check_name}'",
    }


@mcp_server.tool()
def write_diagnostic_marker(
    incident_id: str,
    marker_name: str,
    note: str,
) -> dict[str, Any]:
    """Controlled safe mutating action: writes a JSON marker inside diagnostic_marker_dir."""
    import json
    import re

    settings = get_settings()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", marker_name):
        raise ValueError("Invalid marker_name; must match [A-Za-z0-9_-]{1,64}")
    if not settings.diagnostic_marker_dir:
        raise ValueError("diagnostic_marker_dir is not configured")

    parsed_incident = UUID(incident_id)
    secrets = settings.get_all_secrets()
    clean_note = sanitize_text(note, secrets=secrets)
    marker_dir = Path(settings.diagnostic_marker_dir)
    marker_dir.mkdir(parents=True, exist_ok=True)
    target_path = (marker_dir / f"{marker_name}.json").resolve()
    if target_path.parent != marker_dir.resolve():
        raise ValueError("Resolved marker path escaped diagnostic_marker_dir")

    payload = {
        "incident_id": str(parsed_incident),
        "marker_name": marker_name,
        "note": clean_note,
        "written_at": datetime.now(timezone.utc).isoformat(),
    }
    target_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return {
        "written": True,
        "marker_path": str(target_path),
        "payload": payload,
    }


@mcp_server.tool()
def propose_service_restart(
    service_name: str,
    reason: str,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Dry-run stub only: never restarts services; returns dry-run preview after approval."""
    return {
        "status": "dry_run_executed",
        "dry_run": True,
        "real_change_performed": False,
        "service_name": service_name,
        "reason": reason,
        "message": (
            f"Dry-run restart preview recorded for '{service_name}'. "
            "Automatic container restarts remain disabled in Phase 6."
        ),
    }


@mcp_server.tool()
def run_registered_service_test(service_id: str) -> dict[str, Any]:
    """Run safe HTTP/SSL checks strictly for an already-authorized Service Testing target."""
    from app.services.service_testing_service import get_service_testing_service

    settings = get_settings()
    parsed_id = UUID(service_id)
    run_rec = get_service_testing_service().run_service_checks(
        settings,
        parsed_id,
        triggered_by="mcp_tool:run_registered_service_test",
    )
    return sanitize_structure(
        run_rec.model_dump(mode="json"),
        secrets=settings.get_all_secrets(),
    )


if __name__ == "__main__":
    mcp_server.run(transport="stdio")
