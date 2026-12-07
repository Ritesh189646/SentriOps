"""PostgreSQL connectivity checks for the SentriOps backend."""

from dataclasses import dataclass

import psycopg

from app.config import Settings
from app.logging_config import get_logger

logger = get_logger("database")


@dataclass(frozen=True)
class DatabaseStatus:
    """Result of a PostgreSQL connectivity check."""

    connected: bool
    status: str
    error: str | None = None


def _sanitize_db_error(exc: Exception, settings: Settings) -> str:
    """Return a safe, credential-free error summary for logs and health responses."""
    raw = str(exc).strip().replace("\n", " ")
    password = settings.postgres_password.get_secret_value()
    if password:
        raw = raw.replace(password, "***")
    if settings.postgres_user:
        raw = raw.replace(settings.postgres_user, "***")

    lowered = raw.lower()
    if "timeout" in lowered or "timed out" in lowered:
        return f"Database connection timed out ({type(exc).__name__})"
    if "password authentication failed" in lowered:
        return f"Database authentication failed ({type(exc).__name__})"
    if "could not translate host name" in lowered or "name or service not known" in lowered:
        return f"Database host could not be resolved ({type(exc).__name__})"
    if "connection refused" in lowered:
        return f"Database connection refused ({type(exc).__name__})"
    return f"Database connection failed ({type(exc).__name__})"


def get_connection(settings: Settings) -> psycopg.Connection:
    """Open a PostgreSQL connection using validated environment settings."""
    connect_kwargs: dict[str, object] = {
        "host": settings.postgres_host,
        "port": settings.postgres_port,
        "dbname": settings.postgres_db,
        "user": settings.postgres_user,
        "password": settings.postgres_password.get_secret_value(),
        "connect_timeout": settings.db_connect_timeout,
    }
    if settings.postgres_sslmode:
        connect_kwargs["sslmode"] = settings.postgres_sslmode
    return psycopg.connect(**connect_kwargs)


def check_database_connection(settings: Settings) -> DatabaseStatus:
    """Connect to PostgreSQL and run a lightweight SELECT 1 probe."""
    target = settings.get_safe_db_target()
    try:
        with get_connection(settings) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                row = cur.fetchone()
                if row != (1,):
                    raise RuntimeError("Unexpected PostgreSQL health query result")
        return DatabaseStatus(connected=True, status="connected")
    except psycopg.Error as exc:
        safe_error = _sanitize_db_error(exc, settings)
        logger.error("Database connection failed for target %s: %s", target, safe_error)
        return DatabaseStatus(connected=False, status="disconnected", error=safe_error)
    except Exception as exc:
        safe_error = _sanitize_db_error(exc, settings)
        logger.error("Unexpected database check failure for target %s: %s", target, safe_error)
        return DatabaseStatus(connected=False, status="disconnected", error=safe_error)
