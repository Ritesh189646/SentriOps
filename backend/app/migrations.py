"""Lightweight SQL migration runner for SentriOps."""

from __future__ import annotations

import sys
from pathlib import Path

from app.config import Settings, get_settings
from app.database import get_connection
from app.logging_config import configure_logging, get_logger

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"
logger = get_logger("migrations")


def apply_migrations(settings: Settings, migrations_dir: Path = MIGRATIONS_DIR) -> list[str]:
    """Apply pending *.sql migrations in lexical order and return newly applied versions."""
    if not migrations_dir.exists():
        logger.warning("Migrations directory does not exist: %s", migrations_dir)
        return []

    sql_files = sorted(migrations_dir.glob("*.sql"))
    applied_now: list[str] = []

    with get_connection(settings) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(64) PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                """
            )
            cur.execute("SELECT version FROM schema_migrations;")
            already_applied = {row[0] for row in cur.fetchall()}

            for sql_file in sql_files:
                version = sql_file.stem
                if version in already_applied:
                    continue
                sql_text = sql_file.read_text(encoding="utf-8")
                cur.execute(sql_text)
                cur.execute(
                    "INSERT INTO schema_migrations (version) VALUES (%s) ON CONFLICT (version) DO NOTHING;",
                    (version,),
                )
                applied_now.append(version)
                logger.info("Applied database migration: %s", version)
        conn.commit()

    return applied_now


def main() -> int:
    """CLI entrypoint to run database migrations."""
    settings = get_settings()
    configure_logging(
        log_level=settings.log_level,
        log_file=settings.log_file,
        service_name="migrations",
        secrets=settings.get_all_secrets(),
    )
    try:
        applied = apply_migrations(settings)
        if applied:
            print(f"Applied migrations: {', '.join(applied)}")
        else:
            print("Database schema is up to date (no pending migrations).")
        return 0
    except Exception as exc:
        logger.error("Failed to apply database migrations (%s)", type(exc).__name__)
        print(f"Migration failed: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
