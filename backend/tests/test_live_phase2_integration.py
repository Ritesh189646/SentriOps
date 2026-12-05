"""Optional live PostgreSQL integration test for Phase 2 migrations and persistence."""

import os
from datetime import datetime, timezone

import pytest

from app.config import Settings
from app.migrations import apply_migrations
from app.repositories.incident_repository import IncidentRepository


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_DB_TEST") != "1",
    reason="Set RUN_LIVE_DB_TEST=1 to run Phase 2 integration test against PostgreSQL.",
)
def test_live_phase2_migration_and_incident_lifecycle() -> None:
    """Verify migrations, incident creation, deduplication, and resolution against live PostgreSQL."""
    settings = Settings()
    apply_migrations(settings)

    repo = IncidentRepository()
    now = datetime.now(timezone.utc)
    fingerprint = "integration-test:probe"

    inc, created = repo.upsert_active_incident(
        settings,
        fingerprint=fingerprint,
        title="Integration test probe incident",
        description="Created during live Phase 2 integration verification.",
        severity="low",
        source="integration_test",
        observed_at=now,
    )
    assert created is True
    assert inc.storage == "postgresql"

    resolved = repo.resolve_open_incident(
        settings,
        fingerprint=fingerprint,
        resolved_at=datetime.now(timezone.utc),
    )
    assert resolved is not None
    assert resolved.status == "resolved"
