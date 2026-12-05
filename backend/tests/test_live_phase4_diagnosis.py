"""Live PostgreSQL persistence and optional live Gemini diagnosis tests for Phase 4."""

import os
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from app.config import Settings
from app.migrations import apply_migrations
from app.models.ai import ObservedFact
from app.models.diagnosis import (
    DiagnosisEvidenceReference,
    GeminiDiagnosisPayload,
)
from app.models.incident import EvidenceRecord
from app.repositories.diagnosis_repository import DiagnosisRepository
from app.repositories.incident_repository import IncidentRepository
from app.services.diagnosis_service import DiagnosisService
from app.services.diagnosis_validator import DiagnosisValidator


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_DB_TEST") != "1",
    reason="Set RUN_LIVE_DB_TEST=1 to run Phase 4 live PostgreSQL persistence test.",
)
def test_live_phase4_diagnosis_persistence_and_history() -> None:
    """Verify migration 003, saving multiple diagnoses, and retrieving latest + history."""
    settings = Settings()
    apply_migrations(settings)

    inc_repo = IncidentRepository()
    diag_repo = DiagnosisRepository()
    now = datetime.now(timezone.utc)

    incident, _ = inc_repo.upsert_active_incident(
        settings,
        fingerprint="integration-test:phase4-probe",
        title="Phase 4 integration probe incident",
        description="Synthetic probe for diagnosis persistence verification.",
        severity="low",
        source="integration_test",
        observed_at=now,
    )
    ev = EvidenceRecord(
        id=uuid4(),
        incident_id=incident.id,
        evidence_type="detection_summary",
        source="integration_test",
        content={"probe": True},
        collected_at=now,
    )
    inc_repo.add_evidence(settings, [ev])

    validator = DiagnosisValidator()
    payload = GeminiDiagnosisPayload(
        summary="Probe incident verified.",
        most_likely_cause="Synthetic integration probe triggered for testing.",
        observed_facts=[ObservedFact(statement="Probe recorded.", evidence_id=ev.id)],
        inferences=["Probe evidence was stored in PostgreSQL."],
        hypotheses=[],
        unknowns=["No production impact."],
        supporting_evidence=[
            DiagnosisEvidenceReference(
                evidence_id=ev.id,
                relevance_explanation="Probe record created by integration test.",
                source=ev.source,
            )
        ],
        contradicting_evidence=[],
        alternative_causes=["Test harness rerun"],
        confidence="low",
        uncertainty="Synthetic test case only.",
        recommended_investigation_steps=["No action required for integration probe."],
    )
    record, refs = validator.validate_and_build(
        settings,
        diagnosis_id=uuid4(),
        incident_id=incident.id,
        payload=payload,
        evidence_records=[ev],
        created_at=datetime.now(timezone.utc),
        sie_status="skipped",
    )
    diag_repo.save_diagnosis(settings, diagnosis=record, evidence_references=refs)

    latest = diag_repo.get_latest_diagnosis(settings, incident.id)
    assert latest is not None
    assert latest.diagnosis_id == record.diagnosis_id

    history = diag_repo.list_diagnosis_history(settings, incident.id)
    assert any(item.diagnosis_id == record.diagnosis_id for item in history)

    inc_repo.resolve_open_incident(
        settings,
        fingerprint="integration-test:phase4-probe",
        resolved_at=datetime.now(timezone.utc),
    )


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_DIAGNOSIS_TEST") != "1",
    reason="Set RUN_LIVE_DIAGNOSIS_TEST=1 with GEMINI_API_KEY to test live Gemini diagnosis.",
)
def test_live_gemini_diagnosis_on_real_incident() -> None:
    """Run live DiagnosisService against the latest PostgreSQL incident with evidence."""
    settings = Settings()
    inc_repo = IncidentRepository()
    incidents, mode = inc_repo.list_incidents(settings, limit=20)
    assert mode == "postgresql"
    target = next(
        (inc for inc in incidents if inc_repo.list_evidence(settings, inc.id)),
        None,
    )
    assert target is not None
    record = DiagnosisService().diagnose_incident(settings, target.id)
    assert record.incident_id == target.id
    assert record.supporting_evidence or record.observed_facts
