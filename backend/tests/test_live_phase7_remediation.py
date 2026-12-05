"""Live PostgreSQL integration test for Phase 7 remediation & recovery verification."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import anyio
import pytest

from app.config import Settings
from app.migrations import apply_migrations
from app.models.ai import ObservedFact
from app.models.diagnosis import DiagnosisEvidenceReference, DiagnosisRecord
from app.models.remediation import ProposeRemediationRequest
from app.repositories.diagnosis_repository import DiagnosisRepository
from app.repositories.incident_repository import IncidentRepository
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.health_service import evaluate_health
from app.services.remediation_executor import RemediationExecutor
from app.services.remediation_validator import RemediationPolicyBlockedError


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_DB_TEST") != "1",
    reason="Set RUN_LIVE_DB_TEST=1 to run live Phase 7 PostgreSQL remediation tests.",
)
def test_live_phase7_remediation_scenarios_and_audit_integrity(tmp_path: Path) -> None:
    """Verify Scenarios A, B, and C end-to-end against live PostgreSQL + dev fault file."""
    fault_file = tmp_path / "dev_api_fault.json"
    settings = Settings().model_copy(
        update={
            "app_env": "development",
            "dev_fault_file": str(fault_file),
            "remediation_api_restart_mode": "inprocess_reset",
            "remediation_require_llm": False,
        }
    )
    apply_migrations(settings)

    inc_repo = IncidentRepository()
    diag_repo = DiagnosisRepository()
    executor = RemediationExecutor()
    approval_service = ApprovalService()
    audit_service = AuditService()

    # Scenario A: Recoverable API fault -> detect -> diagnose -> propose -> approve -> execute -> verify -> resolve
    fault_file.write_text(
        json.dumps(
            {
                "active": True,
                "fault_type": "transient_worker_degradation",
                "recoverable_by_restart": True,
                "detail": "Live test transient API fault",
            }
        ),
        encoding="utf-8",
    )
    try:
        code, report = evaluate_health(settings)
        assert code == 503 and report.status == "unhealthy"

        now = datetime.now(timezone.utc)
        inc_a, _ = inc_repo.upsert_active_incident(
            settings,
            fingerprint="app:health_unhealthy",
            title="Live Phase 7 API unhealthy test",
            description="Triggered via controlled dev fault file.",
            severity="high",
            source="health_service",
            observed_at=now,
        )
        from app.models.incident import EvidenceRecord

        ev_a = EvidenceRecord(
            id=uuid4(),
            incident_id=inc_a.id,
            evidence_type="health_snapshot",
            source="health_service",
            content={"http_status": 503, "application_health_status": "unhealthy"},
            collected_at=now,
        )
        inc_repo.add_evidence(settings, [ev_a])

        diag_a = DiagnosisRecord(
            incident_id=inc_a.id,
            diagnosis_id=uuid4(),
            summary="API degraded due to recoverable transient state.",
            most_likely_cause="Transient local API degradation",
            observed_facts=[
                ObservedFact(
                    statement="GET /health returned HTTP 503 unhealthy.",
                    evidence_id=ev_a.id,
                    source="health_service",
                )
            ],
            inferences=["Controlled restart should clear transient fault."],
            hypotheses=[],
            unknowns=[],
            supporting_evidence=[
                DiagnosisEvidenceReference(
                    evidence_id=ev_a.id,
                    relevance_explanation="Captures 503 status",
                    source="health_service",
                )
            ],
            contradicting_evidence=[],
            alternative_causes=[],
            confidence="high",
            confidence_interpretation="High confidence",
            uncertainty="Minimal uncertainty",
            recommended_investigation_steps=[],
            created_at=now,
            model_provider="live_test",
            model_name="deterministic",
        )
        diag_repo.save_diagnosis(
            settings, diagnosis=diag_a, evidence_references=[ev_a.id]
        )

        rem_a = executor.propose_remediation(
            settings,
            inc_a.id,
            ProposeRemediationRequest(use_llm=False),
        )
        assert rem_a.action_id == "restart_api_service"
        assert rem_a.status == "awaiting_approval"
        assert rem_a.approval_id is not None

        approved_a = anyio.run(
            lambda: approval_service.approve_and_execute(
                settings, approval_id=rem_a.approval_id, approver_id="live-test-operator"
            )
        )
        assert approved_a.approval_status == "approved"

        done_a = anyio.run(lambda: executor.execute_remediation(settings, rem_a.remediation_id))
        assert done_a.execution_status == "executed"
        assert done_a.recovery_status == "recovered"
        assert done_a.verification_result is not None
        assert done_a.verification_result.incident_resolved is True
        assert inc_repo.get_incident(settings, inc_a.id).status == "resolved"  # type: ignore[union-attr]

        # Scenario B: Non-recoverable fault + harmless diagnostic -> not_recovered, incident stays open
        fault_file.write_text(
            json.dumps(
                {
                    "active": True,
                    "fault_type": "persistent_external_error",
                    "recoverable_by_restart": False,
                    "detail": "Persistent fault not fixed by read-only diagnostic",
                }
            ),
            encoding="utf-8",
        )
        now_b = datetime.now(timezone.utc)
        inc_b, _ = inc_repo.upsert_active_incident(
            settings,
            fingerprint="app:health_unhealthy",
            title="Live Phase 7 unrecovered test",
            description="Remains broken after harmless action.",
            severity="high",
            source="health_service",
            observed_at=now_b,
        )
        ev_b = EvidenceRecord(
            id=uuid4(),
            incident_id=inc_b.id,
            evidence_type="health_snapshot",
            source="health_service",
            content={"http_status": 503, "application_health_status": "unhealthy"},
            collected_at=now_b,
        )
        inc_repo.add_evidence(settings, [ev_b])
        diag_b = DiagnosisRecord(
            incident_id=inc_b.id,
            diagnosis_id=uuid4(),
            summary="API unhealthy due to persistent fault.",
            most_likely_cause="Persistent fault",
            observed_facts=[],
            inferences=[],
            hypotheses=[],
            unknowns=[],
            supporting_evidence=[
                DiagnosisEvidenceReference(
                    evidence_id=ev_b.id,
                    relevance_explanation="503 snapshot",
                    source="health_service",
                )
            ],
            contradicting_evidence=[],
            alternative_causes=[],
            confidence="medium",
            confidence_interpretation="Medium",
            uncertainty="Uncertain root cause",
            recommended_investigation_steps=[],
            created_at=now_b,
            model_provider="live_test",
            model_name="deterministic",
        )
        diag_repo.save_diagnosis(
            settings, diagnosis=diag_b, evidence_references=[ev_b.id]
        )

        rem_b = executor.propose_remediation(
            settings,
            inc_b.id,
            ProposeRemediationRequest(
                action_id="rerun_diagnostic",
                parameters={"check_name": "database_ping"},
                use_llm=False,
            ),
        )
        done_b = anyio.run(lambda: executor.execute_remediation(settings, rem_b.remediation_id))
        assert done_b.execution_status == "executed"
        assert done_b.recovery_status == "not_recovered"
        assert inc_repo.get_incident(settings, inc_b.id).status == "open"  # type: ignore[union-attr]

        # Scenario C: Blocked destructive action rejected + audited
        with pytest.raises(RemediationPolicyBlockedError):
            executor.propose_remediation(
                settings,
                inc_b.id,
                ProposeRemediationRequest(action_id="drop_database_tables", use_llm=False),
            )

        chain = audit_service.verify_chain(settings)
        assert chain.valid is True
        assert chain.total_events >= 10
    finally:
        fault_file.unlink(missing_ok=True)
        inc_repo.resolve_open_incident(
            settings,
            fingerprint="app:health_unhealthy",
            resolved_at=datetime.now(timezone.utc),
        )
