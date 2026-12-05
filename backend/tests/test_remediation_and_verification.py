"""Comprehensive Phase 7 tests for controlled remediation & recovery verification."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

import anyio
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.database import DatabaseStatus
from app.logging_config import InMemoryLogRingBuffer
from app.main import app
from app.metrics import RequestMetricsTracker
from app.models.diagnosis import (
    DiagnosisEvidenceReference,
    DiagnosisRecord,
)
from app.models.incident import EvidenceRecord, IncidentRecord
from app.models.remediation import GeminiRemediationSelection, RemediationRecord
from app.models.safety import ApprovalRecord, AuditEventRecord
from app.repositories.audit_repository import GENESIS_HASH, compute_audit_event_hash
from app.routes.approvals import get_approval_service as route_get_approval_service
from app.routes.audit import get_audit_service as route_get_audit_service
from app.routes.remediation import (
    get_remediation_executor as route_get_remediation_executor,
)
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService, verify_audit_events
from app.services.health_service import HealthReport
from app.services.recovery_verification_service import RecoveryVerificationService
from app.services.remediation_executor import (
    ControlledApiRestartAdapter,
    RemediationExecutor,
)
from app.services.remediation_planner import RemediationPlanner
from app.services.remediation_registry import get_remediation_registry
from app.services.remediation_validator import RemediationValidator
from app.services.safety_policy_service import SafetyPolicyService


class _MemoryIncidentRepo:
    def __init__(self) -> None:
        self.incidents: dict[UUID, IncidentRecord] = {}
        self.evidence: dict[UUID, list[EvidenceRecord]] = {}

    def get_incident(self, _settings: Settings, incident_id: UUID) -> IncidentRecord | None:
        return self.incidents.get(incident_id)

    def list_evidence(self, _settings: Settings, incident_id: UUID) -> list[EvidenceRecord] | None:
        if incident_id not in self.incidents:
            return None
        return list(self.evidence.get(incident_id, []))

    def add_evidence(self, _settings: Settings, items: list[EvidenceRecord]) -> int:
        for item in items:
            self.evidence.setdefault(item.incident_id, []).append(item)
        return len(items)

    def resolve_incident_by_id(
        self, _settings: Settings, *, incident_id: UUID, resolved_at: datetime
    ) -> IncidentRecord | None:
        inc = self.incidents.get(incident_id)
        if inc is None or inc.status != "open":
            return None
        resolved = inc.model_copy(
            update={"status": "resolved", "resolved_at": resolved_at, "updated_at": resolved_at}
        )
        self.incidents[incident_id] = resolved
        return resolved


class _MemoryDiagnosisRepo:
    def __init__(self) -> None:
        self.diagnoses: dict[UUID, DiagnosisRecord] = {}

    def get_latest_diagnosis(
        self, _settings: Settings, incident_id: UUID
    ) -> DiagnosisRecord | None:
        return self.diagnoses.get(incident_id)


class _MemoryApprovalRepo:
    def __init__(self) -> None:
        self.records: dict[UUID, ApprovalRecord] = {}

    def create_approval(self, _settings: Settings, record: ApprovalRecord) -> None:
        self.records[record.approval_id] = record

    def update_approval(self, _settings: Settings, record: ApprovalRecord) -> None:
        self.records[record.approval_id] = record

    def get_approval(self, _settings: Settings, approval_id: UUID) -> ApprovalRecord | None:
        return self.records.get(approval_id)

    def list_approvals(
        self,
        _settings: Settings,
        *,
        status: str | None = None,
        incident_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ApprovalRecord]:
        items = list(self.records.values())
        if status is not None:
            items = [i for i in items if i.approval_status == status]
        if incident_id is not None:
            items = [i for i in items if i.incident_id == incident_id]
        return items[offset : offset + limit]


class _MemoryRemediationRepo:
    def __init__(self) -> None:
        self.records: dict[UUID, RemediationRecord] = {}

    def create_remediation(self, _settings: Settings, record: RemediationRecord) -> None:
        self.records[record.remediation_id] = record

    def update_remediation(self, _settings: Settings, record: RemediationRecord) -> None:
        self.records[record.remediation_id] = record

    def get_remediation(
        self, _settings: Settings, remediation_id: UUID
    ) -> RemediationRecord | None:
        return self.records.get(remediation_id)

    def get_by_approval_id(
        self, _settings: Settings, approval_id: UUID
    ) -> RemediationRecord | None:
        for rec in self.records.values():
            if rec.approval_id == approval_id:
                return rec
        return None

    def list_for_incident(
        self, _settings: Settings, incident_id: UUID, *, limit: int = 50, offset: int = 0
    ) -> list[RemediationRecord]:
        items = sorted(
            [r for r in self.records.values() if r.incident_id == incident_id],
            key=lambda r: r.created_at,
            reverse=True,
        )
        return items[offset : offset + limit]

    def has_active_executing_for_incident(
        self, _settings: Settings, incident_id: UUID
    ) -> bool:
        return any(
            r.incident_id == incident_id and r.execution_status == "executing"
            for r in self.records.values()
        )


class _MemoryAuditRepo:
    def __init__(self) -> None:
        self.events: list[AuditEventRecord] = []

    def append_event(
        self,
        _settings: Settings,
        *,
        event_id: UUID,
        event_type: str,
        incident_id: UUID | None,
        investigation_id: UUID | None,
        actor: str,
        timestamp: datetime,
        action_summary: str,
        decision: str,
        relevant_references: dict[str, Any],
    ) -> AuditEventRecord:
        seq = len(self.events) + 1
        prev_hash = self.events[-1].current_hash if self.events else GENESIS_HASH
        cur_hash = compute_audit_event_hash(
            event_id=event_id,
            event_type=event_type,
            incident_id=incident_id,
            investigation_id=investigation_id,
            actor=actor,
            timestamp=timestamp,
            action_summary=action_summary,
            decision=decision,
            relevant_references=relevant_references,
            previous_hash=prev_hash,
        )
        rec = AuditEventRecord(
            sequence_id=seq,
            event_id=event_id,
            event_type=event_type,
            incident_id=incident_id,
            investigation_id=investigation_id,
            actor=actor,
            timestamp=timestamp,
            action_summary=action_summary,
            decision=decision,
            relevant_references=relevant_references,
            previous_hash=prev_hash,
            current_hash=cur_hash,
        )
        self.events.append(rec)
        return rec

    def list_events(
        self,
        _settings: Settings,
        *,
        incident_id: UUID | None = None,
        event_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
        ascending: bool = False,
    ) -> list[AuditEventRecord]:
        items = list(self.events)
        if incident_id is not None:
            items = [e for e in items if e.incident_id == incident_id]
        if event_type is not None:
            items = [e for e in items if e.event_type == event_type]
        if not ascending:
            items.reverse()
        return items[offset : offset + limit]

    def list_all_for_verification(self, _settings: Settings) -> list[AuditEventRecord]:
        return list(self.events)


class _FakeGemini:
    def __init__(self, payload: Any = None, *, configured: bool = False) -> None:
        self._payload = payload
        self._configured = configured

    def is_configured(self, _settings: Settings) -> bool:
        return self._configured

    def generate_structured_output(self, *_args: Any, **_kwargs: Any) -> Any:
        return self._payload


def _seed_incident_and_diagnosis(
    inc_repo: _MemoryIncidentRepo,
    diag_repo: _MemoryDiagnosisRepo,
    *,
    fingerprint: str = "app:health_unhealthy",
    confidence: str = "high",
    include_evidence: bool = True,
) -> tuple[IncidentRecord, EvidenceRecord, DiagnosisRecord]:
    now = datetime.now(timezone.utc)
    inc_id = uuid4()
    ev_id = uuid4()
    inc = IncidentRecord(
        id=inc_id,
        fingerprint=fingerprint,
        title="Application health check reported unhealthy",
        description="GET /health returned 503 unhealthy while DB connected.",
        severity="high",
        status="open",
        source="health_service",
        first_seen_at=now,
        last_seen_at=now,
        created_at=now,
        updated_at=now,
    )
    ev = EvidenceRecord(
        id=ev_id,
        incident_id=inc_id,
        evidence_type="health_snapshot",
        source="health_service",
        content={"application_health_status": "unhealthy", "http_status": 503},
        collected_at=now,
    )
    inc_repo.incidents[inc_id] = inc
    inc_repo.evidence[inc_id] = [ev] if include_evidence else []

    diag = DiagnosisRecord(
        incident_id=inc_id,
        diagnosis_id=uuid4(),
        summary="API health check is failing with transient runtime fault.",
        most_likely_cause="Transient local API worker degradation",
        observed_facts=[],
        inferences=["GET /health returned 503"],
        hypotheses=[],
        unknowns=[],
        supporting_evidence=(
            [
                DiagnosisEvidenceReference(
                    evidence_id=ev_id,
                    relevance_explanation="Shows unhealthy API snapshot",
                    source="health_service",
                )
            ]
            if include_evidence
            else []
        ),
        contradicting_evidence=[],
        alternative_causes=[],
        confidence=confidence,  # type: ignore[arg-type]
        confidence_interpretation="Qualitative confidence",
        uncertainty="Low uncertainty",
        recommended_investigation_steps=[],
        created_at=now,
        model_provider="gemini",
        model_name="gemini-2.5-flash",
    )
    diag_repo.diagnoses[inc_id] = diag
    return inc, ev, diag


def _build_harness(
    test_settings: Settings,
    *,
    health_state: dict[str, Any] | None = None,
    fake_gemini: _FakeGemini | None = None,
    action_runner: Any = None,
    diag_passed: bool = True,
) -> dict[str, Any]:
    state = health_state or {"healthy": False, "db_connected": True}

    def db_checker(_settings: Settings) -> DatabaseStatus:
        if state["db_connected"]:
            return DatabaseStatus(connected=True, status="connected")
        return DatabaseStatus(connected=False, status="disconnected", error="DB unreachable")

    def health_evaluator(_settings: Settings) -> tuple[int, HealthReport]:
        if state["db_connected"] and state["healthy"]:
            return 200, HealthReport(status="healthy", application="sentriops", database="connected")
        return 503, HealthReport(
            status="unhealthy",
            application="sentriops",
            database="connected" if state["db_connected"] else "disconnected",
            detail="Controlled failure active",
        )

    def diag_runner(check_name: str) -> dict[str, Any]:
        return {"check_name": check_name, "passed": diag_passed}

    inc_repo = _MemoryIncidentRepo()
    diag_repo = _MemoryDiagnosisRepo()
    app_repo = _MemoryApprovalRepo()
    rem_repo = _MemoryRemediationRepo()
    audit_repo = _MemoryAuditRepo()

    registry = get_remediation_registry()
    policy = SafetyPolicyService(remediation_registry=registry)
    audit = AuditService(repository=audit_repo)  # type: ignore[arg-type]
    verifier = RecoveryVerificationService(
        incident_repository=inc_repo,  # type: ignore[arg-type]
        remediation_repository=rem_repo,  # type: ignore[arg-type]
        audit_service=audit,
        db_checker=db_checker,
        health_evaluator=health_evaluator,
        diagnostic_runner=diag_runner,
        log_buffer=InMemoryLogRingBuffer(),
        metrics=RequestMetricsTracker(),
    )
    approval_service = ApprovalService(
        repository=app_repo,  # type: ignore[arg-type]
        policy_service=policy,
        audit_service=audit,
        remediation_registry=registry,
        remediation_repository=rem_repo,  # type: ignore[arg-type]
    )

    async def default_runner(
        _settings: Settings,
        *,
        action_id: str,
        parameters: dict[str, Any],
        remediation: RemediationRecord,
    ) -> dict[str, Any]:
        if action_id == "restart_api_service":
            if state.get("fix_on_restart", True):
                state["healthy"] = True
            return {"mode": "mock_adapter", "target_service": "sentriops-api", "restarted": True}
        if action_id == "rerun_diagnostic":
            return {"check_name": parameters.get("check_name", "database_ping"), "passed": True}
        return {"database_connected": state["db_connected"]}

    planner = RemediationPlanner(
        registry=registry,
        gemini_service=(fake_gemini or _FakeGemini()),  # type: ignore[arg-type]
    )
    executor = RemediationExecutor(
        incident_repository=inc_repo,  # type: ignore[arg-type]
        diagnosis_repository=diag_repo,  # type: ignore[arg-type]
        remediation_repository=rem_repo,  # type: ignore[arg-type]
        approval_repository=app_repo,  # type: ignore[arg-type]
        approval_service=approval_service,
        policy_service=policy,
        audit_service=audit,
        registry=registry,
        validator=RemediationValidator(registry=registry),
        planner=planner,
        verification_service=verifier,
        api_restart_adapter=ControlledApiRestartAdapter(),
        action_runner=action_runner or default_runner,
    )
    return {
        "state": state,
        "inc_repo": inc_repo,
        "diag_repo": diag_repo,
        "app_repo": app_repo,
        "rem_repo": rem_repo,
        "audit_repo": audit_repo,
        "audit": audit,
        "approval_service": approval_service,
        "executor": executor,
        "verifier": verifier,
        "settings": test_settings,
    }


def _mount_test_client(test_settings: Settings, h: dict[str, Any]) -> TestClient:
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[route_get_remediation_executor] = lambda: h["executor"]
    app.dependency_overrides[route_get_approval_service] = lambda: h["approval_service"]
    app.dependency_overrides[route_get_audit_service] = lambda: h["audit"]
    return TestClient(app)


def test_valid_remediation_proposal_approval_execution_and_verified_recovery(
    test_settings: Settings, monkeypatch
) -> None:
    """Full Scenario A: propose -> Phase 6 approval required -> approve -> execute -> verify -> resolve."""
    monkeypatch.setattr("app.main.apply_migrations", lambda _s: [])
    state = {"healthy": False, "db_connected": True, "fix_on_restart": True}
    h = _build_harness(test_settings, health_state=state)
    inc, ev, diag = _seed_incident_and_diagnosis(h["inc_repo"], h["diag_repo"])

    try:
        with _mount_test_client(test_settings, h) as client:
            actions_resp = client.get("/remediation/actions")
            assert actions_resp.status_code == 200
            action_ids = {a["action_id"] for a in actions_resp.json()["actions"]}
            assert action_ids == {
                "restart_api_service",
                "rerun_diagnostic",
                "recheck_database_connectivity",
            }

            # 1. Propose remediation
            prop_resp = client.post(f"/remediation/{inc.id}/propose", json={})
            assert prop_resp.status_code == 200
            rem = prop_resp.json()
            assert rem["action_id"] == "restart_api_service"
            assert rem["status"] == "awaiting_approval"
            assert rem["approval_id"] is not None
            assert str(ev.id) in rem["proposal"]["supporting_evidence_ids"]

            rem_id = rem["remediation_id"]
            approval_id = rem["approval_id"]

            # 2. Executing before Phase 6 approval MUST be blocked (409)
            blocked_exec = client.post(f"/remediation/{rem_id}/execute", json={})
            assert blocked_exec.status_code == 409
            assert h["inc_repo"].incidents[inc.id].status == "open"

            # 3. Approve exact action via Phase 6 endpoint (does not bypass /execute)
            approve_resp = client.post(
                f"/approvals/{approval_id}/approve",
                json={"approver_id": "sre-lead"},
            )
            assert approve_resp.status_code == 200
            assert approve_resp.json()["approval_status"] == "approved"

            # 4. Execute approved remediation + independent recovery verification
            exec_resp = client.post(f"/remediation/{rem_id}/execute", json={"actor": "sre-lead"})
            assert exec_resp.status_code == 200
            done = exec_resp.json()
            assert done["execution_status"] == "executed"
            assert done["recovery_status"] == "recovered"
            assert done["verification_result"]["incident_resolved"] is True
            assert h["inc_repo"].incidents[inc.id].status == "resolved"

            # 5. History and single-item GET endpoints work without collision
            hist_resp = client.get(f"/remediation/{inc.id}")
            assert hist_resp.status_code == 200
            assert hist_resp.json()["count"] == 1

            item_resp = client.get(f"/remediation/{rem_id}")
            assert item_resp.status_code == 200
            assert item_resp.json()["remediation_id"] == rem_id

            # 6. Duplicate execution is blocked
            dup_resp = client.post(f"/remediation/{rem_id}/execute", json={})
            assert dup_resp.status_code == 409

            # 7. Audit lifecycle records & valid hash chain
            audit_types = [e.event_type for e in h["audit_repo"].events]
            for expected in (
                "remediation_proposed",
                "remediation_proposal_validated",
                "safety_policy_evaluated",
                "approval_requested",
                "approval_granted",
                "remediation_execution_started",
                "remediation_execution_completed",
                "recovery_verification_started",
                "recovery_verified",
            ):
                assert expected in audit_types
            assert verify_audit_events(h["audit_repo"].events).valid is True
    finally:
        app.dependency_overrides.clear()


def test_gemini_proposal_and_low_confidence_recommends_investigation(
    test_settings: Settings,
) -> None:
    """Gemini selection uses allowlisted action; uncertain diagnosis recommends investigation."""
    h = _build_harness(test_settings)
    inc, ev, _ = _seed_incident_and_diagnosis(
        h["inc_repo"], h["diag_repo"], confidence="low"
    )
    rec = h["executor"].propose_remediation(test_settings, inc.id)
    assert rec.status == "investigation_recommended"
    assert rec.action_id == "rerun_diagnostic"
    assert rec.proposal.recommended_next_step == "further_investigation"

    # Mocked Gemini selecting restart_api_service with valid evidence ID
    selection = GeminiRemediationSelection(
        action_id="restart_api_service",
        reason="Reset transient worker fault after verified health degradation.",
        supporting_evidence_ids=[ev.id],
        expected_outcome="API returns HTTP 200 healthy.",
    )
    h2 = _build_harness(
        test_settings,
        fake_gemini=_FakeGemini(selection, configured=True),
    )
    inc2, ev2, _ = _seed_incident_and_diagnosis(h2["inc_repo"], h2["diag_repo"], confidence="high")
    selection.supporting_evidence_ids = [ev2.id]
    rec2 = h2["executor"].propose_remediation(test_settings, inc2.id)
    assert rec2.action_id == "restart_api_service"
    assert rec2.proposal.model_provider == "gemini"
    assert rec2.status == "awaiting_approval"


def test_unsupported_action_and_invalid_evidence_rejected_and_audited(
    test_settings: Settings, monkeypatch
) -> None:
    """Unsupported, blocked, invalid parameter, and fabricated evidence proposals are rejected."""
    monkeypatch.setattr("app.main.apply_migrations", lambda _s: [])
    h = _build_harness(test_settings)
    inc, _, _ = _seed_incident_and_diagnosis(h["inc_repo"], h["diag_repo"])

    try:
        with _mount_test_client(test_settings, h) as client:
            # Destructive blocked tool
            blocked = client.post(
                f"/remediation/{inc.id}/propose",
                json={"action_id": "drop_database_tables"},
            )
            assert blocked.status_code == 403

            # Arbitrary unknown action
            unknown = client.post(
                f"/remediation/{inc.id}/propose",
                json={"action_id": "wipe_server_disk"},
            )
            assert unknown.status_code == 403  # policy allowlist blocks unregistered actions

            # Arbitrary user-supplied container name rejected by strict schema
            bad_param = client.post(
                f"/remediation/{inc.id}/propose",
                json={
                    "action_id": "restart_api_service",
                    "parameters": {"reason": "test", "container_name": "production-db"},
                },
            )
            assert bad_param.status_code == 422

            # Non-existent evidence UUID rejected
            bad_ev = client.post(
                f"/remediation/{inc.id}/propose",
                json={
                    "action_id": "rerun_diagnostic",
                    "parameters": {"check_name": "database_ping"},
                    "supporting_evidence_ids": [str(uuid4())],
                },
            )
            assert bad_ev.status_code == 422

            event_types = {e.event_type for e in h["audit_repo"].events}
            assert "tool_rejected_by_policy" in event_types
            assert "remediation_rejected" in event_types
    finally:
        app.dependency_overrides.clear()


def test_approval_rejected_expired_and_argument_mismatch(
    test_settings: Settings, monkeypatch
) -> None:
    """Rejected approval, expired TTL, and post-approval argument tampering all block execution."""
    monkeypatch.setattr("app.main.apply_migrations", lambda _s: [])
    h = _build_harness(test_settings)
    inc, _, _ = _seed_incident_and_diagnosis(h["inc_repo"], h["diag_repo"])

    try:
        with _mount_test_client(test_settings, h) as client:
            # 1. Approval rejected
            rem1 = client.post(f"/remediation/{inc.id}/propose", json={}).json()
            rej = client.post(
                f"/approvals/{rem1['approval_id']}/reject",
                json={"approver_id": "reviewer", "reason": "Hold for manual review"},
            )
            assert rej.status_code == 200
            assert rej.json()["approval_status"] == "rejected"
            exec1 = client.post(f"/remediation/{rem1['remediation_id']}/execute", json={})
            assert exec1.status_code == 409

            # 2. Expired approval
            rem2 = client.post(f"/remediation/{inc.id}/propose", json={}).json()
            app_id2 = UUID(rem2["approval_id"])
            h["app_repo"].records[app_id2] = h["app_repo"].records[app_id2].model_copy(
                update={"expires_at": datetime.now(timezone.utc) - timedelta(minutes=1)}
            )
            exec2 = client.post(f"/remediation/{rem2['remediation_id']}/execute", json={})
            assert exec2.status_code == 409
            assert h["app_repo"].records[app_id2].approval_status == "expired"
            assert any(e.event_type == "approval_expired" for e in h["audit_repo"].events)

            # 3. Argument mismatch / tampering after approval
            rem3 = client.post(f"/remediation/{inc.id}/propose", json={}).json()
            app_id3 = UUID(rem3["approval_id"])
            rem_id3 = UUID(rem3["remediation_id"])
            assert client.post(
                f"/approvals/{app_id3}/approve",
                json={"approver_id": "sre"},
            ).status_code == 200
            # Mutate stored proposal parameter without matching approval hash
            stored = h["rem_repo"].records[rem_id3]
            h["rem_repo"].records[rem_id3] = stored.model_copy(
                update={
                    "proposal": stored.proposal.model_copy(
                        update={"parameters": {"reason": "TAMPERED ARGUMENT"}}
                    )
                }
            )
            exec3 = client.post(f"/remediation/{rem_id3}/execute", json={})
            assert exec3.status_code == 409
            assert "mismatch" in exec3.json()["detail"].lower()
    finally:
        app.dependency_overrides.clear()


def test_execution_failure_timeout_and_recovery_not_verified_keep_incident_open(
    test_settings: Settings,
) -> None:
    """Scenario B, execution failure, and timeout must NOT resolve the incident."""
    state = {"healthy": False, "db_connected": True}

    # 1. Execution failure
    async def failing_runner(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("Simulated adapter crash")

    h_fail = _build_harness(test_settings, health_state=state, action_runner=failing_runner)
    inc1, _, _ = _seed_incident_and_diagnosis(h_fail["inc_repo"], h_fail["diag_repo"])
    rem1 = h_fail["executor"].propose_remediation(test_settings, inc1.id)
    anyio.run(
        lambda: h_fail["approval_service"].approve_and_execute(
            test_settings, approval_id=rem1.approval_id, approver_id="op"
        )
    )
    res1 = anyio.run(
        lambda: h_fail["executor"].execute_remediation(test_settings, rem1.remediation_id)
    )
    assert res1.execution_status == "failed"
    assert res1.recovery_status == "not_recovered"
    assert h_fail["inc_repo"].incidents[inc1.id].status == "open"

    # 2. Timeout handling
    async def slow_runner(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        await asyncio.sleep(0.5)
        return {}

    h_timeout = _build_harness(test_settings, health_state=state, action_runner=slow_runner)
    inc2, _, _ = _seed_incident_and_diagnosis(h_timeout["inc_repo"], h_timeout["diag_repo"])
    # Override registry timeout slightly on recheck for fast test via monkeypatching spec timeout
    from app.services.remediation_registry import RegisteredRemediationSpec, RemediationRegistry

    fast_spec = RegisteredRemediationSpec(
        action_id="rerun_diagnostic",
        name="Fast Timeout Diagnostic",
        description="Test timeout",
        target_service="sentriops-api",
        risk_level="READ_ONLY",
        args_model=get_remediation_registry().get("rerun_diagnostic").args_model,
        preconditions=("incident_is_open",),
        approval_required=False,
        execution_timeout_seconds=0.05,
        verification_procedure=("application_health_check",),
        failure_handling="timeout",
    )
    h_timeout["executor"]._registry = RemediationRegistry((fast_spec,))
    h_timeout["executor"]._validator = RemediationValidator(registry=h_timeout["executor"]._registry)
    h_timeout["executor"]._policy = SafetyPolicyService(
        remediation_registry=h_timeout["executor"]._registry
    )
    from app.models.remediation import ProposeRemediationRequest

    rem2 = h_timeout["executor"].propose_remediation(
        test_settings,
        inc2.id,
        ProposeRemediationRequest(
            action_id="rerun_diagnostic", parameters={"check_name": "database_ping"}
        ),
    )
    res2 = anyio.run(
        lambda: h_timeout["executor"].execute_remediation(test_settings, rem2.remediation_id)
    )
    assert res2.execution_status == "timed_out"
    assert res2.recovery_status == "not_recovered"
    assert h_timeout["inc_repo"].incidents[inc2.id].status == "open"

    # 3. Harmless read-only action succeeds (executed), but API still unhealthy -> not_recovered
    h_unrecovered = _build_harness(test_settings, health_state={"healthy": False, "db_connected": True})
    inc3, _, _ = _seed_incident_and_diagnosis(
        h_unrecovered["inc_repo"], h_unrecovered["diag_repo"]
    )
    rem3 = h_unrecovered["executor"].propose_remediation(
        test_settings,
        inc3.id,
        ProposeRemediationRequest(
            action_id="rerun_diagnostic", parameters={"check_name": "database_ping"}
        ),
    )
    res3 = anyio.run(
        lambda: h_unrecovered["executor"].execute_remediation(test_settings, rem3.remediation_id)
    )
    assert res3.execution_status == "executed"
    assert res3.recovery_status == "not_recovered"
    assert res3.verification_result is not None
    assert res3.verification_result.incident_resolved is False
    assert h_unrecovered["inc_repo"].incidents[inc3.id].status == "open"

    # Independent POST /verify after external fix confirms recovery and resolves incident
    h_unrecovered["state"]["healthy"] = True
    verified = h_unrecovered["executor"].verify_remediation(test_settings, rem3.remediation_id)
    assert verified.recovery_status == "recovered"
    assert h_unrecovered["inc_repo"].incidents[inc3.id].status == "resolved"
