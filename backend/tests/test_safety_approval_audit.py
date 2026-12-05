"""Phase 6 tests: safety policy, human approval workflow, execution gate, and hash-linked audit."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import anyio
import pytest
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.database import DatabaseStatus
from app.main import app
from app.mcp.client_manager import MCPClientManager, MCPTransportError
from app.mcp.executor import ToolExecutionService
from app.models.safety import ApprovalRecord, ApprovalStatus, AuditEventRecord
from app.repositories.audit_repository import GENESIS_HASH, compute_audit_event_hash
from app.repositories.approval_repository import get_approval_repository
from app.services.approval_service import ApprovalService, get_approval_service
from app.services.audit_service import AuditService, get_audit_service, verify_audit_events
from app.services.safety_policy_service import SafetyPolicyService, compute_arguments_hash


class _InMemoryAuditRepository:
    """In-memory hash-linked audit store matching PostgreSQL AuditRepository semantics."""

    def __init__(self) -> None:
        self.events: list[AuditEventRecord] = []
        self._seq = 0

    def append_event(
        self,
        settings: Settings,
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
        from app.logging_config import sanitize_structure, sanitize_text

        secrets = settings.get_all_secrets()
        self._seq += 1
        prev_hash = self.events[-1].current_hash if self.events else GENESIS_HASH
        clean_summary = sanitize_text(action_summary, secrets=secrets)
        clean_actor = sanitize_text(actor, secrets=secrets)
        clean_decision = sanitize_text(decision, secrets=secrets)
        clean_refs = sanitize_structure(relevant_references, secrets=secrets)
        utc_ts = timestamp.astimezone(timezone.utc)
        current_hash = compute_audit_event_hash(
            event_id=event_id,
            event_type=event_type,
            incident_id=incident_id,
            investigation_id=investigation_id,
            actor=clean_actor,
            timestamp=utc_ts,
            action_summary=clean_summary,
            decision=clean_decision,
            relevant_references=clean_refs,
            previous_hash=prev_hash,
        )
        rec = AuditEventRecord(
            sequence_id=self._seq,
            event_id=event_id,
            event_type=event_type,
            incident_id=incident_id,
            investigation_id=investigation_id,
            actor=clean_actor,
            timestamp=utc_ts,
            action_summary=clean_summary,
            decision=clean_decision,
            relevant_references=clean_refs,
            previous_hash=prev_hash,
            current_hash=current_hash,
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


class _InMemoryApprovalRepository:
    def __init__(self) -> None:
        self.items: dict[UUID, ApprovalRecord] = {}

    def create_approval(self, _settings: Settings, approval: ApprovalRecord) -> ApprovalRecord:
        self.items[approval.approval_id] = approval
        return approval

    def get_approval(self, _settings: Settings, approval_id: UUID) -> ApprovalRecord | None:
        return self.items.get(approval_id)

    def list_approvals(
        self,
        _settings: Settings,
        *,
        status: ApprovalStatus | None = None,
        incident_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ApprovalRecord]:
        res = list(self.items.values())
        if status is not None:
            res = [r for r in res if r.approval_status == status]
        if incident_id is not None:
            res = [r for r in res if r.incident_id == incident_id]
        res.sort(key=lambda r: r.requested_at, reverse=True)
        return res[offset : offset + limit]

    def update_approval(self, _settings: Settings, approval: ApprovalRecord) -> ApprovalRecord:
        self.items[approval.approval_id] = approval
        return approval


# ---------------------------------------------------------------------------
# 1. Safety Policy Classifications & Rules
# ---------------------------------------------------------------------------


def test_policy_classifications_read_only_mutating_blocked(test_settings: Settings) -> None:
    """Policy classifies READ_ONLY, MUTATING, and permanently BLOCKED actions."""
    policy = SafetyPolicyService()
    inc_id = uuid4()

    ro = policy.evaluate(
        test_settings,
        tool_name="get_application_health",
        validated_arguments={},
        incident_id=inc_id,
    )
    assert ro.risk_level == "READ_ONLY"
    assert ro.decision == "allow"
    assert ro.requires_approval is False

    mut = policy.evaluate(
        test_settings,
        tool_name="write_diagnostic_marker",
        validated_arguments={"incident_id": str(inc_id), "marker_name": "m1", "note": "test"},
        incident_id=inc_id,
    )
    assert mut.risk_level == "MUTATING"
    assert mut.decision == "approval_required"
    assert mut.requires_approval is True

    for blocked_name in ("execute_command", "drop_database_tables", "remove_docker_volumes", "unknown_x"):
        blk = policy.evaluate(
            test_settings,
            tool_name=blocked_name,
            validated_arguments={},
            incident_id=inc_id,
        )
        assert blk.risk_level == "BLOCKED"
        assert blk.decision == "blocked"
        assert blk.permanently_blocked is True

    # Destructive argument payload is also blocked
    bad_args = policy.evaluate(
        test_settings,
        tool_name="propose_service_restart",
        validated_arguments={"service_name": "postgres", "reason": "run drop database now", "dry_run": True},
        incident_id=inc_id,
    )
    assert bad_args.risk_level == "HIGH_RISK"
    assert bad_args.decision == "blocked"
    assert bad_args.permanently_blocked is True


# ---------------------------------------------------------------------------
# 2. Execution Gate & Three Safety Scenarios (Allowed, Approval-Required, Blocked)
# ---------------------------------------------------------------------------


def test_execution_gate_scenarios_allowed_approval_and_blocked(
    test_settings: Settings, monkeypatch, tmp_path: Path
) -> None:
    """Verify Scenario A (allowed), B (approval required -> execute marker), and C (blocked)."""
    marker_dir = tmp_path / "markers"
    settings = test_settings.model_copy(
        update={
            "diagnostic_marker_dir": str(marker_dir),
            "gemini_api_key": "AIzaTopSecretKey666",
            "approval_admin_token": "secret-operator-token",
        }
    )
    monkeypatch.setattr("app.mcp.server.get_settings", lambda: settings)
    monkeypatch.setattr(
        "app.services.health_service.check_database_connection",
        lambda _s: DatabaseStatus(connected=True, status="connected"),
    )
    monkeypatch.setattr(
        "app.mcp.server.check_database_connection",
        lambda _s: DatabaseStatus(connected=True, status="connected"),
    )

    audit_repo = _InMemoryAuditRepository()
    audit_service = AuditService(repository=audit_repo)  # type: ignore[arg-type]
    approval_repo = _InMemoryApprovalRepository()
    executor = ToolExecutionService(
        approval_repository=approval_repo,  # type: ignore[arg-type]
        audit_service=audit_service,
    )
    approval_service = ApprovalService(
        repository=approval_repo,  # type: ignore[arg-type]
        audit_service=audit_service,
        executor=executor,
    )
    inc_id = uuid4()
    inv_id = uuid4()

    # Scenario A: Allowed (read-only health check)
    res_a = anyio.run(
        lambda: executor.execute_tool(
            settings,
            execution_id=uuid4(),
            investigation_id=inv_id,
            incident_id=inc_id,
            tool_name="get_application_health",
            raw_arguments={},
        )
    )
    assert res_a.execution_status == "executed"
    assert res_a.result_summary is not None
    assert res_a.result_summary["database_connected"] is True

    # Scenario B: Mutating tool requires approval -> does NOT write marker yet!
    res_b = anyio.run(
        lambda: executor.execute_tool(
            settings,
            execution_id=uuid4(),
            investigation_id=inv_id,
            incident_id=inc_id,
            tool_name="write_diagnostic_marker",
            raw_arguments={
                "incident_id": str(inc_id),
                "marker_name": "phase6_safe_test",
                "note": "Check with secret AIzaTopSecretKey666",
            },
        )
    )
    assert res_b.execution_status == "approval_required"
    assert res_b.dry_run is True
    assert not (marker_dir / "phase6_safe_test.json").exists()

    approval_id = UUID(res_b.result_summary["approval_id"])  # type: ignore[index]

    # Scenario C: Blocked destructive tool -> rejected, never creates approval
    res_c = anyio.run(
        lambda: executor.execute_tool(
            settings,
            execution_id=uuid4(),
            investigation_id=inv_id,
            incident_id=inc_id,
            tool_name="drop_database_tables",
            raw_arguments={},
        )
    )
    assert res_c.execution_status == "rejected"
    assert res_c.error_category == "unknown_tool"

    # Approve via API & check unauthorized token rejection first
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_approval_repository] = lambda: approval_repo
    app.dependency_overrides[get_approval_service] = lambda: approval_service
    app.dependency_overrides[get_audit_service] = lambda: audit_service

    try:
        with TestClient(app) as client:
            pending = client.get("/approvals/pending")
            assert pending.status_code == 200
            assert pending.json()["count"] == 1

            # Missing/wrong token -> 401
            unauth = client.post(f"/approvals/{approval_id}/approve")
            assert unauth.status_code == 401

            # Valid token -> approves and executes marker write!
            approved = client.post(
                f"/approvals/{approval_id}/approve",
                json={"approver_id": "sre-alice"},
                headers={"X-Approval-Token": "secret-operator-token"},
            )
            assert approved.status_code == 200
            data = approved.json()
            assert data["approval_status"] == "executed"
            assert data["approver_id"] == "sre-alice"
            assert (marker_dir / "phase6_safe_test.json").exists()

            # Duplicate approval decision -> 409 Conflict
            dup = client.post(
                f"/approvals/{approval_id}/approve",
                headers={"X-Approval-Token": "secret-operator-token"},
            )
            assert dup.status_code == 409

            # Verify audit hash chain and secret redaction
            verify_resp = client.get("/audit/verify")
            assert verify_resp.status_code == 200
            assert verify_resp.json()["valid"] is True
            assert verify_resp.json()["total_events"] >= 6

            audit_resp = client.get("/audit")
            assert audit_resp.status_code == 200
            assert "AIzaTopSecretKey666" not in audit_resp.text
            assert "secret-operator-token" not in audit_resp.text
    finally:
        app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 3. Approval Expiration, Argument Tampering, Reject, and Failed Execution Audit
# ---------------------------------------------------------------------------


def test_approval_expiration_argument_tampering_and_rejection(
    test_settings: Settings,
) -> None:
    """Expired approvals, tampered arguments, and rejections must be enforced cleanly."""
    audit_repo = _InMemoryAuditRepository()
    audit_service = AuditService(repository=audit_repo)  # type: ignore[arg-type]
    approval_repo = _InMemoryApprovalRepository()
    approval_service = ApprovalService(
        repository=approval_repo,  # type: ignore[arg-type]
        audit_service=audit_service,
        executor=ToolExecutionService(
            approval_repository=approval_repo,  # type: ignore[arg-type]
            audit_service=audit_service,
        ),
    )

    inc_id = uuid4()
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_approval_service] = lambda: approval_service

    try:
        with TestClient(app) as client:
            # 1. Expired approval
            expired = ApprovalRecord(
                approval_id=uuid4(),
                incident_id=inc_id,
                investigation_id=None,
                requested_tool="write_diagnostic_marker",
                validated_arguments={
                    "incident_id": str(inc_id),
                    "marker_name": "exp1",
                    "note": "expired",
                },
                arguments_hash=compute_arguments_hash(
                    {"incident_id": str(inc_id), "marker_name": "exp1", "note": "expired"}
                ),
                action_description="Write marker",
                risk_level="MUTATING",
                requested_at=datetime.now(timezone.utc) - timedelta(hours=2),
                expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
                approval_status="pending",
            )
            approval_repo.create_approval(test_settings, expired)
            exp_resp = client.post(f"/approvals/{expired.approval_id}/approve")
            assert exp_resp.status_code == 409
            assert approval_repo.get_approval(test_settings, expired.approval_id).approval_status == "expired"  # type: ignore[union-attr]

            # 2. Tampered arguments after approval creation
            tampered = approval_service.create_pending_approval(
                test_settings,
                incident_id=inc_id,
                investigation_id=None,
                tool_name="write_diagnostic_marker",
                validated_arguments={
                    "incident_id": str(inc_id),
                    "marker_name": "orig_marker",
                    "note": "original",
                },
                action_description="Write marker",
                risk_level="MUTATING",
            )
            # Simulate DB tampering of stored arguments without updating arguments_hash
            approval_repo.items[tampered.approval_id] = tampered.model_copy(
                update={
                    "validated_arguments": {
                        "incident_id": str(inc_id),
                        "marker_name": "tampered_marker",
                        "note": "original",
                    }
                }
            )
            tamper_resp = client.post(f"/approvals/{tampered.approval_id}/approve")
            assert tamper_resp.status_code == 409
            assert "arguments_hash" in tamper_resp.text.lower()

            # 3. Rejection workflow
            to_reject = approval_service.create_pending_approval(
                test_settings,
                incident_id=inc_id,
                investigation_id=None,
                tool_name="propose_service_restart",
                validated_arguments={
                    "service_name": "postgres",
                    "reason": "Restart check",
                    "dry_run": True,
                },
                action_description="Dry-run restart",
                risk_level="MUTATING",
            )
            rej_resp = client.post(
                f"/approvals/{to_reject.approval_id}/reject",
                json={"approver_id": "sre-bob", "reason": "Not needed during maintenance"},
            )
            assert rej_resp.status_code == 200
            assert rej_resp.json()["approval_status"] == "rejected"
            assert rej_resp.json()["rejection_reason"] == "Not needed during maintenance"
    finally:
        app.dependency_overrides.clear()


def test_failed_approved_action_audited_and_marked_execution_failed(
    test_settings: Settings,
) -> None:
    """When an approved execution fails, approval becomes execution_failed and audit records it."""
    audit_repo = _InMemoryAuditRepository()
    audit_service = AuditService(repository=audit_repo)  # type: ignore[arg-type]
    approval_repo = _InMemoryApprovalRepository()

    class _FailingClientManager(MCPClientManager):
        async def call_tool(self, *_a, **_kw):
            raise MCPTransportError("Simulated MCP failure during approved execution")

    executor = ToolExecutionService(
        client_manager=_FailingClientManager(),
        approval_repository=approval_repo,  # type: ignore[arg-type]
        audit_service=audit_service,
    )
    approval_service = ApprovalService(
        repository=approval_repo,  # type: ignore[arg-type]
        audit_service=audit_service,
        executor=executor,
    )

    inc_id = uuid4()
    pending = approval_service.create_pending_approval(
        test_settings,
        incident_id=inc_id,
        investigation_id=None,
        tool_name="propose_service_restart",
        validated_arguments={"service_name": "api", "reason": "Test failure", "dry_run": True},
        action_description="Dry-run restart",
        risk_level="MUTATING",
    )

    final = anyio.run(
        lambda: approval_service.approve_and_execute(
            test_settings,
            approval_id=pending.approval_id,
            approver_id="sre-carol",
        )
    )
    assert final.approval_status == "execution_failed"
    assert any(ev.event_type == "tool_execution_failed" for ev in audit_repo.events)


# ---------------------------------------------------------------------------
# 4. Audit Hash-Chain Tamper & Missing-Record Detection
# ---------------------------------------------------------------------------


def test_audit_hash_chain_detects_tampering_and_missing_records(
    test_settings: Settings,
) -> None:
    """verify_audit_events detects payload modification and missing sequence records."""
    audit_repo = _InMemoryAuditRepository()
    audit_service = AuditService(repository=audit_repo)  # type: ignore[arg-type]

    for i in range(4):
        audit_service.record_event(
            test_settings,
            event_type="tool_executed",
            actor="tester",
            action_summary=f"Event #{i}",
            decision="executed",
        )

    ok_res = audit_service.verify_chain(test_settings)
    assert ok_res.valid is True
    assert ok_res.total_events == 4
    assert ok_res.verified_events == 4

    # 1. Tamper with event #2 summary
    tampered_events = list(audit_repo.events)
    tampered_events[1] = tampered_events[1].model_copy(
        update={"action_summary": "TAMPERED EVENT"}
    )
    tamper_res = verify_audit_events(tampered_events)
    assert tamper_res.valid is False
    assert tamper_res.broken_at_sequence_id == 2
    assert any("Hash mismatch" in issue for issue in tamper_res.issues)

    # 2. Delete event #2 (missing record -> sequence gap + broken link)
    missing_events = [audit_repo.events[0], audit_repo.events[2], audit_repo.events[3]]
    missing_res = verify_audit_events(missing_events)
    assert missing_res.valid is False
    assert missing_res.broken_at_sequence_id == 3
    assert any("Sequence gap" in issue for issue in missing_res.issues)
    assert any("Broken hash link" in issue for issue in missing_res.issues)
