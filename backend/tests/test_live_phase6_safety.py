"""Live PostgreSQL + MCP stdio integration tests for Phase 6 safety, approval & audit."""

import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import anyio
import pytest

from app.config import Settings
from app.mcp.executor import ToolExecutionService
from app.migrations import apply_migrations
from app.repositories.incident_repository import IncidentRepository
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_DB_TEST") != "1",
    reason="Set RUN_LIVE_DB_TEST=1 to run live Phase 6 PostgreSQL + MCP safety tests.",
)
def test_live_phase6_scenarios_and_audit_chain_integrity() -> None:
    """Run Scenarios A (allowed), B (approval -> execute), C (blocked) and verify audit chain."""
    settings = Settings().model_copy(update={"mcp_transport": "stdio"})
    apply_migrations(settings)

    inc_repo = IncidentRepository()
    now = datetime.now(timezone.utc)
    incident, _ = inc_repo.upsert_active_incident(
        settings,
        fingerprint="integration-test:phase6-safety",
        title="Phase 6 live safety & approval probe",
        description="Verifies policy gate, human approval, marker execution, and audit hash chain.",
        severity="low",
        source="integration_test",
        observed_at=now,
    )

    executor = ToolExecutionService()
    approval_service = ApprovalService()
    audit_service = AuditService()

    # Scenario A: Read-only allowed via real MCP stdio
    res_a = anyio.run(
        lambda: executor.execute_tool(
            settings,
            execution_id=uuid4(),
            investigation_id=None,
            incident_id=incident.id,
            tool_name="get_application_health",
            raw_arguments={},
        )
    )
    assert res_a.execution_status == "executed"

    # Scenario B: Mutating action gated -> creates pending approval -> approved -> executes
    marker_name = f"live_marker_{uuid4().hex[:8]}"
    res_b = anyio.run(
        lambda: executor.execute_tool(
            settings,
            execution_id=uuid4(),
            investigation_id=None,
            incident_id=incident.id,
            tool_name="write_diagnostic_marker",
            raw_arguments={
                "incident_id": str(incident.id),
                "marker_name": marker_name,
                "note": "Phase 6 live approval demo",
            },
        )
    )
    assert res_b.execution_status == "approval_required"
    approval_id = res_b.result_summary["approval_id"]  # type: ignore[index]

    approved = anyio.run(
        lambda: approval_service.approve_and_execute(
            settings,
            approval_id=approval_id,
            approver_id="live-integration-operator",
        )
    )
    assert approved.approval_status == "executed"
    marker_file = Path(settings.diagnostic_marker_dir) / f"{marker_name}.json"
    assert marker_file.exists()
    marker_file.unlink(missing_ok=True)

    # Scenario C: Blocked destructive tool rejected
    res_c = anyio.run(
        lambda: executor.execute_tool(
            settings,
            execution_id=uuid4(),
            investigation_id=None,
            incident_id=incident.id,
            tool_name="remove_docker_volumes",
            raw_arguments={},
        )
    )
    assert res_c.execution_status == "rejected"

    # Audit hash chain verification across all persisted PostgreSQL audit_ledger rows
    verification = audit_service.verify_chain(settings)
    assert verification.valid is True
    assert verification.total_events >= 6

    inc_repo.resolve_open_incident(
        settings,
        fingerprint="integration-test:phase6-safety",
        resolved_at=datetime.now(timezone.utc),
    )
