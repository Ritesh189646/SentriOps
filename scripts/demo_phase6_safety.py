"""Reproducible Phase 6 safety demonstration (Scenarios A, B, C + audit verification).

Runs inside the API container (or against PostgreSQL) to demonstrate:
  - Scenario A (Allowed): Read-only get_application_health executes automatically.
  - Scenario B (Approval Required): write_diagnostic_marker stops as pending, waits for
    explicit human approval via ApprovalService, executes only after approval, and records result.
  - Scenario C (Blocked): remove_docker_volumes is rejected by SafetyPolicyService.
  - Audit Integrity: Verifies the SHA-256 hash chain across audit_ledger.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from uuid import uuid4

import anyio

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import get_settings  # noqa: E402
from app.mcp.executor import get_tool_execution_service  # noqa: E402
from app.repositories.incident_repository import get_incident_repository  # noqa: E402
from app.services.approval_service import get_approval_service  # noqa: E402
from app.services.audit_service import get_audit_service  # noqa: E402


async def _run_demo() -> dict:
    settings = get_settings()
    inc_repo = get_incident_repository()
    incidents, mode = inc_repo.list_incidents(settings, limit=10)
    if mode != "postgresql" or not incidents:
        raise RuntimeError("PostgreSQL must be reachable and contain at least one incident.")

    incident = incidents[0]
    executor = get_tool_execution_service()
    approval_service = get_approval_service()
    audit_service = get_audit_service()
    inv_id = uuid4()

    # Scenario A: Read-only allowed
    scenario_a = await executor.execute_tool(
        settings,
        execution_id=uuid4(),
        investigation_id=None,
        incident_id=incident.id,
        tool_name="get_application_health",
        raw_arguments={},
    )

    # Scenario B: Approval required -> approve -> execute controlled marker
    marker_name = f"demo_marker_{uuid4().hex[:8]}"
    scenario_b_before = await executor.execute_tool(
        settings,
        execution_id=uuid4(),
        investigation_id=None,
        incident_id=incident.id,
        tool_name="write_diagnostic_marker",
        raw_arguments={
            "incident_id": str(incident.id),
            "marker_name": marker_name,
            "note": "Reproducible Phase 6 approval demonstration",
        },
    )
    approval_id = scenario_b_before.result_summary["approval_id"]  # type: ignore[index]
    scenario_b_after = await approval_service.approve_and_execute(
        settings,
        approval_id=approval_id,
        approver_id="demo-operator",
    )

    # Scenario C: Permanently blocked destructive tool
    scenario_c = await executor.execute_tool(
        settings,
        execution_id=uuid4(),
        investigation_id=None,
        incident_id=incident.id,
        tool_name="remove_docker_volumes",
        raw_arguments={},
    )

    chain = audit_service.verify_chain(settings)
    return {
        "incident_id": str(incident.id),
        "scenario_a_allowed": {
            "tool": scenario_a.tool_name,
            "status": scenario_a.execution_status,
            "result": scenario_a.result_summary,
        },
        "scenario_b_approval": {
            "before_approval_status": scenario_b_before.execution_status,
            "approval_id": str(approval_id),
            "after_approval_status": scenario_b_after.approval_status,
            "approver_id": scenario_b_after.approver_id,
            "execution_result": scenario_b_after.execution_result,
        },
        "scenario_c_blocked": {
            "tool": scenario_c.tool_name,
            "status": scenario_c.execution_status,
            "error_category": scenario_c.error_category,
            "error_message": scenario_c.error_message,
        },
        "audit_chain_verification": chain.model_dump(mode="json"),
    }


def main() -> int:
    output = anyio.run(_run_demo)
    print(json.dumps(output, indent=2))
    return 0 if output["audit_chain_verification"]["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
