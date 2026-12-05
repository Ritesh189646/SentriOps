"""Live MCP stdio subprocess & PostgreSQL investigation persistence integration tests."""

import os
from datetime import datetime, timezone
from uuid import uuid4

import anyio
import pytest

from app.config import Settings
from app.mcp.client_manager import MCPClientManager
from app.mcp.executor import ToolExecutionService
from app.migrations import apply_migrations
from app.models.ai import ObservedFact
from app.models.diagnosis import DiagnosisEvidenceReference, GeminiDiagnosisPayload
from app.models.incident import EvidenceRecord
from app.models.mcp import InvestigationRecord
from app.repositories.diagnosis_repository import DiagnosisRepository
from app.repositories.incident_repository import IncidentRepository
from app.repositories.investigation_repository import InvestigationRepository
from app.services.diagnosis_validator import DiagnosisValidator


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_DB_TEST") != "1",
    reason="Set RUN_LIVE_DB_TEST=1 to run live MCP stdio + PostgreSQL Phase 5 integration test.",
)
def test_live_mcp_stdio_tools_and_investigation_persistence() -> None:
    """Verify real MCP stdio server discovery, read-only tool calls, and DB persistence."""
    settings = Settings()
    apply_migrations(settings)

    stdio_settings = settings.model_copy(update={"mcp_transport": "stdio"})
    client_manager = MCPClientManager()

    # 1. Real MCP stdio handshake + list_tools()
    tool_names = anyio.run(lambda: client_manager.list_server_tools(stdio_settings))
    assert "get_application_health" in tool_names
    assert "run_predefined_diagnostic" in tool_names

    # 2. Seed incident + diagnosis in PostgreSQL
    inc_repo = IncidentRepository()
    diag_repo = DiagnosisRepository()
    inv_repo = InvestigationRepository()
    now = datetime.now(timezone.utc)

    incident, _ = inc_repo.upsert_active_incident(
        settings,
        fingerprint="integration-test:phase5-mcp-probe",
        title="Phase 5 live MCP stdio probe",
        description="Verifies real MCP stdio read-only tool execution and persistence.",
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

    diag_payload = GeminiDiagnosisPayload(
        summary="Probe diagnosis.",
        most_likely_cause="Synthetic Phase 5 integration probe.",
        observed_facts=[ObservedFact(statement="Probe recorded.", evidence_id=ev.id)],
        inferences=[],
        hypotheses=[],
        unknowns=["None"],
        supporting_evidence=[
            DiagnosisEvidenceReference(
                evidence_id=ev.id,
                relevance_explanation="Probe record.",
                source=ev.source,
            )
        ],
        contradicting_evidence=[],
        alternative_causes=["Test rerun"],
        confidence="low",
        uncertainty="Synthetic probe only.",
        recommended_investigation_steps=["Run get_application_health via MCP."],
    )
    diag, refs = DiagnosisValidator().validate_and_build(
        settings,
        diagnosis_id=uuid4(),
        incident_id=incident.id,
        payload=diag_payload,
        evidence_records=[ev],
        created_at=now,
        sie_status="skipped",
    )
    diag_repo.save_diagnosis(settings, diagnosis=diag, evidence_references=refs)

    # 3. Execute real read-only MCP tools over stdio + gated dry-run + unknown rejection
    executor = ToolExecutionService(client_manager=client_manager)
    inv_id = uuid4()

    ex_health = anyio.run(
        lambda: executor.execute_tool(
            stdio_settings,
            execution_id=uuid4(),
            investigation_id=inv_id,
            incident_id=incident.id,
            tool_name="get_application_health",
            raw_arguments={},
        )
    )
    assert ex_health.execution_status == "executed"
    assert ex_health.result_summary is not None
    assert ex_health.result_summary["database_connected"] is True

    ex_ping = anyio.run(
        lambda: executor.execute_tool(
            stdio_settings,
            execution_id=uuid4(),
            investigation_id=inv_id,
            incident_id=incident.id,
            tool_name="run_predefined_diagnostic",
            raw_arguments={"check_name": "database_ping"},
        )
    )
    assert ex_ping.execution_status == "executed"
    assert ex_ping.result_summary is not None
    assert ex_ping.result_summary["passed"] is True

    ex_unknown = anyio.run(
        lambda: executor.execute_tool(
            stdio_settings,
            execution_id=uuid4(),
            investigation_id=inv_id,
            incident_id=incident.id,
            tool_name="execute_command",
            raw_arguments={"cmd": "whoami"},
        )
    )
    assert ex_unknown.execution_status == "rejected"

    # 4. Persist investigation + tool executions to PostgreSQL and read back
    record = InvestigationRecord(
        investigation_id=inv_id,
        incident_id=incident.id,
        diagnosis_id=diag.diagnosis_id,
        status="completed",
        summary="Live MCP stdio read-only checks succeeded.",
        key_findings=["Database ping passed via MCP stdio."],
        evidence_and_tool_references=[f"execution:{ex_health.execution_id}", f"execution:{ex_ping.execution_id}"],
        uncertainty="Synthetic test case.",
        recommended_next_steps=[],
        tool_calls_count=3,
        executions=[ex_health, ex_ping, ex_unknown],
        model_provider="gemini",
        model_name=settings.gemini_model,
        started_at=now,
        completed_at=datetime.now(timezone.utc),
    )
    inv_repo.save_investigation(settings, investigation=record)

    loaded = inv_repo.get_latest_investigation(settings, incident.id)
    assert loaded is not None
    assert loaded.investigation_id == inv_id
    assert len(loaded.executions) == 3

    history = inv_repo.list_tool_executions(settings, incident.id)
    assert len(history) >= 3

    inc_repo.resolve_open_incident(
        settings,
        fingerprint="integration-test:phase5-mcp-probe",
        resolved_at=datetime.now(timezone.utc),
    )
