"""Unit and API tests for SentriOps Service Testing authorization, SSRF guard, and AI/incident integration."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

import anyio
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.main import app
from app.mcp.registry import get_tool_registry
from app.models.diagnosis import DiagnosisEvidenceReference, DiagnosisRecord
from app.models.incident import EvidenceRecord, IncidentRecord
from app.models.safety import ApprovalRecord, AuditEventRecord
from app.models.service_testing import ServiceTargetRecord, ServiceTestRunRecord
from app.repositories.audit_repository import GENESIS_HASH, compute_audit_event_hash
from app.routes.approvals import get_approval_service as route_get_approval_service
from app.routes.service_testing import (
    get_service_testing_service as route_get_service_testing_service,
)
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService, verify_audit_events
from app.services.safety_policy_service import SafetyPolicyService
from app.services.service_testing_service import (
    HttpProbeOutput,
    ServiceTestingService,
    SslProbeOutput,
)


class _MemServiceRepo:
    def __init__(self) -> None:
        self.services: dict[UUID, ServiceTargetRecord] = {}
        self.runs: list[ServiceTestRunRecord] = []

    def create_service(self, _s: Settings, record: ServiceTargetRecord) -> None:
        self.services[record.service_id] = record

    def update_service(self, _s: Settings, record: ServiceTargetRecord) -> None:
        self.services[record.service_id] = record

    def get_service(self, _s: Settings, service_id: UUID) -> ServiceTargetRecord | None:
        return self.services.get(service_id)

    def get_by_approval_id(
        self, _s: Settings, approval_id: UUID
    ) -> ServiceTargetRecord | None:
        for svc in self.services.values():
            if svc.approval_id == approval_id:
                return svc
        return None

    def list_services(self, _s: Settings, *, limit: int = 100) -> list[ServiceTargetRecord]:
        items = sorted(self.services.values(), key=lambda s: s.created_at, reverse=True)
        return items[:limit]

    def create_test_run(self, _s: Settings, record: ServiceTestRunRecord) -> None:
        self.runs.append(record)

    def list_test_runs(
        self, _s: Settings, *, service_id: UUID | None = None, limit: int = 50
    ) -> list[ServiceTestRunRecord]:
        items = list(self.runs)
        if service_id is not None:
            items = [r for r in items if r.service_id == service_id]
        items.sort(key=lambda r: r.started_at, reverse=True)
        return items[:limit]


class _MemApprovalRepo:
    def __init__(self) -> None:
        self.records: dict[UUID, ApprovalRecord] = {}

    def create_approval(self, _s: Settings, approval: ApprovalRecord) -> ApprovalRecord:
        self.records[approval.approval_id] = approval
        return approval

    def update_approval(self, _s: Settings, approval: ApprovalRecord) -> ApprovalRecord:
        self.records[approval.approval_id] = approval
        return approval

    def get_approval(self, _s: Settings, approval_id: UUID) -> ApprovalRecord | None:
        return self.records.get(approval_id)

    def list_approvals(
        self, _s: Settings, *, status: str | None = None, incident_id: UUID | None = None, **_kw: Any
    ) -> list[ApprovalRecord]:
        items = list(self.records.values())
        if status is not None:
            items = [i for i in items if i.approval_status == status]
        if incident_id is not None:
            items = [i for i in items if i.incident_id == incident_id]
        return items


class _MemIncidentRepo:
    def __init__(self) -> None:
        self.incidents: dict[UUID, IncidentRecord] = {}
        self.evidence: dict[UUID, list[EvidenceRecord]] = {}

    def upsert_active_incident(
        self,
        _s: Settings,
        *,
        fingerprint: str,
        title: str,
        description: str,
        severity: str,
        source: str,
        observed_at: datetime,
    ) -> tuple[IncidentRecord, bool]:
        for inc in self.incidents.values():
            if inc.fingerprint == fingerprint and inc.status == "open":
                updated = inc.model_copy(update={"last_seen_at": observed_at, "updated_at": observed_at})
                self.incidents[inc.id] = updated
                return updated, False
        inc = IncidentRecord(
            id=uuid4(),
            fingerprint=fingerprint,
            title=title,
            description=description,
            severity=severity,  # type: ignore[arg-type]
            status="open",
            source=source,
            first_seen_at=observed_at,
            last_seen_at=observed_at,
            created_at=observed_at,
            updated_at=observed_at,
        )
        self.incidents[inc.id] = inc
        return inc, True

    def add_evidence(self, _s: Settings, items: list[EvidenceRecord]) -> int:
        for ev in items:
            self.evidence.setdefault(ev.incident_id, []).append(ev)
        return len(items)

    def resolve_open_incident(
        self, _s: Settings, *, fingerprint: str, resolved_at: datetime
    ) -> IncidentRecord | None:
        for inc in list(self.incidents.values()):
            if inc.fingerprint == fingerprint and inc.status == "open":
                res = inc.model_copy(
                    update={"status": "resolved", "resolved_at": resolved_at, "updated_at": resolved_at}
                )
                self.incidents[inc.id] = res
                return res
        return None


class _MemAuditRepo:
    def __init__(self) -> None:
        self.events: list[AuditEventRecord] = []

    def append_event(
        self,
        _s: Settings,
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
        prev = self.events[-1].current_hash if self.events else GENESIS_HASH
        cur = compute_audit_event_hash(
            event_id=event_id,
            event_type=event_type,
            incident_id=incident_id,
            investigation_id=investigation_id,
            actor=actor,
            timestamp=timestamp,
            action_summary=action_summary,
            decision=decision,
            relevant_references=relevant_references,
            previous_hash=prev,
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
            previous_hash=prev,
            current_hash=cur,
        )
        self.events.append(rec)
        return rec

    def list_events(self, _s: Settings, **_kw: Any) -> list[AuditEventRecord]:
        return list(reversed(self.events))

    def list_all_for_verification(self, _s: Settings) -> list[AuditEventRecord]:
        return list(self.events)


class _FakeIndexing:
    def __init__(self) -> None:
        self.indexed_incidents: list[UUID] = []

    def index_incident_evidence(self, _s: Settings, incident_id: UUID) -> None:
        self.indexed_incidents.append(incident_id)


class _FakeDiagnosis:
    def __init__(self, inc_repo: _MemIncidentRepo) -> None:
        self.inc_repo = inc_repo
        self.diagnosed_incidents: list[UUID] = []

    def diagnose_incident(self, _s: Settings, incident_id: UUID) -> DiagnosisRecord:
        self.diagnosed_incidents.append(incident_id)
        evs = self.inc_repo.evidence.get(incident_id, [])
        return DiagnosisRecord(
            incident_id=incident_id,
            diagnosis_id=uuid4(),
            summary="Service returned HTTP 503 during health check.",
            most_likely_cause="Upstream application error",
            observed_facts=[],
            inferences=["Health endpoint returned HTTP 503"],
            hypotheses=[],
            unknowns=[],
            supporting_evidence=[
                DiagnosisEvidenceReference(
                    evidence_id=evs[0].id,
                    relevance_explanation="Captures failed HTTP check",
                    source="service_testing_service",
                )
            ]
            if evs
            else [],
            contradicting_evidence=[],
            alternative_causes=[],
            confidence="medium",
            confidence_interpretation="Medium",
            uncertainty="Root host cause requires log inspection",
            recommended_investigation_steps=[],
            created_at=datetime.now(timezone.utc),
            model_provider="gemini",
            model_name="gemini-2.5-flash",
        )


def _build_harness(
    test_settings: Settings,
    *,
    http_out: HttpProbeOutput | None = None,
    ssl_out: SslProbeOutput | None = None,
    dns_ips: list[str] | None = None,
) -> dict[str, Any]:
    svc_repo = _MemServiceRepo()
    app_repo = _MemApprovalRepo()
    inc_repo = _MemIncidentRepo()
    audit_repo = _MemAuditRepo()
    audit = AuditService(repository=audit_repo)  # type: ignore[arg-type]
    indexing = _FakeIndexing()
    diagnosis = _FakeDiagnosis(inc_repo)

    policy = SafetyPolicyService()
    approval_service = ApprovalService(
        repository=app_repo,  # type: ignore[arg-type]
        policy_service=policy,
        audit_service=audit,
        service_testing_repository=svc_repo,  # type: ignore[arg-type]
    )

    state = {
        "http": http_out
        or HttpProbeOutput(reachable=True, status_code=200, latency_ms=42.5, json_health_status="healthy"),
        "ssl": ssl_out
        or SslProbeOutput(
            checked=True,
            valid=True,
            days_remaining=90,
            expires_at=datetime.now(timezone.utc) + timedelta(days=90),
            issuer="CN=Let's Encrypt",
        ),
    }

    service = ServiceTestingService(
        repository=svc_repo,  # type: ignore[arg-type]
        incident_repository=inc_repo,  # type: ignore[arg-type]
        approval_service=approval_service,
        audit_service=audit,
        diagnosis_service=diagnosis,  # type: ignore[arg-type]
        indexing_service=indexing,  # type: ignore[arg-type]
        dns_resolver=lambda _host: dns_ips if dns_ips is not None else ["93.184.216.34"],
        http_probe=lambda _url, _timeout: state["http"],
        ssl_probe=lambda _host, _port, _timeout: state["ssl"],
    )
    return {
        "settings": test_settings,
        "svc_repo": svc_repo,
        "app_repo": app_repo,
        "inc_repo": inc_repo,
        "audit_repo": audit_repo,
        "indexing": indexing,
        "diagnosis": diagnosis,
        "approval_service": approval_service,
        "service": service,
        "state": state,
    }


def test_mcp_tool_registry_exposes_service_testing_tools() -> None:
    """MCP allowlist includes both Service Testing registration gate and read-only runner."""
    registry = get_tool_registry()
    names = {t.name for t in registry.list_definitions()}
    assert "authorize_service_target" in names
    assert "run_registered_service_test" in names
    assert registry.get("authorize_service_target").requires_approval is True
    assert registry.get("run_registered_service_test").risk_level == "READ_ONLY"


def test_ssrf_and_ownership_validation_block_unauthorized_targets(
    test_settings: Settings, monkeypatch
) -> None:
    """Registration requires explicit ownership and blocks localhost, private, and metadata IPs."""
    monkeypatch.setattr("app.main.apply_migrations", lambda _s: [])
    h = _build_harness(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[route_get_service_testing_service] = lambda: h["service"]
    app.dependency_overrides[route_get_approval_service] = lambda: h["approval_service"]

    try:
        with TestClient(app) as client:
            # Missing ownership confirmation
            r_unconfirmed = client.post(
                "/service-testing/services",
                json={
                    "name": "Example API",
                    "base_url": "https://api.example.com",
                    "health_path": "/health",
                    "authorized_by": "sre-lead",
                    "authorization_note": "Owned production API",
                    "ownership_confirmed": False,
                },
            )
            assert r_unconfirmed.status_code == 422

            # Cloud metadata IP blocked
            r_meta = client.post(
                "/service-testing/services",
                json={
                    "name": "Metadata Probe",
                    "base_url": "http://169.254.169.254",
                    "health_path": "/latest/meta-data",
                    "authorized_by": "sre-lead",
                    "authorization_note": "Testing block",
                    "ownership_confirmed": True,
                },
            )
            assert r_meta.status_code == 403

            # Loopback blocked by default
            r_local = client.post(
                "/service-testing/services",
                json={
                    "name": "Local Probe",
                    "base_url": "http://127.0.0.1:8000",
                    "health_path": "/health",
                    "authorized_by": "sre-lead",
                    "authorization_note": "Testing loopback block",
                    "ownership_confirmed": True,
                },
            )
            assert r_local.status_code == 403

        # DNS resolving to private IP blocked
        h_dns = _build_harness(test_settings, dns_ips=["10.0.0.5"])
        app.dependency_overrides[route_get_service_testing_service] = lambda: h_dns["service"]
        with TestClient(app) as client:
            r_dns = client.post(
                "/service-testing/services",
                json={
                    "name": "Internal DNS",
                    "base_url": "https://internal.example.com",
                    "health_path": "/health",
                    "authorized_by": "sre-lead",
                    "authorization_note": "Testing DNS rebinding guard",
                    "ownership_confirmed": True,
                },
            )
            assert r_dns.status_code == 403
            assert any(
                e.event_type == "service_registration_blocked" for e in h_dns["audit_repo"].events
            )
    finally:
        app.dependency_overrides.clear()


def test_service_testing_approval_execution_failure_incident_diagnosis_and_revoke(
    test_settings: Settings, monkeypatch
) -> None:
    """Full lifecycle: register -> blocked until approved -> approve -> pass -> fail -> incident+SIE+Gemini -> recover -> revoke."""
    monkeypatch.setattr("app.main.apply_migrations", lambda _s: [])
    h = _build_harness(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[route_get_service_testing_service] = lambda: h["service"]
    app.dependency_overrides[route_get_approval_service] = lambda: h["approval_service"]

    try:
        with TestClient(app) as client:
            # 1. Register service -> creates pending_approval + Phase 6 approval request
            reg = client.post(
                "/service-testing/services",
                json={
                    "name": "Status API",
                    "base_url": "https://status.example.com",
                    "health_path": "/health",
                    "authorized_by": "sre-lead",
                    "authorization_note": "Authorized SRE synthetic check for status API",
                    "ownership_confirmed": True,
                    "check_health": True,
                    "check_http_status": True,
                    "check_response_time": True,
                    "check_ssl": True,
                    "expected_status_code": 200,
                    "max_response_time_ms": 1500,
                    "ssl_expiry_warning_days": 14,
                    "auto_diagnose_on_failure": True,
                },
            )
            assert reg.status_code == 200
            svc = reg.json()
            svc_id = svc["service_id"]
            approval_id = svc["approval_id"]
            assert svc["authorization_status"] == "pending_approval"
            assert approval_id is not None

            # 2. Cannot execute checks before human approval
            blocked_run = client.post(f"/service-testing/services/{svc_id}/run", json={})
            assert blocked_run.status_code == 403
            assert any(e.event_type == "service_test_blocked" for e in h["audit_repo"].events)

            # 3. Approve via Phase 6 human approval endpoint
            approved = client.post(
                f"/approvals/{approval_id}/approve",
                json={"approver_id": "security-lead"},
            )
            assert approved.status_code == 200
            assert approved.json()["approval_status"] == "executed"
            assert client.get(f"/service-testing/services/{svc_id}").json()["authorization_status"] == "approved"

            # 4. Run passing safe checks
            pass_run = client.post(f"/service-testing/services/{svc_id}/run", json={})
            assert pass_run.status_code == 200
            assert pass_run.json()["overall_status"] == "passed"
            assert pass_run.json()["incident_id"] is None

            # 5. Simulate endpoint 503 failure -> incident + evidence + SIE + Gemini diagnosis
            h["state"]["http"] = HttpProbeOutput(
                reachable=True,
                status_code=503,
                latency_ms=115.0,
                json_health_status="unhealthy",
            )
            fail_run = client.post(f"/service-testing/services/{svc_id}/run", json={})
            assert fail_run.status_code == 200
            fail_body = fail_run.json()
            assert fail_body["overall_status"] == "failed"
            assert fail_body["http_status"] == 503
            assert fail_body["incident_id"] is not None
            assert fail_body["diagnosis_id"] is not None

            inc_uuid = UUID(fail_body["incident_id"])
            assert h["inc_repo"].incidents[inc_uuid].status == "open"
            assert len(h["inc_repo"].evidence[inc_uuid]) == 1
            assert inc_uuid in h["indexing"].indexed_incidents
            assert inc_uuid in h["diagnosis"].diagnosed_incidents

            # 6. History shows both runs
            runs_resp = client.get(f"/service-testing/services/{svc_id}/runs")
            assert runs_resp.status_code == 200
            assert runs_resp.json()["count"] == 2

            # 7. Recovery resolves the open incident automatically when check passes again
            h["state"]["http"] = HttpProbeOutput(
                reachable=True,
                status_code=200,
                latency_ms=35.0,
                json_health_status="healthy",
            )
            rec_run = client.post(f"/service-testing/services/{svc_id}/run", json={})
            assert rec_run.status_code == 200
            assert rec_run.json()["overall_status"] == "passed"
            assert h["inc_repo"].incidents[inc_uuid].status == "resolved"

            # 8. Revoke authorization -> subsequent runs blocked
            rev = client.post(f"/service-testing/services/{svc_id}/revoke", json={})
            assert rev.status_code == 200
            assert rev.json()["authorization_status"] == "revoked"
            blocked_after_revoke = client.post(f"/service-testing/services/{svc_id}/run", json={})
            assert blocked_after_revoke.status_code == 403

            assert verify_audit_events(h["audit_repo"].events).valid is True
    finally:
        app.dependency_overrides.clear()
