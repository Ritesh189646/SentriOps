"""Authorized Service Testing service: SSRF guard, safe HTTP/SSL probes, and incident/AI wiring."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlparse
from uuid import UUID, uuid4

import httpx

from app.config import Settings
from app.logging_config import get_logger, sanitize_structure, sanitize_text
from app.models.incident import EvidenceRecord
from app.models.service_testing import (
    RegisterServiceRequest,
    ServiceCheckDetail,
    ServiceTargetListResponse,
    ServiceTargetRecord,
    ServiceTestOverallStatus,
    ServiceTestRunListResponse,
    ServiceTestRunRecord,
)
from app.repositories.incident_repository import IncidentRepository, get_incident_repository
from app.repositories.service_testing_repository import (
    ServiceTestingRepository,
    get_service_testing_repository,
)
from app.services.approval_service import ApprovalService, get_approval_service
from app.services.audit_service import AuditService, get_audit_service
from app.services.diagnosis_service import DiagnosisService, get_diagnosis_service
from app.services.evidence_indexing_service import (
    EvidenceIndexingService,
    get_evidence_indexing_service,
)
from app.services.evidence_service import collect_recovery_evidence
from app.database import DatabaseStatus
from app.services.health_service import HealthReport

logger = get_logger("service_testing")

_ALWAYS_BLOCKED_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata",
    }
)


class ServiceNotFoundError(LookupError):
    """Raised when a service_id does not exist."""


class ServiceTargetValidationError(ValueError):
    """Raised when service target registration inputs or URL format are invalid."""


class ServiceAuthorizationError(PermissionError):
    """Raised when attempting to test an unauthorized target or SSRF-blocked host."""


@dataclass(frozen=True)
class HttpProbeOutput:
    """Factual HTTP response captured by the bounded read-only probe."""

    reachable: bool
    status_code: int | None
    latency_ms: float | None
    json_health_status: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class SslProbeOutput:
    """Factual TLS/SSL certificate metadata captured for HTTPS endpoints."""

    checked: bool
    valid: bool | None
    days_remaining: int | None = None
    expires_at: datetime | None = None
    issuer: str | None = None
    error: str | None = None


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_local: bool) -> str | None:
    if str(ip_obj) in ("169.254.169.254", "fd00:ec2::254") or ip_obj.is_link_local:
        return "Cloud metadata / link-local IP addresses are blocked."
    if ip_obj.is_multicast or ip_obj.is_unspecified:
        return "Multicast or unspecified IP targets are blocked."
    if not allow_local and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved):
        return (
            f"Private/loopback IP '{ip_obj}' is blocked unless explicitly allowed by server config."
        )
    return None


def _default_dns_resolver(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    return list({info[4][0] for info in infos if info[4]})


def _default_http_probe(target_url: str, timeout_seconds: float) -> HttpProbeOutput:
    start = time.perf_counter()
    try:
        with httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
        ) as client:
            response = client.get(target_url, headers={"User-Agent": "SentriOps-ServiceCheck/1.0"})
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        json_status: str | None = None
        content_type = response.headers.get("content-type", "")
        if "application/json" in content_type.lower():
            try:
                body = response.json()
                if isinstance(body, dict) and isinstance(body.get("status"), str):
                    json_status = body["status"].strip().lower()
            except Exception:
                json_status = None
        return HttpProbeOutput(
            reachable=True,
            status_code=response.status_code,
            latency_ms=elapsed_ms,
            json_health_status=json_status,
        )
    except httpx.TimeoutException:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return HttpProbeOutput(
            reachable=False,
            status_code=None,
            latency_ms=elapsed_ms,
            error=f"HTTP probe timed out after {timeout_seconds}s",
        )
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return HttpProbeOutput(
            reachable=False,
            status_code=None,
            latency_ms=elapsed_ms,
            error=f"HTTP request failed ({type(exc).__name__})",
        )


def _default_ssl_probe(hostname: str, port: int, timeout_seconds: float) -> SslProbeOutput:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=min(timeout_seconds, 10.0)) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
        if not cert:
            return SslProbeOutput(checked=True, valid=False, error="Peer presented no SSL certificate")
        not_after_raw = cert.get("notAfter")
        if not not_after_raw:
            return SslProbeOutput(checked=True, valid=False, error="Certificate missing notAfter field")
        expires_at = parsedate_to_datetime(str(not_after_raw))
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        days_remaining = int((expires_at - datetime.now(timezone.utc)).total_seconds() // 86400)
        issuer_parts = cert.get("issuer", ())
        issuer_text = ", ".join(
            f"{k}={v}" for rdn in issuer_parts for (k, v) in rdn
        )[:200]
        return SslProbeOutput(
            checked=True,
            valid=days_remaining >= 0,
            days_remaining=days_remaining,
            expires_at=expires_at,
            issuer=issuer_text or None,
            error=None if days_remaining >= 0 else f"SSL certificate expired {abs(days_remaining)}d ago",
        )
    except ssl.SSLError as exc:
        return SslProbeOutput(
            checked=True,
            valid=False,
            error=f"SSL verification error ({type(exc).__name__})",
        )
    except Exception as exc:
        return SslProbeOutput(
            checked=True,
            valid=False,
            error=f"SSL connection failed ({type(exc).__name__})",
        )


class ServiceTestingService:
    """Manages authorized endpoint registration, safe checks, and incident/AI integration."""

    def __init__(
        self,
        *,
        repository: ServiceTestingRepository | None = None,
        incident_repository: IncidentRepository | None = None,
        approval_service: ApprovalService | None = None,
        audit_service: AuditService | None = None,
        diagnosis_service: DiagnosisService | None = None,
        indexing_service: EvidenceIndexingService | None = None,
        dns_resolver: Callable[[str], list[str]] = _default_dns_resolver,
        http_probe: Callable[[str, float], HttpProbeOutput] = _default_http_probe,
        ssl_probe: Callable[[str, int, float], SslProbeOutput] = _default_ssl_probe,
    ) -> None:
        self._repo = (
            repository if repository is not None else get_service_testing_repository()
        )
        self._incident_repo = (
            incident_repository if incident_repository is not None else get_incident_repository()
        )
        self._approval_service = (
            approval_service if approval_service is not None else get_approval_service()
        )
        self._audit = audit_service if audit_service is not None else get_audit_service()
        self._diagnosis = (
            diagnosis_service if diagnosis_service is not None else get_diagnosis_service()
        )
        self._indexing = (
            indexing_service if indexing_service is not None else get_evidence_indexing_service()
        )
        self._dns_resolver = dns_resolver
        self._http_probe = http_probe
        self._ssl_probe = ssl_probe

    def validate_target(
        self,
        settings: Settings,
        *,
        base_url: str,
        health_path: str,
        resolve_dns: bool = False,
    ) -> tuple[str, str, str, int]:
        """Validate URL syntax and enforce strict SSRF protection."""
        cleaned_url = base_url.strip().rstrip("/")
        parsed = urlparse(cleaned_url)
        if parsed.scheme not in ("http", "https"):
            raise ServiceTargetValidationError("base_url must start with http:// or https://")
        if parsed.username or parsed.password:
            raise ServiceTargetValidationError("base_url must not contain embedded credentials")
        if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
            raise ServiceTargetValidationError(
                "base_url must be origin only (scheme + host + optional port); put endpoint path in health_path"
            )

        hostname = (parsed.hostname or "").strip().lower()
        if not hostname:
            raise ServiceTargetValidationError("base_url must include a valid hostname")
        if hostname in _ALWAYS_BLOCKED_HOSTS:
            raise ServiceAuthorizationError(
                f"Target host '{hostname}' is permanently blocked by SSRF security policy."
            )

        cleaned_path = health_path.strip()
        if not cleaned_path.startswith("/") or ".." in cleaned_path or any(
            ch.isspace() for ch in cleaned_path
        ):
            raise ServiceTargetValidationError(
                "health_path must start with '/' and must not contain whitespace or '..'"
            )

        allow_local = settings.service_test_allow_local_targets or (
            hostname in {h.strip().lower() for h in settings.service_test_allowed_hosts}
        )

        # Check literal IP target
        try:
            ip_obj = ipaddress.ip_address(hostname)
            reason = _is_disallowed_ip(ip_obj, allow_local=allow_local)
            if reason is not None:
                raise ServiceAuthorizationError(reason)
        except ValueError:
            if hostname == "localhost" and not allow_local:
                raise ServiceAuthorizationError(
                    "Loopback host 'localhost' is blocked unless explicitly allowed by server config."
                )
            if resolve_dns:
                try:
                    resolved_ips = self._dns_resolver(hostname)
                except OSError:
                    resolved_ips = []
                for raw_ip in resolved_ips:
                    try:
                        ip_obj = ipaddress.ip_address(raw_ip)
                        reason = _is_disallowed_ip(ip_obj, allow_local=allow_local)
                        if reason is not None:
                            raise ServiceAuthorizationError(
                                f"DNS resolved '{hostname}' to restricted IP: {reason}"
                            )
                    except ValueError:
                        continue

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return cleaned_url, cleaned_path, hostname, port

    def register_service(
        self,
        settings: Settings,
        req: RegisterServiceRequest,
        *,
        provided_token: str | None = None,
    ) -> ServiceTargetRecord:
        """Register an endpoint and create a mandatory Phase 6 human approval request."""
        self._approval_service.verify_optional_token(settings, provided_token)

        if not req.ownership_confirmed:
            raise ServiceTargetValidationError(
                "Explicit ownership or written authorization confirmation (ownership_confirmed=true) is required."
            )

        try:
            clean_url, clean_path, _, _ = self.validate_target(
                settings,
                base_url=req.base_url,
                health_path=req.health_path,
                resolve_dns=True,
            )
        except ServiceAuthorizationError as exc:
            self._audit.record_event(
                settings,
                event_type="service_registration_blocked",
                actor=req.authorized_by,
                action_summary=f"Blocked registration of '{req.base_url}': {exc}",
                decision="blocked",
                relevant_references={"base_url": req.base_url},
            )
            raise

        now = datetime.now(timezone.utc)
        service_id = uuid4()
        secrets = settings.get_all_secrets()
        clean_name = sanitize_text(req.name.strip(), secrets=secrets)
        clean_author = sanitize_text(req.authorized_by.strip(), secrets=secrets)
        clean_note = sanitize_text(req.authorization_note.strip(), secrets=secrets)

        approval = self._approval_service.create_pending_approval(
            settings,
            incident_id=None,
            investigation_id=None,
            tool_name="authorize_service_target",
            validated_arguments={
                "service_id": str(service_id),
                "name": clean_name,
                "base_url": clean_url,
                "health_path": clean_path,
                "authorized_by": clean_author,
            },
            action_description=(
                f"Authorize safe monitoring checks against '{clean_name}' ({clean_url}{clean_path})"
            ),
            risk_level="MUTATING",
        )

        record = ServiceTargetRecord(
            service_id=service_id,
            name=clean_name,
            base_url=clean_url,
            health_path=clean_path,
            authorized_by=clean_author,
            authorization_note=clean_note,
            ownership_confirmed=True,
            authorization_status="pending_approval",
            approval_id=approval.approval_id,
            check_health=req.check_health,
            check_http_status=req.check_http_status,
            check_response_time=req.check_response_time,
            check_ssl=req.check_ssl,
            expected_status_code=req.expected_status_code,
            max_response_time_ms=req.max_response_time_ms,
            ssl_expiry_warning_days=req.ssl_expiry_warning_days,
            auto_diagnose_on_failure=req.auto_diagnose_on_failure,
            created_at=now,
            updated_at=now,
        )
        self._repo.create_service(settings, record)
        self._audit.record_event(
            settings,
            event_type="service_registered",
            actor=clean_author,
            action_summary=(
                f"Registered service '{clean_name}' ({clean_url}{clean_path}) awaiting approval {approval.approval_id}"
            ),
            decision="approval_required",
            relevant_references={
                "service_id": str(service_id),
                "approval_id": str(approval.approval_id),
                "base_url": clean_url,
            },
        )
        return record

    def revoke_service(
        self,
        settings: Settings,
        service_id: UUID,
        *,
        revoked_by: str = "sre-operator",
        reason: str = "Operator revoked service authorization",
        provided_token: str | None = None,
    ) -> ServiceTargetRecord:
        """Revoke testing authorization for a registered service."""
        self._approval_service.verify_optional_token(settings, provided_token)
        record = self._repo.get_service(settings, service_id)
        if record is None:
            raise ServiceNotFoundError(f"Service {service_id} not found")

        now = datetime.now(timezone.utc)
        updated = record.model_copy(
            update={
                "authorization_status": "revoked",
                "updated_at": now,
            }
        )
        self._repo.update_service(settings, updated)
        self._audit.record_event(
            settings,
            event_type="service_authorization_revoked",
            actor=revoked_by,
            action_summary=f"Revoked authorization for '{record.name}': {reason}",
            decision="revoked",
            relevant_references={"service_id": str(service_id), "base_url": record.base_url},
        )
        return updated

    def run_service_checks(
        self,
        settings: Settings,
        service_id: UUID,
        *,
        triggered_by: str = "sre-operator",
    ) -> ServiceTestRunRecord:
        """Execute safe read-only checks ONLY if service is explicitly authorized."""
        service = self._repo.get_service(settings, service_id)
        if service is None:
            raise ServiceNotFoundError(f"Service {service_id} not found")

        if service.authorization_status != "approved":
            self._audit.record_event(
                settings,
                event_type="service_test_blocked",
                actor=triggered_by,
                action_summary=(
                    f"Blocked unauthorized test execution for '{service.name}' "
                    f"(authorization_status={service.authorization_status})"
                ),
                decision="blocked",
                relevant_references={
                    "service_id": str(service_id),
                    "authorization_status": service.authorization_status,
                },
            )
            raise ServiceAuthorizationError(
                f"Service '{service.name}' is not authorized to test "
                f"(status='{service.authorization_status}'). Approve via Human Approval Queue first."
            )

        clean_url, clean_path, hostname, port = self.validate_target(
            settings,
            base_url=service.base_url,
            health_path=service.health_path,
            resolve_dns=True,
        )
        target_url = f"{clean_url}{clean_path}"
        started_at = datetime.now(timezone.utc)
        secrets = settings.get_all_secrets()

        self._audit.record_event(
            settings,
            event_type="service_test_started",
            actor=triggered_by,
            action_summary=f"Started safe read-only checks on '{service.name}' ({target_url})",
            decision="started",
            relevant_references={"service_id": str(service_id), "target_url": target_url},
        )

        # Single bounded HTTP probe + optional SSL probe
        http_out = self._http_probe(target_url, settings.service_test_timeout_seconds)
        checks: list[ServiceCheckDetail] = []
        failure_messages: list[str] = []
        warning_messages: list[str] = []

        if service.check_health:
            if not http_out.reachable:
                msg = http_out.error or "Endpoint unreachable"
                failure_messages.append(msg)
                checks.append(
                    ServiceCheckDetail(
                        check_name="health",
                        status="failed",
                        detail=sanitize_text(msg, secrets=secrets),
                        observed={"reachable": False},
                    )
                )
            elif http_out.json_health_status in ("unhealthy", "down", "error", "failed"):
                msg = f"Health payload reported status='{http_out.json_health_status}'"
                failure_messages.append(msg)
                checks.append(
                    ServiceCheckDetail(
                        check_name="health",
                        status="failed",
                        detail=msg,
                        observed={
                            "reachable": True,
                            "http_status": http_out.status_code,
                            "reported_status": http_out.json_health_status,
                        },
                    )
                )
            elif http_out.status_code is not None and http_out.status_code >= 400:
                msg = f"Endpoint returned error HTTP {http_out.status_code}"
                failure_messages.append(msg)
                checks.append(
                    ServiceCheckDetail(
                        check_name="health",
                        status="failed",
                        detail=msg,
                        observed={"reachable": True, "http_status": http_out.status_code},
                    )
                )
            else:
                checks.append(
                    ServiceCheckDetail(
                        check_name="health",
                        status="passed",
                        detail=f"Endpoint reachable (HTTP {http_out.status_code})",
                        observed={
                            "reachable": True,
                            "http_status": http_out.status_code,
                            "reported_status": http_out.json_health_status,
                        },
                    )
                )

        if service.check_http_status:
            if not http_out.reachable or http_out.status_code is None:
                msg = http_out.error or "No HTTP status received"
                failure_messages.append(msg)
                checks.append(
                    ServiceCheckDetail(
                        check_name="http_status",
                        status="failed",
                        detail=sanitize_text(msg, secrets=secrets),
                        observed={"expected": service.expected_status_code, "actual": None},
                    )
                )
            elif http_out.status_code != service.expected_status_code:
                msg = (
                    f"Expected HTTP {service.expected_status_code}, got HTTP {http_out.status_code}"
                )
                failure_messages.append(msg)
                checks.append(
                    ServiceCheckDetail(
                        check_name="http_status",
                        status="failed",
                        detail=msg,
                        observed={
                            "expected": service.expected_status_code,
                            "actual": http_out.status_code,
                        },
                    )
                )
            else:
                checks.append(
                    ServiceCheckDetail(
                        check_name="http_status",
                        status="passed",
                        detail=f"HTTP {http_out.status_code} matches expected",
                        observed={
                            "expected": service.expected_status_code,
                            "actual": http_out.status_code,
                        },
                    )
                )

        if service.check_response_time:
            if not http_out.reachable or http_out.latency_ms is None:
                checks.append(
                    ServiceCheckDetail(
                        check_name="response_time",
                        status="failed",
                        detail="Cannot measure response time: request did not complete",
                        observed={"threshold_ms": service.max_response_time_ms},
                    )
                )
            elif http_out.latency_ms > service.max_response_time_ms:
                msg = (
                    f"Response time {http_out.latency_ms}ms exceeded threshold "
                    f"{service.max_response_time_ms}ms"
                )
                warning_messages.append(msg)
                checks.append(
                    ServiceCheckDetail(
                        check_name="response_time",
                        status="warning",
                        detail=msg,
                        observed={
                            "latency_ms": http_out.latency_ms,
                            "threshold_ms": service.max_response_time_ms,
                        },
                    )
                )
            else:
                checks.append(
                    ServiceCheckDetail(
                        check_name="response_time",
                        status="passed",
                        detail=f"Latency {http_out.latency_ms}ms within {service.max_response_time_ms}ms",
                        observed={
                            "latency_ms": http_out.latency_ms,
                            "threshold_ms": service.max_response_time_ms,
                        },
                    )
                )

        ssl_out = SslProbeOutput(checked=False, valid=None)
        if service.check_ssl:
            if clean_url.startswith("https://"):
                ssl_out = self._ssl_probe(hostname, port, settings.service_test_timeout_seconds)
                if not ssl_out.valid:
                    msg = ssl_out.error or "SSL certificate invalid"
                    failure_messages.append(msg)
                    checks.append(
                        ServiceCheckDetail(
                            check_name="ssl_certificate",
                            status="failed",
                            detail=sanitize_text(msg, secrets=secrets),
                            observed={"days_remaining": ssl_out.days_remaining},
                        )
                    )
                elif (
                    ssl_out.days_remaining is not None
                    and ssl_out.days_remaining < service.ssl_expiry_warning_days
                ):
                    msg = (
                        f"SSL certificate expires in {ssl_out.days_remaining}d "
                        f"(warning threshold={service.ssl_expiry_warning_days}d)"
                    )
                    warning_messages.append(msg)
                    checks.append(
                        ServiceCheckDetail(
                            check_name="ssl_certificate",
                            status="warning",
                            detail=msg,
                            observed={
                                "days_remaining": ssl_out.days_remaining,
                                "issuer": ssl_out.issuer,
                            },
                        )
                    )
                else:
                    checks.append(
                        ServiceCheckDetail(
                            check_name="ssl_certificate",
                            status="passed",
                            detail=f"Valid SSL certificate ({ssl_out.days_remaining}d remaining)",
                            observed={
                                "days_remaining": ssl_out.days_remaining,
                                "issuer": ssl_out.issuer,
                            },
                        )
                    )
            else:
                checks.append(
                    ServiceCheckDetail(
                        check_name="ssl_certificate",
                        status="skipped",
                        detail="Target uses plain HTTP without TLS/SSL",
                        observed={"scheme": "http"},
                    )
                )

        if failure_messages:
            overall_status: ServiceTestOverallStatus = "failed"
        elif warning_messages:
            overall_status = "degraded"
        else:
            overall_status = "passed"

        completed_at = datetime.now(timezone.utc)
        combined_reason = "; ".join(dict.fromkeys([*failure_messages, *warning_messages])) or None

        incident_id: UUID | None = None
        diagnosis_id: UUID | None = None
        fingerprint = f"service:{service.service_id}:check_failed"

        if overall_status in ("failed", "degraded"):
            severity = "high" if overall_status == "failed" else "medium"
            incident, created = self._incident_repo.upsert_active_incident(
                settings,
                fingerprint=fingerprint,
                title=f"Service check {overall_status}: {service.name}",
                description=(
                    f"Safe synthetic test against {target_url} reported '{overall_status}': "
                    f"{combined_reason or 'check violation'}"
                ),
                severity=severity,
                source="service_testing_service",
                observed_at=completed_at,
            )
            incident_id = incident.id
            if created:
                self._audit.record_event(
                    settings,
                    event_type="incident_detected",
                    actor="service_testing_service",
                    action_summary=f"Created incident for service '{service.name}' ({overall_status})",
                    decision="recorded",
                    incident_id=incident.id,
                    relevant_references={"service_id": str(service_id), "fingerprint": fingerprint},
                )

            evidence_record = EvidenceRecord(
                id=uuid4(),
                incident_id=incident.id,
                evidence_type="service_check_result",
                source="service_testing_service",
                content=sanitize_structure(
                    {
                        "service_id": str(service.service_id),
                        "service_name": service.name,
                        "target_url": target_url,
                        "overall_status": overall_status,
                        "http_status": http_out.status_code,
                        "response_time_ms": http_out.latency_ms,
                        "ssl_valid": ssl_out.valid,
                        "ssl_days_remaining": ssl_out.days_remaining,
                        "failure_reason": combined_reason,
                        "checks": [c.model_dump(mode="json") for c in checks],
                    },
                    secrets=secrets,
                ),
                collected_at=completed_at,
            )
            self._incident_repo.add_evidence(settings, [evidence_record])

            # Best-effort SIE indexing + Gemini diagnosis if configured/enabled
            try:
                self._indexing.index_incident_evidence(settings, incident.id)
            except Exception as exc:
                logger.warning("SIE indexing skipped for service incident (%s)", type(exc).__name__)

            if service.auto_diagnose_on_failure:
                try:
                    diag = self._diagnosis.diagnose_incident(settings, incident.id)
                    diagnosis_id = diag.diagnosis_id
                except Exception as exc:
                    logger.info(
                        "Automatic Gemini diagnosis skipped/unavailable for service incident %s (%s)",
                        incident.id,
                        type(exc).__name__,
                    )
        else:
            # Resolve previously open incident for this service when safe check passes
            resolved = self._incident_repo.resolve_open_incident(
                settings, fingerprint=fingerprint, resolved_at=completed_at
            )
            if resolved is not None:
                incident_id = resolved.id
                rec_ev = collect_recovery_evidence(
                    settings,
                    incident_id=resolved.id,
                    detection_rule=fingerprint,
                    resolved_at=completed_at,
                    db_status=DatabaseStatus(connected=True, status="connected"),
                    health_report=HealthReport(
                        status="healthy",
                        application=service.name,
                        database="connected",
                    ),
                )
                self._incident_repo.add_evidence(settings, [rec_ev])

        run_record = ServiceTestRunRecord(
            test_run_id=uuid4(),
            service_id=service.service_id,
            triggered_by=triggered_by,
            overall_status=overall_status,
            http_status=http_out.status_code,
            response_time_ms=http_out.latency_ms,
            ssl_valid=ssl_out.valid,
            ssl_days_remaining=ssl_out.days_remaining,
            ssl_expires_at=ssl_out.expires_at,
            checks=checks,
            failure_reason=sanitize_text(combined_reason, secrets=secrets)
            if combined_reason
            else None,
            incident_id=incident_id,
            diagnosis_id=diagnosis_id,
            started_at=started_at,
            completed_at=completed_at,
        )
        self._repo.create_test_run(settings, run_record)
        updated_service = service.model_copy(
            update={
                "last_test_status": overall_status,
                "last_tested_at": completed_at,
                "updated_at": completed_at,
            }
        )
        self._repo.update_service(settings, updated_service)

        self._audit.record_event(
            settings,
            event_type="service_test_completed",
            actor=triggered_by,
            action_summary=(
                f"Completed safe checks on '{service.name}': status={overall_status}"
                + (f" (incident={incident_id})" if incident_id else "")
            ),
            decision=overall_status,
            incident_id=incident_id,
            relevant_references={
                "service_id": str(service_id),
                "test_run_id": str(run_record.test_run_id),
                "diagnosis_id": str(diagnosis_id) if diagnosis_id else None,
            },
        )
        return run_record

    def list_services(self, settings: Settings, *, limit: int = 100) -> ServiceTargetListResponse:
        items = self._repo.list_services(settings, limit=limit)
        return ServiceTargetListResponse(items=items, count=len(items))

    def get_service(self, settings: Settings, service_id: UUID) -> ServiceTargetRecord:
        rec = self._repo.get_service(settings, service_id)
        if rec is None:
            raise ServiceNotFoundError(f"Service {service_id} not found")
        return rec

    def list_test_runs(
        self,
        settings: Settings,
        *,
        service_id: UUID | None = None,
        limit: int = 50,
    ) -> ServiceTestRunListResponse:
        if service_id is not None:
            svc = self._repo.get_service(settings, service_id)
            if svc is None:
                raise ServiceNotFoundError(f"Service {service_id} not found")
        items = self._repo.list_test_runs(settings, service_id=service_id, limit=limit)
        return ServiceTestRunListResponse(
            service_id=service_id,
            items=items,
            count=len(items),
        )


_SERVICE_TESTING_SERVICE = ServiceTestingService()


def get_service_testing_service() -> ServiceTestingService:
    """Return the shared ServiceTestingService singleton."""
    return _SERVICE_TESTING_SERVICE
