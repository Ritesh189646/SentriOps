"""Pydantic schemas for SentriOps Service Testing module."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

ServiceAuthorizationStatus = Literal["pending_approval", "approved", "rejected", "revoked"]
ServiceTestOverallStatus = Literal["passed", "degraded", "failed"]
CheckStatus = Literal["passed", "warning", "failed", "skipped"]


class RegisterServiceRequest(BaseModel):
    """Payload to register an authorized website or API endpoint for safe testing."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=2, max_length=128)
    base_url: str = Field(..., min_length=8, max_length=512)
    health_path: str = Field(default="/", min_length=1, max_length=256)
    authorized_by: str = Field(..., min_length=2, max_length=128)
    authorization_note: str = Field(..., min_length=5, max_length=500)
    ownership_confirmed: bool
    check_health: bool = True
    check_http_status: bool = True
    check_response_time: bool = True
    check_ssl: bool = True
    expected_status_code: int = Field(default=200, ge=100, le=599)
    max_response_time_ms: int = Field(default=2000, ge=50, le=30000)
    ssl_expiry_warning_days: int = Field(default=14, ge=1, le=365)
    auto_diagnose_on_failure: bool = True


class RunServiceTestRequest(BaseModel):
    """Optional trigger metadata when executing safe checks on an approved service."""

    model_config = ConfigDict(extra="forbid")
    triggered_by: str = Field(default="sre-operator", min_length=1, max_length=128)


class RevokeServiceRequest(BaseModel):
    """Optional revocation metadata."""

    model_config = ConfigDict(extra="forbid")
    revoked_by: str = Field(default="sre-operator", min_length=1, max_length=128)
    reason: str = Field(default="Operator revoked service authorization", min_length=3, max_length=400)


class ServiceCheckDetail(BaseModel):
    """Result of one safe read-only synthetic check."""

    check_name: Literal["health", "http_status", "response_time", "ssl_certificate"]
    status: CheckStatus
    detail: str
    observed: dict[str, Any] = Field(default_factory=dict)


class ServiceTargetRecord(BaseModel):
    """Persisted registered website/API target and its authorization status."""

    service_id: UUID
    name: str
    base_url: str
    health_path: str
    authorized_by: str
    authorization_note: str
    ownership_confirmed: bool
    authorization_status: ServiceAuthorizationStatus
    approval_id: UUID | None = None
    check_health: bool
    check_http_status: bool
    check_response_time: bool
    check_ssl: bool
    expected_status_code: int
    max_response_time_ms: int
    ssl_expiry_warning_days: int
    auto_diagnose_on_failure: bool
    last_test_status: ServiceTestOverallStatus | None = None
    last_tested_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class ServiceTargetListResponse(BaseModel):
    """List of registered service targets."""

    items: list[ServiceTargetRecord]
    count: int


class ServiceTestRunRecord(BaseModel):
    """Persisted record of one safe service test run."""

    test_run_id: UUID
    service_id: UUID
    triggered_by: str
    overall_status: ServiceTestOverallStatus
    http_status: int | None = None
    response_time_ms: float | None = None
    ssl_valid: bool | None = None
    ssl_days_remaining: int | None = None
    ssl_expires_at: datetime | None = None
    checks: list[ServiceCheckDetail] = Field(default_factory=list)
    failure_reason: str | None = None
    incident_id: UUID | None = None
    diagnosis_id: UUID | None = None
    started_at: datetime
    completed_at: datetime


class ServiceTestRunListResponse(BaseModel):
    """List of test runs for a service or across services."""

    service_id: UUID | None = None
    items: list[ServiceTestRunRecord]
    count: int
