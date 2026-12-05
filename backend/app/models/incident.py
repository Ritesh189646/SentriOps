"""Pydantic models for incidents, evidence, and monitoring execution."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

IncidentSeverity = Literal["low", "medium", "high", "critical"]
IncidentStatus = Literal["open", "resolved"]


class IncidentRecord(BaseModel):
    """Represents a detected operational incident stored in PostgreSQL or pending buffer."""

    id: UUID
    fingerprint: str
    title: str
    description: str
    severity: IncidentSeverity
    status: IncidentStatus
    source: str
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    storage: Literal["postgresql", "local_buffer"] = "postgresql"


class EvidenceRecord(BaseModel):
    """Represents a single factual evidence item attached to an incident."""

    id: UUID
    incident_id: UUID
    evidence_type: str
    source: str
    content: dict[str, Any]
    collected_at: datetime


class IncidentListResponse(BaseModel):
    """Paginated list of incidents."""

    items: list[IncidentRecord]
    count: int
    storage_mode: str


class IncidentEvidenceListResponse(BaseModel):
    """Evidence items associated with a specific incident."""

    incident_id: UUID
    items: list[EvidenceRecord]
    count: int


class MonitoringCycleSummary(BaseModel):
    """Structured summary of a single monitoring execution cycle."""

    cycle_id: UUID
    started_at: datetime
    completed_at: datetime
    status: Literal["completed", "completed_with_errors"]
    signals: dict[str, Any]
    incidents_created: int = 0
    incidents_updated: int = 0
    incidents_resolved: int = 0
    evidence_collected: int = 0
    errors: list[str] = Field(default_factory=list)


class MonitoringStatusResponse(BaseModel):
    """Current monitoring state and last execution metadata."""

    enabled: bool
    running: bool
    interval_seconds: int
    total_cycles: int
    last_run_at: datetime | None = None
    last_run_status: str | None = None
    buffered_incidents_count: int = 0
    last_run_summary: MonitoringCycleSummary | None = None
