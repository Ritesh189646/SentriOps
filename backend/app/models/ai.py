"""Pydantic schemas for Phase 3 SIE indexing, retrieval, and Gemini analysis."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field


class IndexedEvidenceItemStatus(BaseModel):
    """Per-evidence indexing status returned by POST /ai/index-incident/{incident_id}."""

    index_id: str
    evidence_id: UUID
    evidence_type: str
    evidence_source: str
    evidence_collected_at: datetime
    status: Literal["indexed", "skipped_unchanged", "failed"]
    error_message: str | None = None


class IndexIncidentResponse(BaseModel):
    """Response payload for incident evidence preparation and SIE indexing."""

    incident_id: UUID
    sie_status: str
    embedding_model: str
    total_evidence: int
    indexed_count: int
    skipped_unchanged_count: int
    failed_count: int
    items: list[IndexedEvidenceItemStatus] = Field(default_factory=list)


class RetrievedEvidenceItem(BaseModel):
    """Evidence snippet retrieved via SIE semantic similarity and optional reranking."""

    index_id: str
    evidence_id: UUID
    incident_id: UUID
    evidence_type: str
    evidence_source: str
    evidence_collected_at: datetime
    prepared_text: str
    similarity_score: float
    rerank_score: float | None = None


class ObservedFact(BaseModel):
    """Single factual observation strictly grounded in an existing evidence ID."""

    statement: str = Field(..., min_length=1)
    evidence_id: UUID


class AnalysisServiceStatus(BaseModel):
    """Availability status of SIE and Gemini during an analysis request."""

    sie: Literal["available", "unavailable", "unconfigured", "skipped"]
    gemini: Literal["available", "unavailable", "unconfigured", "invalid_response", "skipped"]
    details: dict[str, str] = Field(default_factory=dict)


class GeminiAnalysisPayload(BaseModel):
    """Strict structured output schema requested from Gemini (before adding ID/status)."""

    summary: str = Field(..., min_length=1)
    observed_facts: list[ObservedFact] = Field(default_factory=list)
    evidence_references: list[UUID] = Field(default_factory=list)
    uncertainty: str = Field(..., min_length=1)


class IncidentAnalysisOutput(BaseModel):
    """Validated Phase 3 limited incident analysis output."""

    analysis_id: UUID
    incident_id: UUID
    summary: str
    observed_facts: list[ObservedFact]
    evidence_references: list[UUID]
    uncertainty: str
    service_status: AnalysisServiceStatus
    provider: str
    model: str
    analyzed_at: datetime


class ServiceHealthSummary(BaseModel):
    """Sanitized availability status for an AI service (no secrets exposed)."""

    configured: bool
    status: Literal["available", "unavailable", "unconfigured"]
    model: str | None = None
    rerank_model: str | None = None
    base_url: str | None = None
    detail: str | None = None


class AIStatusResponse(BaseModel):
    """Response payload for GET /ai/status."""

    sie: ServiceHealthSummary
    gemini: ServiceHealthSummary
