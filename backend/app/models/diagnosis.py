"""Pydantic schemas for Phase 4 evidence-grounded incident diagnosis."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.models.ai import ObservedFact

ConfidenceLevel = Literal["low", "medium", "high"]

CONFIDENCE_INTERPRETATIONS: dict[ConfidenceLevel, str] = {
    "low": (
        "Low: weak, partial, or ambiguous evidence; significant uncertainty or missing telemetry remains."
    ),
    "medium": (
        "Medium: multiple relevant observations support the leading hypothesis, "
        "but viable alternative causes remain."
    ),
    "high": (
        "High: multiple independent observations strongly and consistently support the conclusion "
        "(qualitative confidence, not a calibrated probability)."
    ),
}


class DiagnosisEvidenceReference(BaseModel):
    """Reference to an existing PostgreSQL evidence record with relevance rationale."""

    evidence_id: UUID
    relevance_explanation: str = Field(..., min_length=1, max_length=600)
    source: str = Field(..., min_length=1, max_length=128)


class DiagnosisHypothesis(BaseModel):
    """Explicit hypothesis distinguished from directly observed facts."""

    hypothesis: str = Field(..., min_length=1, max_length=600)
    supporting_evidence_ids: list[UUID] = Field(default_factory=list)
    missing_information: str | None = Field(default=None, max_length=500)


class GeminiDiagnosisPayload(BaseModel):
    """Structured diagnosis contract requested from Gemini."""

    summary: str = Field(..., min_length=1, max_length=1500)
    most_likely_cause: str = Field(..., min_length=1, max_length=1000)
    observed_facts: list[ObservedFact] = Field(default_factory=list)
    inferences: list[str] = Field(default_factory=list)
    hypotheses: list[DiagnosisHypothesis] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    supporting_evidence: list[DiagnosisEvidenceReference] = Field(default_factory=list)
    contradicting_evidence: list[DiagnosisEvidenceReference] = Field(default_factory=list)
    alternative_causes: list[str] = Field(default_factory=list)
    confidence: ConfidenceLevel
    uncertainty: str = Field(..., min_length=1, max_length=1500)
    recommended_investigation_steps: list[str] = Field(default_factory=list)


class DiagnosisRecord(BaseModel):
    """Validated, persisted Phase 4 incident diagnosis returned by the API."""

    incident_id: UUID
    diagnosis_id: UUID
    summary: str
    most_likely_cause: str
    observed_facts: list[ObservedFact]
    inferences: list[str]
    hypotheses: list[DiagnosisHypothesis]
    unknowns: list[str]
    supporting_evidence: list[DiagnosisEvidenceReference]
    contradicting_evidence: list[DiagnosisEvidenceReference]
    alternative_causes: list[str]
    confidence: ConfidenceLevel
    confidence_interpretation: str
    uncertainty: str
    recommended_investigation_steps: list[str]
    created_at: datetime
    model_provider: str
    model_name: str
    validation_status: Literal["validated", "insufficient_evidence"] = "validated"
    sie_status: str = "skipped"


class DiagnosisHistoryResponse(BaseModel):
    """Chronological diagnosis history for an incident."""

    incident_id: UUID
    items: list[DiagnosisRecord]
    count: int
