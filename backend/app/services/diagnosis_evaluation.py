"""Reproducible diagnosis evaluation harness and rubric for Phase 4."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from pydantic import BaseModel, Field

from app.models.diagnosis import DiagnosisRecord
from app.models.incident import EvidenceRecord


@dataclass(frozen=True)
class DiagnosisEvaluationCase:
    """Manually defined ground-truth expectations for an incident diagnosis."""

    case_name: str
    fingerprint: str
    known_incident_facts: tuple[str, ...]
    expected_relevant_evidence_types: tuple[str, ...]
    must_not_ignore_evidence_types: tuple[str, ...]
    expected_root_cause_keywords: tuple[str, ...]
    expect_insufficient_evidence: bool = False


class EvaluationCaseResult(BaseModel):
    """Evaluation rubric scores for one diagnosis case."""

    case_name: str
    incident_id: UUID
    diagnosis_id: UUID
    evidence_references_valid: bool
    supported_by_evidence: bool
    must_not_ignore_covered: bool
    uncertainty_handled_correctly: bool
    alternative_causes_considered: bool
    engineer_actionable: bool
    passed_all_checks: bool
    notes: list[str] = Field(default_factory=list)


class EvaluationSuiteReport(BaseModel):
    """Aggregate report across evaluated diagnosis cases."""

    mode: str
    total_cases: int
    passed_cases: int
    results: list[EvaluationCaseResult]


def evaluate_diagnosis_against_case(
    *,
    case: DiagnosisEvaluationCase,
    diagnosis: DiagnosisRecord,
    actual_evidence: list[EvidenceRecord],
) -> EvaluationCaseResult:
    """Score a DiagnosisRecord deterministically against a manually defined case rubric."""
    evidence_by_id = {ev.id: ev for ev in actual_evidence}
    cited_ids = (
        {r.evidence_id for r in diagnosis.supporting_evidence}
        | {r.evidence_id for r in diagnosis.contradicting_evidence}
        | {f.evidence_id for f in diagnosis.observed_facts}
    )

    notes: list[str] = []

    # 1. Every cited evidence ID exists in PostgreSQL
    refs_valid = bool(cited_ids) and cited_ids.issubset(evidence_by_id.keys())
    if not refs_valid:
        notes.append("Missing or invalid evidence_id references.")

    # 2. Must-not-ignore evidence types covered
    cited_types = {evidence_by_id[eid].evidence_type for eid in cited_ids if eid in evidence_by_id}
    missing_required = [
        etype for etype in case.must_not_ignore_evidence_types if etype not in cited_types
    ]
    must_not_ignore_covered = len(missing_required) == 0
    if missing_required:
        notes.append(f"Ignored required evidence types: {', '.join(missing_required)}")

    # 3. Root-cause / support check
    cause_lower = diagnosis.most_likely_cause.lower()
    summary_lower = diagnosis.summary.lower()
    if case.expect_insufficient_evidence:
        supported = (
            "insufficient evidence" in cause_lower
            and diagnosis.confidence == "low"
            and diagnosis.validation_status == "insufficient_evidence"
        )
        if not supported:
            notes.append("Expected insufficient-evidence outcome with low confidence.")
    else:
        keyword_match = any(
            kw.lower() in cause_lower or kw.lower() in summary_lower
            for kw in case.expected_root_cause_keywords
        )
        supported = bool(diagnosis.supporting_evidence) and bool(diagnosis.observed_facts) and keyword_match
        if not supported:
            notes.append("Diagnosis lacked supporting facts/evidence or expected cause keywords.")

    # 4. Uncertainty handled correctly
    uncertainty_ok = bool(diagnosis.uncertainty.strip()) and (
        diagnosis.confidence != "high" or len(diagnosis.supporting_evidence) >= 2
    )
    if not uncertainty_ok:
        notes.append("Uncertainty missing or confidence inconsistent with evidence count.")

    # 5. Alternative causes considered
    alternatives_ok = len(diagnosis.alternative_causes) >= 1
    if not alternatives_ok:
        notes.append("No alternative causes listed.")

    # 6. Useful to an engineer (read-only investigation steps present)
    actionable = len(diagnosis.recommended_investigation_steps) >= 1
    if not actionable:
        notes.append("No recommended investigation steps provided.")

    passed_all = all(
        (
            refs_valid,
            supported,
            must_not_ignore_covered,
            uncertainty_ok,
            alternatives_ok,
            actionable,
        )
    )
    return EvaluationCaseResult(
        case_name=case.case_name,
        incident_id=diagnosis.incident_id,
        diagnosis_id=diagnosis.diagnosis_id,
        evidence_references_valid=refs_valid,
        supported_by_evidence=supported,
        must_not_ignore_covered=must_not_ignore_covered,
        uncertainty_handled_correctly=uncertainty_ok,
        alternative_causes_considered=alternatives_ok,
        engineer_actionable=actionable,
        passed_all_checks=passed_all,
        notes=notes,
    )


DEFAULT_EVALUATION_CASES: dict[str, DiagnosisEvaluationCase] = {
    "postgres:connectivity_unavailable": DiagnosisEvaluationCase(
        case_name="PostgreSQL Outage Incident",
        fingerprint="postgres:connectivity_unavailable",
        known_incident_facts=(
            "PostgreSQL connectivity check failed.",
            "Application health endpoint reported unhealthy (HTTP 503).",
        ),
        expected_relevant_evidence_types=("detection_summary", "health_snapshot", "application_logs"),
        must_not_ignore_evidence_types=("detection_summary", "health_snapshot"),
        expected_root_cause_keywords=("postgresql", "database", "unavailable", "connection"),
    ),
    "app:repeated_error_logs": DiagnosisEvaluationCase(
        case_name="Repeated Application Error Logs",
        fingerprint="app:repeated_error_logs",
        known_incident_facts=("Repeated ERROR log entries exceeded configured threshold.",),
        expected_relevant_evidence_types=("detection_summary", "application_logs"),
        must_not_ignore_evidence_types=("detection_summary", "application_logs"),
        expected_root_cause_keywords=("error", "database", "log", "connection"),
    ),
    "app:http_5xx_spike": DiagnosisEvaluationCase(
        case_name="HTTP 5xx Response Spike",
        fingerprint="app:http_5xx_spike",
        known_incident_facts=("HTTP 5xx count exceeded threshold within window.",),
        expected_relevant_evidence_types=("detection_summary", "http_5xx_metrics"),
        must_not_ignore_evidence_types=("detection_summary", "http_5xx_metrics"),
        expected_root_cause_keywords=("503", "5xx", "health", "database"),
    ),
}
