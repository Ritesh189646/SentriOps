"""Validation rules enforcing evidence-grounded, bounded, honest diagnoses."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from app.config import Settings
from app.logging_config import sanitize_text
from app.models.ai import ObservedFact
from app.models.diagnosis import (
    CONFIDENCE_INTERPRETATIONS,
    DiagnosisEvidenceReference,
    DiagnosisHypothesis,
    DiagnosisRecord,
    GeminiDiagnosisPayload,
)
from app.models.incident import EvidenceRecord
from app.services.gemini_service import GeminiInvalidResponseError


class DiagnosisValidationError(GeminiInvalidResponseError):
    """Raised when a model diagnosis fails grounding, certainty, or schema checks."""


class DiagnosisValidator:
    """Validates Gemini diagnosis outputs against PostgreSQL evidence records."""

    def validate_and_build(
        self,
        settings: Settings,
        *,
        diagnosis_id: UUID,
        incident_id: UUID,
        payload: GeminiDiagnosisPayload,
        evidence_records: list[EvidenceRecord],
        created_at: datetime,
        sie_status: str,
    ) -> tuple[DiagnosisRecord, list[UUID]]:
        """Validate evidence references, certainty, and bounds; return DiagnosisRecord + ref IDs."""
        secrets = settings.get_all_secrets()
        evidence_by_id = {ev.id: ev for ev in evidence_records}

        # 1. Non-empty core fields and response size bound
        summary = sanitize_text(payload.summary.strip(), secrets=secrets)
        most_likely_cause = sanitize_text(payload.most_likely_cause.strip(), secrets=secrets)
        uncertainty = sanitize_text(payload.uncertainty.strip(), secrets=secrets)
        if not summary or not most_likely_cause or not uncertainty:
            raise DiagnosisValidationError(
                "Diagnosis summary, most_likely_cause, and uncertainty must be non-empty",
                error_category="empty_diagnosis_fields",
            )

        serialized_len = len(payload.model_dump_json())
        if serialized_len > settings.diagnosis_max_response_chars:
            raise DiagnosisValidationError(
                f"Diagnosis output exceeded max allowed length ({serialized_len} > {settings.diagnosis_max_response_chars})",
                error_category="response_too_long",
            )

        # 2. Verify every referenced evidence ID exists in PostgreSQL
        referenced_ids: list[UUID] = []
        seen_ref_ids: set[UUID] = set()

        def _register_ref(eid: UUID, context_label: str) -> None:
            if eid not in evidence_by_id:
                raise DiagnosisValidationError(
                    f"Diagnosis cited non-existent evidence_id in {context_label}: {eid}",
                    error_category="invalid_evidence_reference",
                )
            if eid not in seen_ref_ids:
                seen_ref_ids.add(eid)
                referenced_ids.append(eid)

        clean_facts: list[ObservedFact] = []
        for fact in payload.observed_facts:
            _register_ref(fact.evidence_id, "observed_facts")
            clean_facts.append(
                ObservedFact(
                    statement=sanitize_text(fact.statement.strip(), secrets=secrets),
                    evidence_id=fact.evidence_id,
                )
            )

        clean_supporting: list[DiagnosisEvidenceReference] = []
        for ref in payload.supporting_evidence:
            _register_ref(ref.evidence_id, "supporting_evidence")
            real_source = evidence_by_id[ref.evidence_id].source
            clean_supporting.append(
                DiagnosisEvidenceReference(
                    evidence_id=ref.evidence_id,
                    relevance_explanation=sanitize_text(
                        ref.relevance_explanation.strip(), secrets=secrets
                    ),
                    source=real_source,
                )
            )

        clean_contradicting: list[DiagnosisEvidenceReference] = []
        for ref in payload.contradicting_evidence:
            _register_ref(ref.evidence_id, "contradicting_evidence")
            real_source = evidence_by_id[ref.evidence_id].source
            clean_contradicting.append(
                DiagnosisEvidenceReference(
                    evidence_id=ref.evidence_id,
                    relevance_explanation=sanitize_text(
                        ref.relevance_explanation.strip(), secrets=secrets
                    ),
                    source=real_source,
                )
            )

        clean_hypotheses: list[DiagnosisHypothesis] = []
        for hyp in payload.hypotheses:
            for eid in hyp.supporting_evidence_ids:
                _register_ref(eid, "hypotheses")
            clean_hypotheses.append(
                DiagnosisHypothesis(
                    hypothesis=sanitize_text(hyp.hypothesis.strip(), secrets=secrets),
                    supporting_evidence_ids=list(hyp.supporting_evidence_ids),
                    missing_information=(
                        sanitize_text(hyp.missing_information.strip(), secrets=secrets)
                        if hyp.missing_information
                        else None
                    ),
                )
            )

        # 3. Require at least one valid evidence reference when evidence exists
        if evidence_by_id and not referenced_ids:
            raise DiagnosisValidationError(
                "Diagnosis must cite at least one existing evidence_id",
                error_category="missing_evidence_references",
            )

        # 4. Reject unsupported certainty
        is_insufficient = "insufficient evidence" in most_likely_cause.lower()
        supporting_id_set = {r.evidence_id for r in clean_supporting} | {
            f.evidence_id for f in clean_facts
        }
        if payload.confidence == "high":
            if is_insufficient:
                raise DiagnosisValidationError(
                    "Confidence cannot be 'high' when root cause states insufficient evidence",
                    error_category="unsupported_certainty",
                )
            if len(supporting_id_set) < 2:
                raise DiagnosisValidationError(
                    "Confidence 'high' requires at least 2 independent supporting evidence records",
                    error_category="unsupported_certainty",
                )
            if clean_contradicting and not payload.alternative_causes:
                raise DiagnosisValidationError(
                    "Confidence 'high' with contradicting evidence must list alternative_causes",
                    error_category="unsupported_certainty",
                )

        validation_status = "insufficient_evidence" if is_insufficient else "validated"

        record = DiagnosisRecord(
            incident_id=incident_id,
            diagnosis_id=diagnosis_id,
            summary=summary,
            most_likely_cause=most_likely_cause,
            observed_facts=clean_facts,
            inferences=[
                sanitize_text(item.strip(), secrets=secrets)
                for item in payload.inferences
                if item.strip()
            ],
            hypotheses=clean_hypotheses,
            unknowns=[
                sanitize_text(item.strip(), secrets=secrets)
                for item in payload.unknowns
                if item.strip()
            ],
            supporting_evidence=clean_supporting,
            contradicting_evidence=clean_contradicting,
            alternative_causes=[
                sanitize_text(item.strip(), secrets=secrets)
                for item in payload.alternative_causes
                if item.strip()
            ],
            confidence=payload.confidence,
            confidence_interpretation=CONFIDENCE_INTERPRETATIONS[payload.confidence],
            uncertainty=uncertainty,
            recommended_investigation_steps=[
                sanitize_text(item.strip(), secrets=secrets)
                for item in payload.recommended_investigation_steps
                if item.strip()
            ],
            created_at=created_at,
            model_provider="gemini",
            model_name=settings.gemini_model,
            validation_status=validation_status,
            sie_status=sie_status,
        )
        return record, referenced_ids
