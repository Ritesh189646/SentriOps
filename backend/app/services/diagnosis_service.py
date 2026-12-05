"""Controlled, evidence-grounded incident diagnosis orchestrator (Phase 4)."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from app.config import Settings
from app.logging_config import get_logger, sanitize_text
from app.models.diagnosis import (
    DiagnosisHistoryResponse,
    DiagnosisRecord,
    GeminiDiagnosisPayload,
)
from app.repositories.diagnosis_repository import (
    DiagnosisRepository,
    get_diagnosis_repository,
)
from app.repositories.incident_repository import IncidentRepository, get_incident_repository
from app.services.audit_service import get_audit_service
from app.services.diagnosis_validator import DiagnosisValidationError, DiagnosisValidator
from app.services.evidence_context_builder import (
    DIAGNOSIS_SYSTEM_INSTRUCTION,
    EvidenceContextBuilder,
)
from app.services.evidence_indexing_service import (
    EvidenceIndexingService,
    IncidentNotFoundError,
    get_evidence_indexing_service,
)
from app.services.gemini_service import (
    GeminiError,
    GeminiInvalidResponseError,
    GeminiService,
    get_gemini_service,
)
from app.services.sie_service import SIEUnavailableError

logger = get_logger("diagnosis_service")


class NoEvidenceAvailableError(LookupError):
    """Raised when an incident has zero collected Phase 2 evidence records."""


class DiagnosisService:
    """Runs the 10-step evidence-grounded diagnosis pipeline and retrieves history."""

    def __init__(
        self,
        *,
        incident_repository: IncidentRepository | None = None,
        diagnosis_repository: DiagnosisRepository | None = None,
        indexing_service: EvidenceIndexingService | None = None,
        gemini_service: GeminiService | None = None,
        context_builder: EvidenceContextBuilder | None = None,
        validator: DiagnosisValidator | None = None,
    ) -> None:
        self._incident_repo = (
            incident_repository if incident_repository is not None else get_incident_repository()
        )
        self._diagnosis_repo = (
            diagnosis_repository if diagnosis_repository is not None else get_diagnosis_repository()
        )
        self._indexing = (
            indexing_service if indexing_service is not None else get_evidence_indexing_service()
        )
        self._gemini = gemini_service if gemini_service is not None else get_gemini_service()
        self._context_builder = (
            context_builder if context_builder is not None else EvidenceContextBuilder()
        )
        self._validator = validator if validator is not None else DiagnosisValidator()

    def _best_effort_failure_audit(
        self,
        settings: Settings,
        *,
        diagnosis_id: UUID,
        incident_id: UUID,
        summary: str,
        validation_status: str,
        error_category: str,
        error_message: str,
        created_at: datetime,
    ) -> None:
        try:
            self._diagnosis_repo.save_failure_audit(
                settings,
                diagnosis_id=diagnosis_id,
                incident_id=incident_id,
                summary=summary,
                model_provider="gemini",
                model_name=settings.gemini_model,
                validation_status=validation_status,
                error_category=error_category,
                error_message=error_message,
                created_at=created_at,
            )
        except Exception as exc:
            logger.warning(
                "Could not record diagnosis failure audit for incident %s (%s)",
                incident_id,
                type(exc).__name__,
            )

    def diagnose_incident(self, settings: Settings, incident_id: UUID) -> DiagnosisRecord:
        """Execute the full controlled diagnosis pipeline for an incident."""
        # 1-2. Load incident metadata from PostgreSQL
        incident = self._incident_repo.get_incident(settings, incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"Incident {incident_id} not found")

        # 3. Load available Phase 2 evidence for the incident
        evidence = self._incident_repo.list_evidence(settings, incident_id) or []
        if not evidence:
            raise NoEvidenceAvailableError(
                f"No evidence available for incident {incident_id}"
            )

        diagnosis_id = uuid4()
        created_at = datetime.now(timezone.utc)
        secrets = settings.get_all_secrets()

        # 4. Retrieve additional relevant evidence using existing SIE integration
        query_text = f"{incident.title}. {incident.description} (source={incident.source})"
        retrieved, sie_status, sie_detail = self._indexing.retrieve_relevant_evidence(
            settings,
            incident=incident,
            query_text=query_text,
        )
        if settings.diagnosis_require_sie and sie_status in ("unavailable", "unconfigured"):
            err_msg = sie_detail or f"SIE retrieval required but status is '{sie_status}'"
            self._best_effort_failure_audit(
                settings,
                diagnosis_id=diagnosis_id,
                incident_id=incident_id,
                summary="Diagnosis aborted: SIE unavailable",
                validation_status="failed",
                error_category="sie_unavailable",
                error_message=err_msg,
                created_at=created_at,
            )
            raise SIEUnavailableError(err_msg)

        # 5. Prepare bounded, sanitized evidence context
        built = self._context_builder.build(
            settings,
            incident=incident,
            evidence=evidence,
            retrieved=retrieved,
            sie_status=sie_status,
            sie_detail=sie_detail,
        )

        # 6. Send evidence to Gemini using existing client
        try:
            payload = self._gemini.generate_structured_output(
                settings,
                system_instruction=DIAGNOSIS_SYSTEM_INSTRUCTION,
                prompt=built.prompt,
                response_schema=GeminiDiagnosisPayload,
            )
            # 7-8. Validate structure, certainty bounds, and DB evidence references
            record, referenced_ids = self._validator.validate_and_build(
                settings,
                diagnosis_id=diagnosis_id,
                incident_id=incident_id,
                payload=payload,
                evidence_records=evidence,
                created_at=created_at,
                sie_status=sie_status,
            )
        except (DiagnosisValidationError, GeminiInvalidResponseError) as exc:
            safe_err = sanitize_text(str(exc), secrets=secrets)
            self._best_effort_failure_audit(
                settings,
                diagnosis_id=diagnosis_id,
                incident_id=incident_id,
                summary="Diagnosis rejected by validation",
                validation_status="rejected",
                error_category=exc.error_category,
                error_message=safe_err,
                created_at=created_at,
            )
            raise
        except GeminiError as exc:
            safe_err = sanitize_text(str(exc), secrets=secrets)
            self._best_effort_failure_audit(
                settings,
                diagnosis_id=diagnosis_id,
                incident_id=incident_id,
                summary="Diagnosis failed due to Gemini error",
                validation_status="failed",
                error_category=exc.error_category,
                error_message=safe_err,
                created_at=created_at,
            )
            raise

        # 9. Persist validated diagnosis (preserving prior history)
        self._diagnosis_repo.save_diagnosis(
            settings,
            diagnosis=record,
            evidence_references=referenced_ids,
        )
        get_audit_service().record_event(
            settings,
            event_type="diagnosis_created",
            actor="diagnosis_service",
            action_summary=f"Created validated diagnosis {record.diagnosis_id} (confidence={record.confidence})",
            decision="recorded",
            incident_id=incident_id,
            relevant_references={
                "diagnosis_id": str(record.diagnosis_id),
                "confidence": record.confidence,
                "validation_status": record.validation_status,
                "evidence_count": len(referenced_ids),
            },
        )
        # 10. Return validated diagnosis
        return record

    def get_latest_diagnosis(self, settings: Settings, incident_id: UUID) -> DiagnosisRecord:
        """Return the latest validated diagnosis for an incident."""
        incident = self._incident_repo.get_incident(settings, incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"Incident {incident_id} not found")

        latest = self._diagnosis_repo.get_latest_diagnosis(settings, incident_id)
        if latest is None:
            raise IncidentNotFoundError(
                f"No validated diagnosis found for incident {incident_id}"
            )
        return latest

    def get_diagnosis_history(
        self,
        settings: Settings,
        incident_id: UUID,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> DiagnosisHistoryResponse:
        """Return all preserved diagnoses for an incident newest first."""
        incident = self._incident_repo.get_incident(settings, incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"Incident {incident_id} not found")

        items = self._diagnosis_repo.list_diagnosis_history(
            settings, incident_id, limit=limit, offset=offset
        )
        return DiagnosisHistoryResponse(
            incident_id=incident_id,
            items=items,
            count=len(items),
        )


_DIAGNOSIS_SERVICE = DiagnosisService()


def get_diagnosis_service() -> DiagnosisService:
    """Return the shared DiagnosisService singleton."""
    return _DIAGNOSIS_SERVICE
