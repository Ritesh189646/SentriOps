"""Strict validation of remediation proposals, parameters, and DB evidence references."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from pydantic import ValidationError

from app.logging_config import sanitize_structure
from app.models.incident import EvidenceRecord
from app.models.remediation import RemediationProposal
from app.services.remediation_registry import (
    RegisteredRemediationSpec,
    RemediationRegistry,
    UnknownRemediationActionError,
    get_remediation_registry,
)


class RemediationValidationError(ValueError):
    """Raised when a remediation proposal fails schema, registry, or evidence checks."""

    def __init__(self, message: str, *, error_category: str = "validation_error") -> None:
        super().__init__(message)
        self.error_category = error_category


class RemediationPolicyBlockedError(PermissionError):
    """Raised when a requested remediation action violates hard safety policy rules."""

    def __init__(self, message: str, *, error_category: str = "blocked_by_policy") -> None:
        super().__init__(message)
        self.error_category = error_category


class RemediationValidator:
    """Validates remediation action IDs, arguments, and PostgreSQL evidence references."""

    def __init__(self, *, registry: RemediationRegistry | None = None) -> None:
        self._registry = registry if registry is not None else get_remediation_registry()

    def validate_action_and_parameters(
        self,
        action_id: str,
        raw_parameters: dict[str, Any] | None,
        *,
        secrets: tuple[str, ...] = (),
    ) -> tuple[RegisteredRemediationSpec, dict[str, Any]]:
        """Validate action_id against registry and validate strict Pydantic parameters."""
        try:
            spec = self._registry.get(action_id)
        except UnknownRemediationActionError as exc:
            raise RemediationValidationError(
                str(exc), error_category="unsupported_action"
            ) from exc

        payload = raw_parameters if isinstance(raw_parameters, dict) else {}
        try:
            validated_model = spec.args_model.model_validate(payload)
        except ValidationError as exc:
            raise RemediationValidationError(
                f"Invalid parameters for remediation action '{action_id}': {exc.errors()[0].get('msg', 'validation failed')}",
                error_category="invalid_parameters",
            ) from exc

        clean_args = sanitize_structure(validated_model.model_dump(mode="json"), secrets=secrets)
        return spec, clean_args

    @staticmethod
    def validate_evidence_references(
        supporting_evidence_ids: list[UUID],
        incident_evidence: list[EvidenceRecord],
    ) -> list[UUID]:
        """Verify every referenced supporting_evidence_id exists for this incident in DB."""
        valid_ids = {ev.id for ev in incident_evidence}
        missing = [str(eid) for eid in supporting_evidence_ids if eid not in valid_ids]
        if missing:
            raise RemediationValidationError(
                f"Supporting evidence ID(s) do not exist for this incident: {', '.join(missing)}",
                error_category="invalid_evidence_reference",
            )
        deduped: list[UUID] = []
        seen: set[UUID] = set()
        for eid in supporting_evidence_ids:
            if eid not in seen:
                deduped.append(eid)
                seen.add(eid)
        return deduped

    def validate_proposal(
        self,
        proposal: RemediationProposal,
        incident_evidence: list[EvidenceRecord],
        *,
        secrets: tuple[str, ...] = (),
    ) -> tuple[RegisteredRemediationSpec, RemediationProposal]:
        """Validate full proposal including registry, parameters, and evidence IDs."""
        spec, clean_args = self.validate_action_and_parameters(
            proposal.action_id, proposal.parameters, secrets=secrets
        )
        deduped_evidence = self.validate_evidence_references(
            proposal.supporting_evidence_ids, incident_evidence
        )
        validated = proposal.model_copy(
            update={
                "action_name": spec.name,
                "target_service": spec.target_service,
                "parameters": clean_args,
                "supporting_evidence_ids": deduped_evidence,
                "preconditions": list(spec.preconditions),
                "risk_level": spec.risk_level,
                "approval_required": spec.approval_required,
                "verification_plan": list(spec.verification_procedure),
            }
        )
        return spec, validated
