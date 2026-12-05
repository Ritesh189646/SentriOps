"""Controlled Phase 7 remediation proposal planner grounded in validated diagnosis."""

from __future__ import annotations

import json
from uuid import UUID

from app.config import Settings
from app.logging_config import get_logger, sanitize_text
from app.models.diagnosis import DiagnosisRecord
from app.models.incident import EvidenceRecord, IncidentRecord
from app.models.remediation import (
    GeminiRemediationSelection,
    ProposeRemediationRequest,
    RemediationProposal,
)
from app.services.gemini_service import GeminiError, GeminiService, get_gemini_service
from app.services.remediation_registry import RemediationRegistry, get_remediation_registry

logger = get_logger("remediation_planner")

REMEDIATION_SYSTEM_INSTRUCTION = (
    "You are an SRE remediation selector for SentriOps. "
    "You MUST select strictly ONE action_id from the registered actions provided. "
    "Never invent actions, container names, or shell commands. "
    "You MUST cite only existing supporting_evidence_ids from the provided list. "
    "If confidence is low or evidence is insufficient to justify an API restart, "
    "choose 'rerun_diagnostic' or 'recheck_database_connectivity' and set "
    "recommend_further_investigation=true."
)


class RemediationPlanner:
    """Selects a predefined remediation action from diagnosis + PostgreSQL evidence."""

    def __init__(
        self,
        *,
        registry: RemediationRegistry | None = None,
        gemini_service: GeminiService | None = None,
    ) -> None:
        self._registry = registry if registry is not None else get_remediation_registry()
        self._gemini = gemini_service if gemini_service is not None else get_gemini_service()

    def _build_gemini_prompt(
        self,
        incident: IncidentRecord,
        diagnosis: DiagnosisRecord,
        evidence: list[EvidenceRecord],
    ) -> str:
        actions = [a.model_dump(mode="json") for a in self._registry.list_definitions()]
        evidence_brief = [
            {
                "evidence_id": str(ev.id),
                "type": ev.evidence_type,
                "source": ev.source,
                "content": ev.content,
            }
            for ev in evidence[:10]
        ]
        payload = {
            "incident": {
                "id": str(incident.id),
                "fingerprint": incident.fingerprint,
                "title": incident.title,
                "description": incident.description,
                "severity": incident.severity,
                "source": incident.source,
            },
            "diagnosis": {
                "diagnosis_id": str(diagnosis.diagnosis_id),
                "summary": diagnosis.summary,
                "most_likely_cause": diagnosis.most_likely_cause,
                "confidence": diagnosis.confidence,
                "uncertainty": diagnosis.uncertainty,
                "supporting_evidence": [
                    str(ref.evidence_id) for ref in diagnosis.supporting_evidence
                ],
            },
            "available_evidence": evidence_brief,
            "registered_actions": actions,
        }
        return json.dumps(payload, default=str)[:16000]

    def _deterministic_select(
        self,
        *,
        incident: IncidentRecord,
        diagnosis: DiagnosisRecord,
        evidence: list[EvidenceRecord],
    ) -> tuple[str, dict[str, object], str, str, bool]:
        """Select a safe predefined action deterministically from incident/diagnosis context."""
        is_uncertain = (
            diagnosis.validation_status != "validated"
            or not diagnosis.supporting_evidence
            or diagnosis.confidence == "low"
        )
        fingerprint_lower = incident.fingerprint.lower()

        if "postgres" in fingerprint_lower or "database" in fingerprint_lower:
            return (
                "recheck_database_connectivity",
                {},
                (
                    "Incident and validated diagnosis implicate PostgreSQL connectivity; "
                    "re-check read-only DB connectivity safely without mutating the database."
                ),
                "Confirm whether PostgreSQL connectivity is currently healthy or still failing.",
                is_uncertain,
            )

        if is_uncertain:
            return (
                "rerun_diagnostic",
                {"check_name": "database_ping"},
                (
                    f"Diagnosis confidence is '{diagnosis.confidence}' or lacks sufficient evidence "
                    f"({diagnosis.uncertainty}); recommending read-only diagnostic investigation "
                    "before attempting any mutating restart."
                ),
                "Collect fresh diagnostic telemetry to resolve uncertainty before mutation.",
                True,
            )

        if (
            "health_unhealthy" in fingerprint_lower
            or "http_5xx" in fingerprint_lower
            or "repeated_error_logs" in fingerprint_lower
            or "application" in fingerprint_lower
        ):
            return (
                "restart_api_service",
                {
                    "reason": sanitize_text(
                        f"Recover unhealthy API after diagnosis: {diagnosis.most_likely_cause[:200]}"
                    )
                },
                (
                    f"Validated diagnosis ({diagnosis.confidence} confidence) points to an API runtime "
                    f"health issue ({diagnosis.most_likely_cause}); controlled restart of the "
                    "predefined development API service is expected to restore /health."
                ),
                "GET /health returns HTTP 200 healthy and active detection rule clears.",
                False,
            )

        return (
            "rerun_diagnostic",
            {"check_name": "database_ping"},
            (
                "No automatic mutating remediation maps cleanly to this incident type; running "
                "read-only diagnostic verification instead."
            ),
            "Refresh system diagnostics to guide engineer review.",
            True,
        )

    def plan_proposal(
        self,
        settings: Settings,
        *,
        incident: IncidentRecord,
        diagnosis: DiagnosisRecord,
        evidence: list[EvidenceRecord],
        request: ProposeRemediationRequest | None = None,
    ) -> RemediationProposal:
        """Produce a candidate RemediationProposal (still subject to Validator & Policy)."""
        req = request or ProposeRemediationRequest()
        secrets = settings.get_all_secrets()

        default_evidence_ids = [ref.evidence_id for ref in diagnosis.supporting_evidence]
        if not default_evidence_ids and evidence:
            default_evidence_ids = [evidence[0].id]

        chosen_evidence_ids = (
            list(req.supporting_evidence_ids)
            if req.supporting_evidence_ids is not None
            else default_evidence_ids
        )

        # Explicit override path (used by operator requests, Scenario B, and negative tests)
        if req.action_id is not None:
            action_id = req.action_id.strip()
            params = dict(req.parameters)
            if action_id == "restart_api_service" and "reason" not in params:
                params["reason"] = req.reason or sanitize_text(
                    f"Diagnosis-linked remediation: {diagnosis.most_likely_cause[:200]}",
                    secrets=secrets,
                )
            reason = req.reason or (
                f"Operator-selected action '{action_id}' linked to diagnosis {diagnosis.diagnosis_id}: "
                f"{diagnosis.most_likely_cause}"
            )
            return RemediationProposal(
                incident_id=incident.id,
                diagnosis_id=diagnosis.diagnosis_id,
                action_id=action_id,
                action_name=action_id,
                target_service="sentriops-api",
                parameters=params,
                reason=sanitize_text(reason, secrets=secrets),
                supporting_evidence_ids=chosen_evidence_ids,
                expected_outcome=f"Execute '{action_id}' and run independent recovery verification.",
                risk_level="READ_ONLY",
                approval_required=False,
                status="proposed",
                recommended_next_step="await_human_approval",
                model_provider="operator_override",
                model_name=None,
            )

        # Automated planning: try Gemini if configured and requested, else deterministic planner
        model_provider = "deterministic_policy_planner"
        model_name: str | None = "rule-based-v1"
        action_id: str | None = None
        params: dict[str, object] = {}
        reason = ""
        expected_outcome = ""
        recommend_further = False

        is_uncertain_diagnosis = (
            diagnosis.validation_status != "validated"
            or not diagnosis.supporting_evidence
            or diagnosis.confidence == "low"
        )

        if (
            req.use_llm
            and self._gemini.is_configured(settings)
            and not is_uncertain_diagnosis
        ):
            try:
                selection = self._gemini.generate_structured_output(
                    settings,
                    system_instruction=REMEDIATION_SYSTEM_INSTRUCTION,
                    prompt=self._build_gemini_prompt(incident, diagnosis, evidence),
                    response_schema=GeminiRemediationSelection,
                )
                action_id = selection.action_id.strip()
                reason = sanitize_text(selection.reason, secrets=secrets)
                expected_outcome = sanitize_text(selection.expected_outcome, secrets=secrets)
                if selection.supporting_evidence_ids:
                    chosen_evidence_ids = list(selection.supporting_evidence_ids)
                if action_id == "restart_api_service":
                    params = {
                        "reason": sanitize_text(reason[:380], secrets=secrets),
                    }
                elif action_id == "rerun_diagnostic":
                    params = {"check_name": selection.diagnostic_check_name or "database_ping"}
                elif action_id == "recheck_database_connectivity":
                    params = {}
                recommend_further = selection.recommend_further_investigation
                model_provider = "gemini"
                model_name = settings.gemini_model
            except GeminiError as exc:
                if settings.remediation_require_llm:
                    raise
                logger.warning(
                    "Gemini remediation selection unavailable (%s); falling back to deterministic planner",
                    type(exc).__name__,
                )

        if action_id is None:
            action_id, params, reason, expected_outcome, recommend_further = (
                self._deterministic_select(
                    incident=incident, diagnosis=diagnosis, evidence=evidence
                )
            )
            model_provider = "deterministic_policy_planner"
            model_name = "rule-based-v1"

        return RemediationProposal(
            incident_id=incident.id,
            diagnosis_id=diagnosis.diagnosis_id,
            action_id=action_id,
            action_name=action_id,
            target_service="sentriops-api",
            parameters=params,
            reason=sanitize_text(reason, secrets=secrets),
            supporting_evidence_ids=chosen_evidence_ids,
            expected_outcome=sanitize_text(expected_outcome, secrets=secrets),
            risk_level="READ_ONLY",
            approval_required=False,
            status="investigation_recommended" if recommend_further else "proposed",
            recommended_next_step=(
                "further_investigation" if recommend_further else "await_human_approval"
            ),
            model_provider=model_provider,
            model_name=model_name,
        )
