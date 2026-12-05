"""Centralized server-side safety policy engine (Phase 6)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from app.config import Settings
from app.mcp.registry import RegisteredToolSpec, ToolRegistry, UnknownToolError, get_tool_registry
from app.models.safety import ApprovalRecord, PolicyEvaluationResult, RiskLevel
from app.services.remediation_registry import (
    RemediationRegistry,
    UnknownRemediationActionError,
    get_remediation_registry,
)

# Permanently blocked destructive / unrestricted tool names and argument patterns.
BLOCKED_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "execute_command",
        "execute_shell",
        "execute_shell_command",
        "run_shell",
        "arbitrary_shell",
        "bash",
        "powershell",
        "drop_table",
        "drop_database",
        "drop_database_tables",
        "reset_database",
        "delete_data",
        "delete_user_data",
        "delete_incident_data",
        "remove_docker_volumes",
        "docker_rm",
        "restart_other_container",
        "modify_production_infrastructure",
    }
)

_DESTRUCTIVE_ARG_PATTERNS: tuple[str, ...] = (
    "drop table",
    "drop database",
    "truncate table",
    "rm -rf",
    "volume rm",
    "down -v",
)


def compute_arguments_hash(validated_arguments: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of validated tool arguments for integrity checks."""
    canonical = json.dumps(validated_arguments, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SafetyPolicyService:
    """Evaluates requested MCP actions against immutable server-side risk policies."""

    def __init__(
        self,
        *,
        registry: ToolRegistry | None = None,
        remediation_registry: RemediationRegistry | None = None,
    ) -> None:
        self._registry = registry if registry is not None else get_tool_registry()
        self._remediation_registry = (
            remediation_registry
            if remediation_registry is not None
            else get_remediation_registry()
        )

    def classify_risk(self, tool_name: str, spec: RegisteredToolSpec | None) -> RiskLevel:
        """Determine authoritative server-side risk classification for a tool."""
        normalized = tool_name.strip().lower()
        if normalized in BLOCKED_TOOL_NAMES or spec is None:
            return "BLOCKED"
        return spec.risk_level

    @staticmethod
    def _contains_destructive_pattern(arguments: dict[str, Any]) -> str | None:
        serialized = json.dumps(arguments, default=str).lower()
        for pattern in _DESTRUCTIVE_ARG_PATTERNS:
            if pattern in serialized:
                return pattern
        return None

    def evaluate(
        self,
        settings: Settings,
        *,
        tool_name: str,
        validated_arguments: dict[str, Any],
        incident_id: UUID | None = None,
        prior_executions_count: int = 0,
        approval: ApprovalRecord | None = None,
        now: datetime | None = None,
    ) -> PolicyEvaluationResult:
        """Evaluate tool permissions, risk level, limits, and human approval status."""
        current_time = now or datetime.now(timezone.utc)
        normalized = tool_name.strip().lower()

        # 1. Permanently blocked destructive / unrestricted tools
        if normalized in BLOCKED_TOOL_NAMES:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level="BLOCKED",
                decision="blocked",
                reason=f"Tool '{tool_name}' is permanently blocked by safety policy.",
                requires_approval=False,
                permanently_blocked=True,
            )

        # 2. Must exist in server-side allowlisted registry
        try:
            spec = self._registry.get(tool_name)
        except UnknownToolError:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level="BLOCKED",
                decision="blocked",
                reason=f"Unregistered tool '{tool_name}' is blocked by allowlist policy.",
                requires_approval=False,
                permanently_blocked=True,
            )

        # 3. Check for destructive argument payloads
        bad_pattern = self._contains_destructive_pattern(validated_arguments)
        if bad_pattern is not None:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level="HIGH_RISK",
                decision="blocked",
                reason=f"Arguments matched blocked destructive pattern '{bad_pattern}'.",
                requires_approval=False,
                permanently_blocked=True,
            )

        # 4. Enforce execution call limits for agent-triggered calls (approved human execution bypasses loop count)
        if approval is None and prior_executions_count >= settings.investigation_max_tool_calls:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level=spec.risk_level,
                decision="rejected",
                reason=(
                    f"Execution limit reached ({prior_executions_count} >= "
                    f"{settings.investigation_max_tool_calls})."
                ),
                requires_approval=False,
                permanently_blocked=False,
            )

        risk_level = self.classify_risk(tool_name, spec)

        # 5. High-risk or blocked classifications are never approvable
        if risk_level in ("HIGH_RISK", "BLOCKED"):
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level=risk_level,
                decision="blocked",
                reason=f"Tool '{tool_name}' ({risk_level}) is blocked by policy and cannot be approved.",
                requires_approval=False,
                permanently_blocked=True,
            )

        # 6. Read-only tools execute automatically
        if risk_level == "READ_ONLY" and not spec.requires_approval:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level="READ_ONLY",
                decision="allow",
                reason="Allowlisted read-only tool approved for automatic execution.",
                requires_approval=False,
            )

        # 7. Low-risk tools respect configured auto-approval rule
        if risk_level == "LOW_RISK" and not spec.requires_approval and settings.safety_allow_low_risk_auto:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level="LOW_RISK",
                decision="allow",
                reason="Allowlisted low-risk tool permitted by configuration.",
                requires_approval=False,
            )

        # 8. Mutating (or approval-required) tools must have a valid, non-expired, matching-hash approval
        if approval is None:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level=risk_level,
                decision="approval_required",
                reason=f"Tool '{tool_name}' ({risk_level}) requires explicit human approval.",
                requires_approval=True,
            )

        if approval.approval_status != "approved":
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level=risk_level,
                decision="rejected",
                reason=f"Approval status is '{approval.approval_status}', expected 'approved'.",
                requires_approval=True,
            )

        if approval.requested_tool != tool_name:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level=risk_level,
                decision="rejected",
                reason="Approval tool name does not match requested tool.",
                requires_approval=True,
            )

        if incident_id is not None and approval.incident_id != incident_id:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level=risk_level,
                decision="rejected",
                reason="Approval incident_id does not match target incident.",
                requires_approval=True,
            )

        if current_time >= approval.expires_at:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level=risk_level,
                decision="rejected",
                reason="Approval has expired and cannot be executed.",
                requires_approval=True,
            )

        expected_hash = compute_arguments_hash(validated_arguments)
        if expected_hash != approval.arguments_hash:
            return PolicyEvaluationResult(
                tool_name=tool_name,
                risk_level=risk_level,
                decision="rejected",
                reason="Arguments hash mismatch: arguments changed after approval.",
                requires_approval=True,
            )

        return PolicyEvaluationResult(
            tool_name=tool_name,
            risk_level=risk_level,
            decision="allow",
            reason=f"Approved by '{approval.approver_id or 'operator'}' with verified arguments hash.",
            requires_approval=True,
        )

    def evaluate_remediation(
        self,
        settings: Settings,
        *,
        action_id: str,
        validated_arguments: dict[str, Any],
        incident_id: UUID | None = None,
        approval: ApprovalRecord | None = None,
        now: datetime | None = None,
    ) -> PolicyEvaluationResult:
        """Evaluate a Phase 7 remediation action using server-side safety policy."""
        current_time = now or datetime.now(timezone.utc)
        normalized = action_id.strip().lower()

        if normalized in BLOCKED_TOOL_NAMES:
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level="BLOCKED",
                decision="blocked",
                reason=f"Remediation action '{action_id}' is permanently blocked by safety policy.",
                requires_approval=False,
                permanently_blocked=True,
            )

        try:
            spec = self._remediation_registry.get(action_id)
        except UnknownRemediationActionError:
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level="BLOCKED",
                decision="blocked",
                reason=f"Unregistered remediation action '{action_id}' is blocked by allowlist policy.",
                requires_approval=False,
                permanently_blocked=True,
            )

        bad_pattern = self._contains_destructive_pattern(validated_arguments)
        if bad_pattern is not None:
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level="HIGH_RISK",
                decision="blocked",
                reason=f"Parameters matched blocked destructive pattern '{bad_pattern}'.",
                requires_approval=False,
                permanently_blocked=True,
            )

        risk_level = spec.risk_level
        if risk_level in ("HIGH_RISK", "BLOCKED"):
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level=risk_level,
                decision="blocked",
                reason=f"Remediation action '{action_id}' ({risk_level}) cannot be approved.",
                requires_approval=False,
                permanently_blocked=True,
            )

        if risk_level == "READ_ONLY" and not spec.approval_required:
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level="READ_ONLY",
                decision="allow",
                reason="Allowlisted read-only remediation check permitted without mutation approval.",
                requires_approval=False,
            )

        if (
            risk_level == "LOW_RISK"
            and not spec.approval_required
            and settings.safety_allow_low_risk_auto
        ):
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level="LOW_RISK",
                decision="allow",
                reason="Allowlisted low-risk remediation permitted by configuration.",
                requires_approval=False,
            )

        if approval is None:
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level=risk_level,
                decision="approval_required",
                reason=f"Remediation '{action_id}' ({risk_level}) requires explicit human approval.",
                requires_approval=True,
            )

        if approval.approval_status != "approved":
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level=risk_level,
                decision="rejected",
                reason=f"Approval status is '{approval.approval_status}', expected 'approved'.",
                requires_approval=True,
            )

        if approval.requested_tool != action_id:
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level=risk_level,
                decision="rejected",
                reason="Approval requested action does not match remediation action_id.",
                requires_approval=True,
            )

        if incident_id is not None and approval.incident_id != incident_id:
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level=risk_level,
                decision="rejected",
                reason="Approval incident_id does not match target incident.",
                requires_approval=True,
            )

        if current_time >= approval.expires_at:
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level=risk_level,
                decision="rejected",
                reason="Approval has expired and cannot be executed.",
                requires_approval=True,
            )

        expected_hash = compute_arguments_hash(validated_arguments)
        if expected_hash != approval.arguments_hash:
            return PolicyEvaluationResult(
                tool_name=action_id,
                risk_level=risk_level,
                decision="rejected",
                reason="Arguments hash mismatch: remediation parameters changed after approval.",
                requires_approval=True,
            )

        return PolicyEvaluationResult(
            tool_name=action_id,
            risk_level=risk_level,
            decision="allow",
            reason=(
                f"Approved by '{approval.approver_id or 'operator'}' with verified arguments hash."
            ),
            requires_approval=True,
        )


_SAFETY_POLICY_SERVICE = SafetyPolicyService()


def get_safety_policy_service() -> SafetyPolicyService:
    """Return the shared SafetyPolicyService singleton."""
    return _SAFETY_POLICY_SERVICE
