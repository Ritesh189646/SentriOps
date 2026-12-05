"""Centralized sanitized audit ledger service with SHA-256 hash-chain verification."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from app.config import Settings
from app.logging_config import get_logger
from app.models.safety import AuditEventRecord, AuditVerificationResult
from app.repositories.audit_repository import (
    GENESIS_HASH,
    AuditRepository,
    compute_audit_event_hash,
    get_audit_repository,
)

logger = get_logger("audit_service")


def verify_audit_events(events: list[AuditEventRecord]) -> AuditVerificationResult:
    """Verify hash links, sequence continuity, and canonical SHA-256 digests."""
    if not events:
        return AuditVerificationResult(
            valid=True,
            total_events=0,
            verified_events=0,
            issues=[],
        )

    issues: list[str] = []
    verified_count = 0
    broken_seq: int | None = None
    broken_id: UUID | None = None

    expected_prev_hash = GENESIS_HASH
    prev_seq: int | None = None

    for event in events:
        event_failed = False

        if prev_seq is not None and event.sequence_id != prev_seq + 1:
            event_failed = True
            issues.append(
                f"Sequence gap detected before sequence_id={event.sequence_id} "
                f"(expected {prev_seq + 1}; possible missing/deleted record)."
            )

        if event.previous_hash != expected_prev_hash:
            event_failed = True
            issues.append(
                f"Broken hash link at sequence_id={event.sequence_id} (event_id={event.event_id})."
            )

        recomputed = compute_audit_event_hash(
            event_id=event.event_id,
            event_type=event.event_type,
            incident_id=event.incident_id,
            investigation_id=event.investigation_id,
            actor=event.actor,
            timestamp=event.timestamp,
            action_summary=event.action_summary,
            decision=event.decision,
            relevant_references=event.relevant_references,
            previous_hash=event.previous_hash,
        )
        if recomputed != event.current_hash:
            event_failed = True
            issues.append(
                f"Hash mismatch (tampered payload) at sequence_id={event.sequence_id} "
                f"(event_id={event.event_id})."
            )

        if event_failed and broken_seq is None:
            broken_seq = event.sequence_id
            broken_id = event.event_id
        if not event_failed:
            verified_count += 1

        expected_prev_hash = event.current_hash
        prev_seq = event.sequence_id

    return AuditVerificationResult(
        valid=len(issues) == 0,
        total_events=len(events),
        verified_events=verified_count,
        broken_at_sequence_id=broken_seq,
        broken_event_id=broken_id,
        issues=issues,
    )


class AuditService:
    """Records sanitized lifecycle events and verifies audit ledger integrity."""

    def __init__(self, *, repository: AuditRepository | None = None) -> None:
        self._repo = repository if repository is not None else get_audit_repository()

    def record_event(
        self,
        settings: Settings,
        *,
        event_type: str,
        actor: str,
        action_summary: str,
        decision: str,
        incident_id: UUID | None = None,
        investigation_id: UUID | None = None,
        relevant_references: dict[str, Any] | None = None,
    ) -> AuditEventRecord | None:
        """Append an audit event safely; never crashes caller if DB is temporarily unavailable."""
        try:
            return self._repo.append_event(
                settings,
                event_id=uuid4(),
                event_type=event_type,
                incident_id=incident_id,
                investigation_id=investigation_id,
                actor=actor,
                timestamp=datetime.now(timezone.utc),
                action_summary=action_summary,
                decision=decision,
                relevant_references=relevant_references or {},
            )
        except Exception as exc:
            logger.warning(
                "Could not append audit event '%s' (%s)",
                event_type,
                type(exc).__name__,
            )
            return None

    def list_events(
        self,
        settings: Settings,
        *,
        incident_id: UUID | None = None,
        event_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditEventRecord]:
        """List audit ledger entries."""
        return self._repo.list_events(
            settings,
            incident_id=incident_id,
            event_type=event_type,
            limit=limit,
            offset=offset,
            ascending=False,
        )

    def verify_chain(self, settings: Settings) -> AuditVerificationResult:
        """Verify all hash links and digests in the audit ledger."""
        events = self._repo.list_all_for_verification(settings)
        return verify_audit_events(events)


_AUDIT_SERVICE = AuditService()


def get_audit_service() -> AuditService:
    """Return the shared AuditService singleton."""
    return _AUDIT_SERVICE
