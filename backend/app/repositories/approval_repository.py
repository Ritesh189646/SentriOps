"""PostgreSQL persistence for Phase 6 human approval requests."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from uuid import UUID

import psycopg

from app.config import Settings
from app.database import get_connection
from app.logging_config import sanitize_structure, sanitize_text
from app.models.safety import ApprovalRecord, ApprovalStatus


class ApprovalPersistenceError(RuntimeError):
    """Raised when reading or writing approval_requests in PostgreSQL fails."""


class ApprovalRepository:
    """Stores and updates human approval requests in PostgreSQL."""

    @staticmethod
    def _row_to_approval(row: tuple[Any, ...]) -> ApprovalRecord:
        args = row[4] if isinstance(row[4], dict) else json.loads(row[4])
        exec_res = row[14] if (row[14] is None or isinstance(row[14], dict)) else json.loads(row[14])
        return ApprovalRecord(
            approval_id=row[0],
            incident_id=row[1],
            investigation_id=row[2],
            requested_tool=row[3],
            validated_arguments=args,
            arguments_hash=row[5],
            action_description=row[6],
            risk_level=row[7],
            requested_at=row[8],
            expires_at=row[9],
            approval_status=row[10],
            approver_id=row[11],
            decision_at=row[12],
            rejection_reason=row[13],
            execution_result=exec_res,
            executed_at=row[15],
        )

    def create_approval(self, settings: Settings, approval: ApprovalRecord) -> ApprovalRecord:
        """Insert a new pending approval request."""
        secrets = settings.get_all_secrets()
        clean_args = sanitize_structure(approval.validated_arguments, secrets=secrets)
        clean_desc = sanitize_text(approval.action_description, secrets=secrets)

        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO approval_requests (
                            approval_id, incident_id, investigation_id, requested_tool,
                            validated_arguments, arguments_hash, action_description, risk_level,
                            requested_at, expires_at, approval_status, approver_id,
                            decision_at, rejection_reason, execution_result, executed_at
                        )
                        VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s);
                        """,
                        (
                            approval.approval_id,
                            approval.incident_id,
                            approval.investigation_id,
                            approval.requested_tool,
                            json.dumps(clean_args, sort_keys=True, default=str),
                            approval.arguments_hash,
                            clean_desc,
                            approval.risk_level,
                            approval.requested_at,
                            approval.expires_at,
                            approval.approval_status,
                            approval.approver_id,
                            approval.decision_at,
                            approval.rejection_reason,
                            None,
                            None,
                        ),
                    )
                conn.commit()
            return approval
        except psycopg.Error as exc:
            raise ApprovalPersistenceError(
                f"Failed to create approval request ({type(exc).__name__})"
            ) from exc

    def get_approval(self, settings: Settings, approval_id: UUID) -> ApprovalRecord | None:
        """Fetch an approval request by UUID."""
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT approval_id, incident_id, investigation_id, requested_tool,
                               validated_arguments, arguments_hash, action_description, risk_level,
                               requested_at, expires_at, approval_status, approver_id,
                               decision_at, rejection_reason, execution_result, executed_at
                        FROM approval_requests
                        WHERE approval_id = %s;
                        """,
                        (approval_id,),
                    )
                    row = cur.fetchone()
            return self._row_to_approval(row) if row else None
        except psycopg.Error as exc:
            raise ApprovalPersistenceError(
                f"Failed to query approval request ({type(exc).__name__})"
            ) from exc

    def list_approvals(
        self,
        settings: Settings,
        *,
        status: ApprovalStatus | None = None,
        incident_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ApprovalRecord]:
        """List approval requests with optional status and incident filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("approval_status = %s")
            params.append(status)
        if incident_id is not None:
            clauses.append("incident_id = %s")
            params.append(incident_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])

        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        f"""
                        SELECT approval_id, incident_id, investigation_id, requested_tool,
                               validated_arguments, arguments_hash, action_description, risk_level,
                               requested_at, expires_at, approval_status, approver_id,
                               decision_at, rejection_reason, execution_result, executed_at
                        FROM approval_requests
                        {where_sql}
                        ORDER BY requested_at DESC
                        LIMIT %s OFFSET %s;
                        """,
                        tuple(params),
                    )
                    rows = cur.fetchall()
            return [self._row_to_approval(row) for row in rows]
        except psycopg.Error as exc:
            raise ApprovalPersistenceError(
                f"Failed to list approval requests ({type(exc).__name__})"
            ) from exc

    def update_approval(self, settings: Settings, approval: ApprovalRecord) -> ApprovalRecord:
        """Persist updated approval status, decision metadata, and execution result."""
        secrets = settings.get_all_secrets()
        clean_reason = (
            sanitize_text(approval.rejection_reason, secrets=secrets)
            if approval.rejection_reason
            else None
        )
        clean_result = (
            sanitize_structure(approval.execution_result, secrets=secrets)
            if approval.execution_result is not None
            else None
        )

        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE approval_requests
                        SET approval_status = %s,
                            approver_id = %s,
                            decision_at = %s,
                            rejection_reason = %s,
                            execution_result = %s::jsonb,
                            executed_at = %s
                        WHERE approval_id = %s;
                        """,
                        (
                            approval.approval_status,
                            approval.approver_id,
                            approval.decision_at,
                            clean_reason,
                            json.dumps(clean_result, default=str)
                            if clean_result is not None
                            else None,
                            approval.executed_at,
                            approval.approval_id,
                        ),
                    )
                conn.commit()
            return approval
        except psycopg.Error as exc:
            raise ApprovalPersistenceError(
                f"Failed to update approval request ({type(exc).__name__})"
            ) from exc


_APPROVAL_REPOSITORY = ApprovalRepository()


def get_approval_repository() -> ApprovalRepository:
    """Return the shared ApprovalRepository singleton."""
    return _APPROVAL_REPOSITORY
