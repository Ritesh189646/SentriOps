"""PostgreSQL persistence repository for Phase 7 remediation history and verification."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import psycopg

from app.config import Settings
from app.database import get_connection
from app.logging_config import sanitize_structure
from app.models.remediation import RecoveryVerificationResult, RemediationProposal, RemediationRecord


class RemediationPersistenceError(RuntimeError):
    """Raised when reading or writing remediation records in PostgreSQL fails."""


class RemediationRepository:
    """Persists full non-overwriting remediation lifecycle history in PostgreSQL."""

    @staticmethod
    def _row_to_record(row: tuple[Any, ...]) -> RemediationRecord:
        proposal_raw = row[4] if isinstance(row[4], dict) else json.loads(row[4])
        exec_res = row[8]
        if isinstance(exec_res, str):
            exec_res = json.loads(exec_res)
        pre_ev = row[9]
        if isinstance(pre_ev, str):
            pre_ev = json.loads(pre_ev)
        post_ev = row[10]
        if isinstance(post_ev, str):
            post_ev = json.loads(post_ev)
        ver_raw = row[11]
        if isinstance(ver_raw, str):
            ver_raw = json.loads(ver_raw)

        return RemediationRecord(
            remediation_id=row[0],
            incident_id=row[1],
            diagnosis_id=row[2],
            action_id=row[3],
            proposal=RemediationProposal.model_validate(proposal_raw),
            approval_id=row[5],
            status=row[6],
            execution_status=row[7] or "not_started",
            execution_result=exec_res,
            pre_action_evidence=pre_ev,
            post_action_evidence=post_ev,
            verification_result=(
                RecoveryVerificationResult.model_validate(ver_raw) if ver_raw is not None else None
            ),
            recovery_status=row[12],
            created_at=row[13],
            updated_at=row[14],
            completed_at=row[15],
        )

    def create_remediation(self, settings: Settings, record: RemediationRecord) -> None:
        """Insert a new remediation attempt without modifying prior attempts."""
        secrets = settings.get_all_secrets()
        proposal_json = json.dumps(
            sanitize_structure(record.proposal.model_dump(mode="json"), secrets=secrets)
        )
        exec_json = (
            json.dumps(sanitize_structure(record.execution_result, secrets=secrets))
            if record.execution_result is not None
            else None
        )
        pre_json = (
            json.dumps(sanitize_structure(record.pre_action_evidence, secrets=secrets))
            if record.pre_action_evidence is not None
            else None
        )
        post_json = (
            json.dumps(sanitize_structure(record.post_action_evidence, secrets=secrets))
            if record.post_action_evidence is not None
            else None
        )
        ver_json = (
            json.dumps(
                sanitize_structure(
                    record.verification_result.model_dump(mode="json"), secrets=secrets
                )
            )
            if record.verification_result is not None
            else None
        )

        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO remediations (
                            remediation_id, incident_id, diagnosis_id, action_id,
                            proposal, approval_id, status, execution_status,
                            execution_result, pre_action_evidence, post_action_evidence,
                            verification_result, recovery_status,
                            created_at, updated_at, completed_at
                        )
                        VALUES (
                            %s, %s, %s, %s,
                            %s::jsonb, %s, %s, %s,
                            %s::jsonb, %s::jsonb, %s::jsonb,
                            %s::jsonb, %s,
                            %s, %s, %s
                        );
                        """,
                        (
                            record.remediation_id,
                            record.incident_id,
                            record.diagnosis_id,
                            record.action_id,
                            proposal_json,
                            record.approval_id,
                            record.status,
                            record.execution_status,
                            exec_json,
                            pre_json,
                            post_json,
                            ver_json,
                            record.recovery_status,
                            record.created_at,
                            record.updated_at,
                            record.completed_at,
                        ),
                    )
                conn.commit()
        except psycopg.Error as exc:
            raise RemediationPersistenceError(
                f"Failed to create remediation in PostgreSQL ({type(exc).__name__})"
            ) from exc

    def update_remediation(self, settings: Settings, record: RemediationRecord) -> None:
        """Update an existing remediation attempt's execution and verification state."""
        secrets = settings.get_all_secrets()
        proposal_json = json.dumps(
            sanitize_structure(record.proposal.model_dump(mode="json"), secrets=secrets)
        )
        exec_json = (
            json.dumps(sanitize_structure(record.execution_result, secrets=secrets))
            if record.execution_result is not None
            else None
        )
        pre_json = (
            json.dumps(sanitize_structure(record.pre_action_evidence, secrets=secrets))
            if record.pre_action_evidence is not None
            else None
        )
        post_json = (
            json.dumps(sanitize_structure(record.post_action_evidence, secrets=secrets))
            if record.post_action_evidence is not None
            else None
        )
        ver_json = (
            json.dumps(
                sanitize_structure(
                    record.verification_result.model_dump(mode="json"), secrets=secrets
                )
            )
            if record.verification_result is not None
            else None
        )

        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE remediations
                        SET proposal = %s::jsonb,
                            approval_id = %s,
                            status = %s,
                            execution_status = %s,
                            execution_result = %s::jsonb,
                            pre_action_evidence = %s::jsonb,
                            post_action_evidence = %s::jsonb,
                            verification_result = %s::jsonb,
                            recovery_status = %s,
                            updated_at = %s,
                            completed_at = %s
                        WHERE remediation_id = %s;
                        """,
                        (
                            proposal_json,
                            record.approval_id,
                            record.status,
                            record.execution_status,
                            exec_json,
                            pre_json,
                            post_json,
                            ver_json,
                            record.recovery_status,
                            record.updated_at,
                            record.completed_at,
                            record.remediation_id,
                        ),
                    )
                conn.commit()
        except psycopg.Error as exc:
            raise RemediationPersistenceError(
                f"Failed to update remediation in PostgreSQL ({type(exc).__name__})"
            ) from exc

    def get_remediation(
        self, settings: Settings, remediation_id: UUID
    ) -> RemediationRecord | None:
        """Fetch a single remediation attempt by ID."""
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT remediation_id, incident_id, diagnosis_id, action_id,
                               proposal, approval_id, status, execution_status,
                               execution_result, pre_action_evidence, post_action_evidence,
                               verification_result, recovery_status,
                               created_at, updated_at, completed_at
                        FROM remediations
                        WHERE remediation_id = %s;
                        """,
                        (remediation_id,),
                    )
                    row = cur.fetchone()
            return self._row_to_record(row) if row else None
        except psycopg.Error as exc:
            raise RemediationPersistenceError(
                f"Failed to fetch remediation from PostgreSQL ({type(exc).__name__})"
            ) from exc

    def get_by_approval_id(
        self, settings: Settings, approval_id: UUID
    ) -> RemediationRecord | None:
        """Fetch the remediation linked to a Phase 6 approval_id, if any."""
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT remediation_id, incident_id, diagnosis_id, action_id,
                               proposal, approval_id, status, execution_status,
                               execution_result, pre_action_evidence, post_action_evidence,
                               verification_result, recovery_status,
                               created_at, updated_at, completed_at
                        FROM remediations
                        WHERE approval_id = %s
                        ORDER BY created_at DESC
                        LIMIT 1;
                        """,
                        (approval_id,),
                    )
                    row = cur.fetchone()
            return self._row_to_record(row) if row else None
        except psycopg.Error as exc:
            raise RemediationPersistenceError(
                f"Failed to fetch remediation by approval_id ({type(exc).__name__})"
            ) from exc

    def list_for_incident(
        self,
        settings: Settings,
        incident_id: UUID,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[RemediationRecord]:
        """List all remediation attempts for an incident ordered newest first."""
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT remediation_id, incident_id, diagnosis_id, action_id,
                               proposal, approval_id, status, execution_status,
                               execution_result, pre_action_evidence, post_action_evidence,
                               verification_result, recovery_status,
                               created_at, updated_at, completed_at
                        FROM remediations
                        WHERE incident_id = %s
                        ORDER BY created_at DESC
                        LIMIT %s OFFSET %s;
                        """,
                        (incident_id, limit, offset),
                    )
                    rows = cur.fetchall()
            return [self._row_to_record(row) for row in rows]
        except psycopg.Error as exc:
            raise RemediationPersistenceError(
                f"Failed to list remediations from PostgreSQL ({type(exc).__name__})"
            ) from exc

    def has_active_executing_for_incident(
        self, settings: Settings, incident_id: UUID
    ) -> bool:
        """Return True iff another remediation is currently executing for incident_id."""
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT 1 FROM remediations
                        WHERE incident_id = %s AND execution_status = 'executing'
                        LIMIT 1;
                        """,
                        (incident_id,),
                    )
                    return cur.fetchone() is not None
        except psycopg.Error as exc:
            raise RemediationPersistenceError(
                f"Failed to check concurrent remediation status ({type(exc).__name__})"
            ) from exc


_REMEDIATION_REPOSITORY = RemediationRepository()


def get_remediation_repository() -> RemediationRepository:
    """Return the shared RemediationRepository singleton."""
    return _REMEDIATION_REPOSITORY
