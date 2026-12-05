"""PostgreSQL persistence for Phase 5 investigations and tool execution history."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from uuid import UUID

import psycopg

from app.config import Settings
from app.database import get_connection
from app.logging_config import sanitize_structure, sanitize_text
from app.models.mcp import InvestigationRecord, ToolExecutionRecord


class InvestigationPersistenceError(RuntimeError):
    """Raised when persisting or querying investigations/tool executions fails."""


class InvestigationRepository:
    """Stores and retrieves investigations and tool_executions in PostgreSQL."""

    def create_initial_investigation(
        self,
        settings: Settings,
        *,
        investigation_id: UUID,
        incident_id: UUID,
        diagnosis_id: UUID | None,
        model_name: str,
        started_at: datetime,
    ) -> None:
        """Insert an initial in_progress investigation row so child FKs (approvals) are valid."""
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO investigations (
                            investigation_id, incident_id, diagnosis_id, status,
                            summary, structured_summary, tool_calls_count,
                            model_provider, model_name, error_category, error_message,
                            started_at, completed_at
                        )
                        VALUES (%s, %s, %s, 'in_progress', 'Investigation in progress', NULL, 0,
                                'gemini', %s, NULL, NULL, %s, %s)
                        ON CONFLICT (investigation_id) DO NOTHING;
                        """,
                        (
                            investigation_id,
                            incident_id,
                            diagnosis_id,
                            model_name,
                            started_at,
                            started_at,
                        ),
                    )
                conn.commit()
        except psycopg.Error as exc:
            raise InvestigationPersistenceError(
                f"Failed to initialize investigation in PostgreSQL ({type(exc).__name__})"
            ) from exc

    def save_investigation(
        self,
        settings: Settings,
        *,
        investigation: InvestigationRecord,
    ) -> None:
        """Persist or finalize an investigation and all associated tool execution records."""
        secrets = settings.get_all_secrets()
        clean_summary = sanitize_text(investigation.summary, secrets=secrets)
        clean_structured = sanitize_structure(
            {
                "key_findings": investigation.key_findings,
                "evidence_and_tool_references": investigation.evidence_and_tool_references,
                "uncertainty": investigation.uncertainty,
                "recommended_next_steps": investigation.recommended_next_steps,
            },
            secrets=secrets,
        )

        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO investigations (
                            investigation_id, incident_id, diagnosis_id, status,
                            summary, structured_summary, tool_calls_count,
                            model_provider, model_name, error_category, error_message,
                            started_at, completed_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, NULL, NULL, %s, %s)
                        ON CONFLICT (investigation_id) DO UPDATE SET
                            status = EXCLUDED.status,
                            summary = EXCLUDED.summary,
                            structured_summary = EXCLUDED.structured_summary,
                            tool_calls_count = EXCLUDED.tool_calls_count,
                            completed_at = EXCLUDED.completed_at;
                        """,
                        (
                            investigation.investigation_id,
                            investigation.incident_id,
                            investigation.diagnosis_id,
                            investigation.status,
                            clean_summary,
                            json.dumps(clean_structured),
                            investigation.tool_calls_count,
                            investigation.model_provider,
                            investigation.model_name,
                            investigation.started_at,
                            investigation.completed_at,
                        ),
                    )
                    self._insert_executions(cur, settings, investigation.executions)
                conn.commit()
        except psycopg.Error as exc:
            raise InvestigationPersistenceError(
                f"Failed to persist investigation in PostgreSQL ({type(exc).__name__})"
            ) from exc

    def save_failed_investigation(
        self,
        settings: Settings,
        *,
        investigation_id: UUID,
        incident_id: UUID,
        diagnosis_id: UUID | None,
        summary: str,
        executions: list[ToolExecutionRecord],
        model_name: str,
        error_category: str,
        error_message: str,
        started_at: datetime,
        completed_at: datetime,
    ) -> None:
        """Best-effort audit record for failed investigation runs."""
        secrets = settings.get_all_secrets()
        clean_summary = sanitize_text(summary, secrets=secrets)
        clean_err = sanitize_text(error_message, secrets=secrets)

        with get_connection(settings) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO investigations (
                        investigation_id, incident_id, diagnosis_id, status,
                        summary, structured_summary, tool_calls_count,
                        model_provider, model_name, error_category, error_message,
                        started_at, completed_at
                    )
                    VALUES (%s, %s, %s, 'failed', %s, NULL, %s, 'gemini', %s, %s, %s, %s, %s)
                    ON CONFLICT (investigation_id) DO UPDATE SET
                        status = 'failed',
                        summary = EXCLUDED.summary,
                        tool_calls_count = EXCLUDED.tool_calls_count,
                        error_category = EXCLUDED.error_category,
                        error_message = EXCLUDED.error_message,
                        completed_at = EXCLUDED.completed_at;
                    """,
                    (
                        investigation_id,
                        incident_id,
                        diagnosis_id,
                        clean_summary,
                        len(executions),
                        model_name,
                        error_category,
                        clean_err,
                        started_at,
                        completed_at,
                    ),
                )
                self._insert_executions(cur, settings, executions)
            conn.commit()

    @staticmethod
    def _insert_executions(
        cur: psycopg.Cursor,
        settings: Settings,
        executions: list[ToolExecutionRecord],
    ) -> None:
        secrets = settings.get_all_secrets()
        for ex in executions:
            clean_args = sanitize_structure(ex.validated_arguments, secrets=secrets)
            clean_result = (
                sanitize_structure(ex.result_summary, secrets=secrets)
                if ex.result_summary is not None
                else None
            )
            clean_err = sanitize_text(ex.error_message, secrets=secrets) if ex.error_message else None
            cur.execute(
                """
                INSERT INTO tool_executions (
                    execution_id, investigation_id, incident_id, tool_name,
                    validated_arguments, execution_status, started_at, completed_at,
                    result_summary, error_category, error_message, dry_run
                )
                VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s::jsonb, %s, %s, %s);
                """,
                (
                    ex.execution_id,
                    ex.investigation_id,
                    ex.incident_id,
                    ex.tool_name,
                    json.dumps(clean_args),
                    ex.execution_status,
                    ex.started_at,
                    ex.completed_at,
                    json.dumps(clean_result) if clean_result is not None else None,
                    ex.error_category,
                    clean_err,
                    ex.dry_run,
                ),
            )

    @staticmethod
    def _row_to_execution(row: tuple[Any, ...]) -> ToolExecutionRecord:
        args = row[4] if isinstance(row[4], dict) else json.loads(row[4])
        res = row[8] if (row[8] is None or isinstance(row[8], dict)) else json.loads(row[8])
        return ToolExecutionRecord(
            execution_id=row[0],
            investigation_id=row[1],
            incident_id=row[2],
            tool_name=row[3],
            validated_arguments=args,
            execution_status=row[5],
            started_at=row[6],
            completed_at=row[7],
            result_summary=res,
            error_category=row[9],
            error_message=row[10],
            dry_run=bool(row[11]),
        )

    def get_latest_investigation(
        self, settings: Settings, incident_id: UUID
    ) -> InvestigationRecord | None:
        """Return the latest non-failed investigation summary + its tool executions."""
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT investigation_id, incident_id, diagnosis_id, status,
                               summary, structured_summary, tool_calls_count,
                               model_provider, model_name, started_at, completed_at
                        FROM investigations
                        WHERE incident_id = %s
                          AND status IN ('completed', 'approval_required')
                        ORDER BY completed_at DESC
                        LIMIT 1;
                        """,
                        (incident_id,),
                    )
                    row = cur.fetchone()
                    if row is None:
                        return None

                    cur.execute(
                        """
                        SELECT execution_id, investigation_id, incident_id, tool_name,
                               validated_arguments, execution_status, started_at, completed_at,
                               result_summary, error_category, error_message, dry_run
                        FROM tool_executions
                        WHERE investigation_id = %s
                        ORDER BY started_at ASC;
                        """,
                        (row[0],),
                    )
                    exec_rows = cur.fetchall()
        except psycopg.Error as exc:
            raise InvestigationPersistenceError(
                f"Failed to query investigation from PostgreSQL ({type(exc).__name__})"
            ) from exc

        structured = row[5] if isinstance(row[5], dict) else (json.loads(row[5]) if row[5] else {})
        return InvestigationRecord(
            investigation_id=row[0],
            incident_id=row[1],
            diagnosis_id=row[2],
            status=row[3],
            summary=row[4],
            key_findings=structured.get("key_findings", []),
            evidence_and_tool_references=structured.get("evidence_and_tool_references", []),
            uncertainty=structured.get("uncertainty", ""),
            recommended_next_steps=structured.get("recommended_next_steps", []),
            tool_calls_count=row[6],
            executions=[self._row_to_execution(er) for er in exec_rows],
            model_provider=row[7],
            model_name=row[8],
            started_at=row[9],
            completed_at=row[10],
        )

    def list_tool_executions(
        self,
        settings: Settings,
        incident_id: UUID,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[ToolExecutionRecord]:
        """Return tool execution history for an incident ordered newest first."""
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT execution_id, investigation_id, incident_id, tool_name,
                               validated_arguments, execution_status, started_at, completed_at,
                               result_summary, error_category, error_message, dry_run
                        FROM tool_executions
                        WHERE incident_id = %s
                        ORDER BY started_at DESC
                        LIMIT %s OFFSET %s;
                        """,
                        (incident_id, limit, offset),
                    )
                    rows = cur.fetchall()
            return [self._row_to_execution(row) for row in rows]
        except psycopg.Error as exc:
            raise InvestigationPersistenceError(
                f"Failed to query tool executions from PostgreSQL ({type(exc).__name__})"
            ) from exc


_INVESTIGATION_REPOSITORY = InvestigationRepository()


def get_investigation_repository() -> InvestigationRepository:
    """Return the shared InvestigationRepository singleton."""
    return _INVESTIGATION_REPOSITORY
