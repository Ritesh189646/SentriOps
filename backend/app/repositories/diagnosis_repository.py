"""PostgreSQL persistence for Phase 4 incident diagnoses (preserving full history)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from uuid import UUID

import psycopg

from app.config import Settings
from app.database import get_connection
from app.logging_config import sanitize_structure, sanitize_text
from app.models.diagnosis import DiagnosisRecord


class DiagnosisPersistenceError(RuntimeError):
    """Raised when persisting or reading diagnosis records in PostgreSQL fails."""


class DiagnosisRepository:
    """Stores and retrieves incident diagnosis history in PostgreSQL."""

    def save_diagnosis(
        self,
        settings: Settings,
        *,
        diagnosis: DiagnosisRecord,
        evidence_references: list[UUID],
    ) -> None:
        """Persist a validated diagnosis record without overwriting prior history."""
        secrets = settings.get_all_secrets()
        clean_summary = sanitize_text(diagnosis.summary, secrets=secrets)
        clean_payload = sanitize_structure(
            diagnosis.model_dump(mode="json"),
            secrets=secrets,
        )
        refs_json = json.dumps([str(eid) for eid in evidence_references])

        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO incident_diagnoses (
                            diagnosis_id, incident_id, summary, structured_diagnosis,
                            evidence_references, model_provider, model_name,
                            validation_status, error_category, error_message, created_at
                        )
                        VALUES (%s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, NULL, NULL, %s);
                        """,
                        (
                            diagnosis.diagnosis_id,
                            diagnosis.incident_id,
                            clean_summary,
                            json.dumps(clean_payload),
                            refs_json,
                            diagnosis.model_provider,
                            diagnosis.model_name,
                            diagnosis.validation_status,
                            diagnosis.created_at,
                        ),
                    )
                conn.commit()
        except psycopg.Error as exc:
            raise DiagnosisPersistenceError(
                f"Failed to persist diagnosis in PostgreSQL ({type(exc).__name__})"
            ) from exc

    def save_failure_audit(
        self,
        settings: Settings,
        *,
        diagnosis_id: UUID,
        incident_id: UUID,
        summary: str,
        model_provider: str,
        model_name: str,
        validation_status: str,
        error_category: str,
        error_message: str,
        created_at: datetime,
    ) -> None:
        """Best-effort audit record for failed or rejected diagnosis attempts."""
        secrets = settings.get_all_secrets()
        clean_summary = sanitize_text(summary, secrets=secrets)
        clean_error = sanitize_text(error_message, secrets=secrets)
        with get_connection(settings) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO incident_diagnoses (
                        diagnosis_id, incident_id, summary, structured_diagnosis,
                        evidence_references, model_provider, model_name,
                        validation_status, error_category, error_message, created_at
                    )
                    VALUES (%s, %s, %s, NULL, '[]'::jsonb, %s, %s, %s, %s, %s, %s);
                    """,
                    (
                        diagnosis_id,
                        incident_id,
                        clean_summary,
                        model_provider,
                        model_name,
                        validation_status,
                        error_category,
                        clean_error,
                        created_at,
                    ),
                )
            conn.commit()

    @staticmethod
    def _row_to_diagnosis(row: tuple[Any, ...]) -> DiagnosisRecord:
        payload = row[0] if isinstance(row[0], dict) else json.loads(row[0])
        return DiagnosisRecord.model_validate(payload)

    def get_latest_diagnosis(
        self, settings: Settings, incident_id: UUID
    ) -> DiagnosisRecord | None:
        """Return the most recent validated diagnosis for an incident, if any."""
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT structured_diagnosis
                        FROM incident_diagnoses
                        WHERE incident_id = %s
                          AND validation_status IN ('validated', 'insufficient_evidence')
                          AND structured_diagnosis IS NOT NULL
                        ORDER BY created_at DESC
                        LIMIT 1;
                        """,
                        (incident_id,),
                    )
                    row = cur.fetchone()
            return self._row_to_diagnosis(row) if row else None
        except psycopg.Error as exc:
            raise DiagnosisPersistenceError(
                f"Failed to load latest diagnosis from PostgreSQL ({type(exc).__name__})"
            ) from exc

    def list_diagnosis_history(
        self,
        settings: Settings,
        incident_id: UUID,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[DiagnosisRecord]:
        """Return all validated diagnoses for an incident ordered newest first."""
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT structured_diagnosis
                        FROM incident_diagnoses
                        WHERE incident_id = %s
                          AND validation_status IN ('validated', 'insufficient_evidence')
                          AND structured_diagnosis IS NOT NULL
                        ORDER BY created_at DESC
                        LIMIT %s OFFSET %s;
                        """,
                        (incident_id, limit, offset),
                    )
                    rows = cur.fetchall()
            return [self._row_to_diagnosis(row) for row in rows]
        except psycopg.Error as exc:
            raise DiagnosisPersistenceError(
                f"Failed to load diagnosis history from PostgreSQL ({type(exc).__name__})"
            ) from exc


_DIAGNOSIS_REPOSITORY = DiagnosisRepository()


def get_diagnosis_repository() -> DiagnosisRepository:
    """Return the shared DiagnosisRepository singleton."""
    return _DIAGNOSIS_REPOSITORY
