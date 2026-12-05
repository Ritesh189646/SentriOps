"""PostgreSQL persistence for Phase 3 indexed evidence and AI analysis audit records."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from uuid import UUID

from app.config import Settings
from app.database import get_connection
from app.logging_config import sanitize_structure, sanitize_text


class AIRepository:
    """Reads and writes indexed_evidence and incident_analyses rows in PostgreSQL."""

    def get_indexed_evidence_map(
        self, settings: Settings, incident_id: UUID
    ) -> dict[UUID, dict[str, Any]]:
        """Return existing indexed_evidence metadata keyed by original evidence_id."""
        with get_connection(settings) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT index_id, evidence_id, incident_id, evidence_type, evidence_source,
                           evidence_collected_at, content_hash, prepared_text, embedding_model,
                           embedding, status, error_message, indexed_at, updated_at
                    FROM indexed_evidence
                    WHERE incident_id = %s;
                    """,
                    (incident_id,),
                )
                rows = cur.fetchall()

        result: dict[UUID, dict[str, Any]] = {}
        for row in rows:
            emb = row[9]
            if isinstance(emb, str):
                emb = json.loads(emb)
            result[row[1]] = {
                "index_id": row[0],
                "evidence_id": row[1],
                "incident_id": row[2],
                "evidence_type": row[3],
                "evidence_source": row[4],
                "evidence_collected_at": row[5],
                "content_hash": row[6],
                "prepared_text": row[7],
                "embedding_model": row[8],
                "embedding": emb,
                "status": row[10],
                "error_message": row[11],
                "indexed_at": row[12],
                "updated_at": row[13],
            }
        return result

    def upsert_indexed_evidence(
        self,
        settings: Settings,
        *,
        index_id: str,
        evidence_id: UUID,
        incident_id: UUID,
        evidence_type: str,
        evidence_source: str,
        evidence_collected_at: datetime,
        content_hash: str,
        prepared_text: str,
        embedding_model: str,
        embedding: list[float] | None,
        status: str,
        error_message: str | None,
        indexed_at: datetime,
    ) -> None:
        """Insert or update an indexed_evidence record deterministically."""
        secrets = settings.get_all_secrets()
        clean_text = sanitize_text(prepared_text, secrets=secrets)
        clean_error = sanitize_text(error_message, secrets=secrets) if error_message else None
        embedding_json = json.dumps(embedding) if embedding is not None else None

        with get_connection(settings) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO indexed_evidence (
                        index_id, evidence_id, incident_id, evidence_type, evidence_source,
                        evidence_collected_at, content_hash, prepared_text, embedding_model,
                        embedding, status, error_message, indexed_at, updated_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                    ON CONFLICT (index_id) DO UPDATE SET
                        content_hash = EXCLUDED.content_hash,
                        prepared_text = EXCLUDED.prepared_text,
                        embedding_model = EXCLUDED.embedding_model,
                        embedding = EXCLUDED.embedding,
                        status = EXCLUDED.status,
                        error_message = EXCLUDED.error_message,
                        indexed_at = EXCLUDED.indexed_at,
                        updated_at = EXCLUDED.updated_at;
                    """,
                    (
                        index_id,
                        evidence_id,
                        incident_id,
                        evidence_type,
                        evidence_source,
                        evidence_collected_at,
                        content_hash,
                        clean_text,
                        embedding_model,
                        embedding_json,
                        status,
                        clean_error,
                        indexed_at,
                        indexed_at,
                    ),
                )
            conn.commit()

    def list_successfully_indexed(
        self, settings: Settings, incident_id: UUID
    ) -> list[dict[str, Any]]:
        """Return indexed_evidence rows with embeddings for an incident."""
        indexed_map = self.get_indexed_evidence_map(settings, incident_id)
        return [
            row
            for row in indexed_map.values()
            if row["status"] == "indexed" and isinstance(row["embedding"], list) and row["embedding"]
        ]

    def save_analysis(
        self,
        settings: Settings,
        *,
        analysis_id: UUID,
        incident_id: UUID,
        provider: str,
        model: str,
        status: str,
        error_category: str | None,
        error_message: str | None,
        referenced_evidence_ids: list[UUID],
        analysis_output: dict[str, Any] | None,
        analyzed_at: datetime,
    ) -> None:
        """Persist a validated analysis or failure audit record in PostgreSQL."""
        secrets = settings.get_all_secrets()
        clean_error = sanitize_text(error_message, secrets=secrets) if error_message else None
        clean_output = (
            sanitize_structure(analysis_output, secrets=secrets)
            if analysis_output is not None
            else None
        )
        refs_json = json.dumps([str(eid) for eid in referenced_evidence_ids])
        output_json = json.dumps(clean_output) if clean_output is not None else None

        with get_connection(settings) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO incident_analyses (
                        id, incident_id, provider, model, status, error_category,
                        error_message, referenced_evidence_ids, analysis_output, analyzed_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s);
                    """,
                    (
                        analysis_id,
                        incident_id,
                        provider,
                        model,
                        status,
                        error_category,
                        clean_error,
                        refs_json,
                        output_json,
                        analyzed_at,
                    ),
                )
            conn.commit()

    def list_analyses_for_incident(
        self, settings: Settings, incident_id: UUID
    ) -> list[dict[str, Any]]:
        """Return persisted analysis audit records for an incident ordered newest first."""
        with get_connection(settings) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, incident_id, provider, model, status, error_category,
                           error_message, referenced_evidence_ids, analysis_output, analyzed_at
                    FROM incident_analyses
                    WHERE incident_id = %s
                    ORDER BY analyzed_at DESC;
                    """,
                    (incident_id,),
                )
                rows = cur.fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            refs = row[7] if isinstance(row[7], list) else json.loads(row[7])
            output = (
                row[8]
                if (row[8] is None or isinstance(row[8], dict))
                else json.loads(row[8])
            )
            results.append(
                {
                    "id": row[0],
                    "incident_id": row[1],
                    "provider": row[2],
                    "model": row[3],
                    "status": row[4],
                    "error_category": row[5],
                    "error_message": row[6],
                    "referenced_evidence_ids": refs,
                    "analysis_output": output,
                    "analyzed_at": row[9],
                }
            )
        return results


_AI_REPOSITORY = AIRepository()


def get_ai_repository() -> AIRepository:
    """Return the shared AIRepository singleton."""
    return _AI_REPOSITORY
