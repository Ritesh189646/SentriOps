"""PostgreSQL repository for the hash-linked audit ledger."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from app.config import Settings
from app.database import get_connection
from app.logging_config import sanitize_structure, sanitize_text
from app.models.safety import AuditEventRecord

GENESIS_HASH = "0" * 64
_AUDIT_CHAIN_LOCK_KEY = 6060601


def compute_audit_event_hash(
    *,
    event_id: UUID,
    event_type: str,
    incident_id: UUID | None,
    investigation_id: UUID | None,
    actor: str,
    timestamp: datetime,
    action_summary: str,
    decision: str,
    relevant_references: dict[str, Any],
    previous_hash: str,
) -> str:
    """Compute deterministic SHA-256 hash over canonical event fields + previous_hash."""
    canonical = json.dumps(
        {
            "event_id": str(event_id),
            "event_type": event_type,
            "incident_id": str(incident_id) if incident_id else None,
            "investigation_id": str(investigation_id) if investigation_id else None,
            "actor": actor,
            "timestamp": timestamp.astimezone(timezone.utc).isoformat(),
            "action_summary": action_summary,
            "decision": decision,
            "relevant_references": relevant_references,
            "previous_hash": previous_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditRepository:
    """Appends and reads hash-chained records in PostgreSQL audit_ledger."""

    def append_event(
        self,
        settings: Settings,
        *,
        event_id: UUID,
        event_type: str,
        incident_id: UUID | None,
        investigation_id: UUID | None,
        actor: str,
        timestamp: datetime,
        action_summary: str,
        decision: str,
        relevant_references: dict[str, Any],
    ) -> AuditEventRecord:
        """Append a sanitized event linked to the previous record's hash inside a transaction."""
        secrets = settings.get_all_secrets()
        utc_ts = timestamp.astimezone(timezone.utc)
        clean_summary = sanitize_text(action_summary, secrets=secrets)
        clean_actor = sanitize_text(actor, secrets=secrets)
        clean_decision = sanitize_text(decision, secrets=secrets)
        clean_refs = json.loads(
            json.dumps(
                sanitize_structure(relevant_references, secrets=secrets),
                default=str,
                sort_keys=True,
                ensure_ascii=True,
            )
        )

        with get_connection(settings) as conn:
            with conn.cursor() as cur:
                # Serialize hash-chain appends across connections to prevent chain forks.
                cur.execute("SELECT pg_advisory_xact_lock(%s);", (_AUDIT_CHAIN_LOCK_KEY,))
                cur.execute(
                    "SELECT current_hash FROM audit_ledger ORDER BY sequence_id DESC LIMIT 1;"
                )
                prev_row = cur.fetchone()
                previous_hash = prev_row[0] if prev_row else GENESIS_HASH

                current_hash = compute_audit_event_hash(
                    event_id=event_id,
                    event_type=event_type,
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    actor=clean_actor,
                    timestamp=utc_ts,
                    action_summary=clean_summary,
                    decision=clean_decision,
                    relevant_references=clean_refs,
                    previous_hash=previous_hash,
                )

                cur.execute(
                    """
                    INSERT INTO audit_ledger (
                        event_id, event_type, incident_id, investigation_id, actor,
                        timestamp, action_summary, decision, relevant_references,
                        previous_hash, current_hash
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                    RETURNING sequence_id;
                    """,
                    (
                        event_id,
                        event_type,
                        incident_id,
                        investigation_id,
                        clean_actor,
                        utc_ts,
                        clean_summary,
                        clean_decision,
                        json.dumps(clean_refs, sort_keys=True, ensure_ascii=True),
                        previous_hash,
                        current_hash,
                    ),
                )
                seq_row = cur.fetchone()
            conn.commit()

        return AuditEventRecord(
            sequence_id=seq_row[0],
            event_id=event_id,
            event_type=event_type,
            incident_id=incident_id,
            investigation_id=investigation_id,
            actor=clean_actor,
            timestamp=utc_ts,
            action_summary=clean_summary,
            decision=clean_decision,
            relevant_references=clean_refs,
            previous_hash=previous_hash,
            current_hash=current_hash,
        )

    @staticmethod
    def _row_to_event(row: tuple[Any, ...]) -> AuditEventRecord:
        refs = row[8] if isinstance(row[8], dict) else json.loads(row[8])
        return AuditEventRecord(
            sequence_id=row[0],
            event_id=row[1],
            event_type=row[2],
            incident_id=row[3],
            investigation_id=row[4],
            actor=row[5],
            timestamp=row[6],
            action_summary=row[7],
            decision=row[8 if False else 9],  # explicit index clarity below
            relevant_references=refs,
            previous_hash=row[10],
            current_hash=row[11],
        )

    def list_events(
        self,
        settings: Settings,
        *,
        incident_id: UUID | None = None,
        event_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
        ascending: bool = False,
    ) -> list[AuditEventRecord]:
        """Query audit events with optional incident_id / event_type filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if incident_id is not None:
            clauses.append("incident_id = %s")
            params.append(incident_id)
        if event_type is not None:
            clauses.append("event_type = %s")
            params.append(event_type)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_sql = "ASC" if ascending else "DESC"
        params.extend([limit, offset])

        with get_connection(settings) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT sequence_id, event_id, event_type, incident_id, investigation_id,
                           actor, timestamp, action_summary, relevant_references, decision,
                           previous_hash, current_hash
                    FROM audit_ledger
                    {where_sql}
                    ORDER BY sequence_id {order_sql}
                    LIMIT %s OFFSET %s;
                    """,
                    tuple(params),
                )
                rows = cur.fetchall()

        results: list[AuditEventRecord] = []
        for row in rows:
            refs = row[8] if isinstance(row[8], dict) else json.loads(row[8])
            results.append(
                AuditEventRecord(
                    sequence_id=row[0],
                    event_id=row[1],
                    event_type=row[2],
                    incident_id=row[3],
                    investigation_id=row[4],
                    actor=row[5],
                    timestamp=row[6],
                    action_summary=row[7],
                    relevant_references=refs,
                    decision=row[9],
                    previous_hash=row[10],
                    current_hash=row[11],
                )
            )
        return results

    def list_all_for_verification(self, settings: Settings) -> list[AuditEventRecord]:
        """Return every audit event in sequence_id ASC order for chain verification."""
        with get_connection(settings) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT sequence_id, event_id, event_type, incident_id, investigation_id,
                           actor, timestamp, action_summary, relevant_references, decision,
                           previous_hash, current_hash
                    FROM audit_ledger
                    ORDER BY sequence_id ASC;
                    """
                )
                rows = cur.fetchall()

        events: list[AuditEventRecord] = []
        for row in rows:
            refs = row[8] if isinstance(row[8], dict) else json.loads(row[8])
            events.append(
                AuditEventRecord(
                    sequence_id=row[0],
                    event_id=row[1],
                    event_type=row[2],
                    incident_id=row[3],
                    investigation_id=row[4],
                    actor=row[5],
                    timestamp=row[6],
                    action_summary=row[7],
                    relevant_references=refs,
                    decision=row[9],
                    previous_hash=row[10],
                    current_hash=row[11],
                )
            )
        return events


_AUDIT_REPOSITORY = AuditRepository()


def get_audit_repository() -> AuditRepository:
    """Return the shared AuditRepository singleton."""
    return _AUDIT_REPOSITORY
