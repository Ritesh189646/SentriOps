"""Incident and evidence persistence repository with graceful DB outage buffering."""

from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import psycopg

from app.config import Settings
from app.database import get_connection
from app.logging_config import get_logger, sanitize_structure
from app.models.incident import EvidenceRecord, IncidentRecord, IncidentSeverity

logger = get_logger("incident_repository")


class IncidentRepository:
    """Stores incidents and evidence in PostgreSQL, buffering locally if DB is down."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buffered_incidents: dict[UUID, IncidentRecord] = {}
        self._buffered_evidence: dict[UUID, list[EvidenceRecord]] = {}
        self._loaded_spool_path: str | None = None

    def _secrets(self, settings: Settings) -> tuple[str, ...]:
        return (settings.postgres_password.get_secret_value(),)

    def _load_spool_if_needed(self, settings: Settings) -> None:
        """Load any un-flushed buffered incidents from disk once per configured spool path."""
        spool_path_str = settings.pending_incidents_file
        if not spool_path_str or self._loaded_spool_path == spool_path_str:
            return
        self._loaded_spool_path = spool_path_str
        spool_path = Path(spool_path_str)
        if not spool_path.exists():
            return
        try:
            raw = json.loads(spool_path.read_text(encoding="utf-8"))
            for inc_data in raw.get("incidents", []):
                inc = IncidentRecord.model_validate(inc_data)
                self._buffered_incidents[inc.id] = inc
            for ev_data in raw.get("evidence", []):
                ev = EvidenceRecord.model_validate(ev_data)
                self._buffered_evidence.setdefault(ev.incident_id, []).append(ev)
        except Exception as exc:
            logger.warning("Could not load pending incident spool (%s)", type(exc).__name__)

    def _save_spool(self, settings: Settings) -> None:
        """Persist buffered incidents and evidence to the configured spool file."""
        spool_path_str = settings.pending_incidents_file
        if not spool_path_str:
            return
        spool_path = Path(spool_path_str)
        try:
            if not self._buffered_incidents and not self._buffered_evidence:
                if spool_path.exists():
                    spool_path.unlink()
                return
            spool_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "incidents": [
                    inc.model_dump(mode="json") for inc in self._buffered_incidents.values()
                ],
                "evidence": [
                    ev.model_dump(mode="json")
                    for ev_list in self._buffered_evidence.values()
                    for ev in ev_list
                ],
            }
            spool_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except OSError as exc:
            logger.warning("Could not write pending incident spool (%s)", type(exc).__name__)

    def buffered_count(self, settings: Settings) -> int:
        """Return number of incidents currently waiting in the local buffer."""
        with self._lock:
            self._load_spool_if_needed(settings)
            return len(self._buffered_incidents)

    def clear_buffer(self) -> None:
        """Clear in-memory buffer (for isolated unit tests)."""
        with self._lock:
            self._buffered_incidents.clear()
            self._buffered_evidence.clear()
            self._loaded_spool_path = None

    @staticmethod
    def _row_to_incident(row: tuple[Any, ...]) -> IncidentRecord:
        return IncidentRecord(
            id=row[0],
            fingerprint=row[1],
            title=row[2],
            description=row[3],
            severity=row[4],
            status=row[5],
            source=row[6],
            first_seen_at=row[7],
            last_seen_at=row[8],
            resolved_at=row[9],
            created_at=row[10],
            updated_at=row[11],
            storage="postgresql",
        )

    @staticmethod
    def _row_to_evidence(row: tuple[Any, ...]) -> EvidenceRecord:
        content = row[4] if isinstance(row[4], dict) else json.loads(row[4])
        return EvidenceRecord(
            id=row[0],
            incident_id=row[1],
            evidence_type=row[2],
            source=row[3],
            content=content,
            collected_at=row[5],
        )

    def flush_buffer_to_postgres(self, settings: Settings) -> int:
        """Flush buffered outage incidents and evidence into PostgreSQL when reachable."""
        with self._lock:
            self._load_spool_if_needed(settings)
            if not self._buffered_incidents:
                return 0
            incidents_snapshot = list(self._buffered_incidents.values())
            evidence_snapshot = {
                inc_id: list(items) for inc_id, items in self._buffered_evidence.items()
            }

        flushed = 0
        id_remap: dict[UUID, UUID] = {}
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    for inc in incidents_snapshot:
                        if inc.status == "open":
                            cur.execute(
                                """
                                SELECT id FROM incidents
                                WHERE fingerprint = %s AND status = 'open'
                                LIMIT 1;
                                """,
                                (inc.fingerprint,),
                            )
                            existing = cur.fetchone()
                            if existing:
                                existing_id = existing[0]
                                id_remap[inc.id] = existing_id
                                cur.execute(
                                    """
                                    UPDATE incidents
                                    SET last_seen_at = GREATEST(last_seen_at, %s),
                                        updated_at = NOW()
                                    WHERE id = %s;
                                    """,
                                    (inc.last_seen_at, existing_id),
                                )
                                flushed += 1
                                continue

                        cur.execute(
                            """
                            INSERT INTO incidents (
                                id, fingerprint, title, description, severity, status,
                                source, first_seen_at, last_seen_at, resolved_at,
                                created_at, updated_at
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT (id) DO NOTHING;
                            """,
                            (
                                inc.id,
                                inc.fingerprint,
                                inc.title,
                                inc.description,
                                inc.severity,
                                inc.status,
                                inc.source,
                                inc.first_seen_at,
                                inc.last_seen_at,
                                inc.resolved_at,
                                inc.created_at,
                                inc.updated_at,
                            ),
                        )
                        flushed += 1

                    for inc_id, ev_list in evidence_snapshot.items():
                        target_inc_id = id_remap.get(inc_id, inc_id)
                        for ev in ev_list:
                            clean_content = sanitize_structure(
                                ev.content, secrets=self._secrets(settings)
                            )
                            cur.execute(
                                """
                                INSERT INTO evidence (
                                    id, incident_id, evidence_type, source, content, collected_at
                                )
                                VALUES (%s, %s, %s, %s, %s::jsonb, %s)
                                ON CONFLICT (id) DO NOTHING;
                                """,
                                (
                                    ev.id,
                                    target_inc_id,
                                    ev.evidence_type,
                                    ev.source,
                                    json.dumps(clean_content),
                                    ev.collected_at,
                                ),
                            )
                conn.commit()
        except psycopg.Error:
            return 0

        with self._lock:
            for inc in incidents_snapshot:
                self._buffered_incidents.pop(inc.id, None)
                self._buffered_evidence.pop(inc.id, None)
            self._save_spool(settings)

        logger.info("Flushed %d buffered incident(s) to PostgreSQL", flushed)
        return flushed

    def upsert_active_incident(
        self,
        settings: Settings,
        *,
        fingerprint: str,
        title: str,
        description: str,
        severity: IncidentSeverity,
        source: str,
        observed_at: datetime,
    ) -> tuple[IncidentRecord, bool]:
        """Create an open incident or update last_seen_at if an open one already exists."""
        self.flush_buffer_to_postgres(settings)
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id, fingerprint, title, description, severity, status, source,
                               first_seen_at, last_seen_at, resolved_at, created_at, updated_at
                        FROM incidents
                        WHERE fingerprint = %s AND status = 'open'
                        LIMIT 1;
                        """,
                        (fingerprint,),
                    )
                    existing = cur.fetchone()
                    if existing:
                        cur.execute(
                            """
                            UPDATE incidents
                            SET last_seen_at = %s,
                                updated_at = %s
                            WHERE id = %s
                            RETURNING id, fingerprint, title, description, severity, status, source,
                                      first_seen_at, last_seen_at, resolved_at, created_at, updated_at;
                            """,
                            (observed_at, observed_at, existing[0]),
                        )
                        updated = cur.fetchone()
                        conn.commit()
                        return self._row_to_incident(updated), False

                    new_id = uuid4()
                    cur.execute(
                        """
                        INSERT INTO incidents (
                            id, fingerprint, title, description, severity, status,
                            source, first_seen_at, last_seen_at, resolved_at,
                            created_at, updated_at
                        )
                        VALUES (%s, %s, %s, %s, %s, 'open', %s, %s, %s, NULL, %s, %s)
                        RETURNING id, fingerprint, title, description, severity, status, source,
                                  first_seen_at, last_seen_at, resolved_at, created_at, updated_at;
                        """,
                        (
                            new_id,
                            fingerprint,
                            title,
                            description,
                            severity,
                            source,
                            observed_at,
                            observed_at,
                            observed_at,
                            observed_at,
                        ),
                    )
                    created_row = cur.fetchone()
                    conn.commit()
                    return self._row_to_incident(created_row), True
        except psycopg.Error as exc:
            logger.warning(
                "PostgreSQL unavailable during incident persistence (%s); buffering locally",
                type(exc).__name__,
            )
            with self._lock:
                self._load_spool_if_needed(settings)
                for inc_id, inc in self._buffered_incidents.items():
                    if inc.fingerprint == fingerprint and inc.status == "open":
                        updated_inc = inc.model_copy(
                            update={"last_seen_at": observed_at, "updated_at": observed_at}
                        )
                        self._buffered_incidents[inc_id] = updated_inc
                        self._save_spool(settings)
                        return updated_inc, False

                new_inc = IncidentRecord(
                    id=uuid4(),
                    fingerprint=fingerprint,
                    title=title,
                    description=description,
                    severity=severity,
                    status="open",
                    source=source,
                    first_seen_at=observed_at,
                    last_seen_at=observed_at,
                    resolved_at=None,
                    created_at=observed_at,
                    updated_at=observed_at,
                    storage="local_buffer",
                )
                self._buffered_incidents[new_inc.id] = new_inc
                self._save_spool(settings)
                return new_inc, True

    def add_evidence(self, settings: Settings, evidence_items: list[EvidenceRecord]) -> int:
        """Persist evidence items (sanitized) to PostgreSQL or local outage buffer."""
        if not evidence_items:
            return 0

        secrets = self._secrets(settings)
        sanitized_items = [
            ev.model_copy(update={"content": sanitize_structure(ev.content, secrets=secrets)})
            for ev in evidence_items
        ]

        with self._lock:
            self._load_spool_if_needed(settings)
            buffered_ids = set(self._buffered_incidents.keys())

        # If parent incident is still in local buffer, store evidence alongside it.
        if any(ev.incident_id in buffered_ids for ev in sanitized_items):
            with self._lock:
                for ev in sanitized_items:
                    self._buffered_evidence.setdefault(ev.incident_id, []).append(ev)
                self._save_spool(settings)
            return len(sanitized_items)

        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    for ev in sanitized_items:
                        cur.execute(
                            """
                            INSERT INTO evidence (
                                id, incident_id, evidence_type, source, content, collected_at
                            )
                            VALUES (%s, %s, %s, %s, %s::jsonb, %s)
                            ON CONFLICT (id) DO NOTHING;
                            """,
                            (
                                ev.id,
                                ev.incident_id,
                                ev.evidence_type,
                                ev.source,
                                json.dumps(ev.content),
                                ev.collected_at,
                            ),
                        )
                conn.commit()
            return len(sanitized_items)
        except psycopg.Error as exc:
            logger.warning(
                "PostgreSQL unavailable while saving evidence (%s); buffering locally",
                type(exc).__name__,
            )
            with self._lock:
                for ev in sanitized_items:
                    self._buffered_evidence.setdefault(ev.incident_id, []).append(ev)
                self._save_spool(settings)
            return len(sanitized_items)

    def resolve_open_incident(
        self,
        settings: Settings,
        *,
        fingerprint: str,
        resolved_at: datetime,
    ) -> IncidentRecord | None:
        """Mark an open incident with the given fingerprint as resolved."""
        self.flush_buffer_to_postgres(settings)
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE incidents
                        SET status = 'resolved',
                            resolved_at = %s,
                            updated_at = %s
                        WHERE fingerprint = %s AND status = 'open'
                        RETURNING id, fingerprint, title, description, severity, status, source,
                                  first_seen_at, last_seen_at, resolved_at, created_at, updated_at;
                        """,
                        (resolved_at, resolved_at, fingerprint),
                    )
                    row = cur.fetchone()
                    conn.commit()
                    return self._row_to_incident(row) if row else None
        except psycopg.Error:
            with self._lock:
                self._load_spool_if_needed(settings)
                for inc_id, inc in self._buffered_incidents.items():
                    if inc.fingerprint == fingerprint and inc.status == "open":
                        resolved_inc = inc.model_copy(
                            update={
                                "status": "resolved",
                                "resolved_at": resolved_at,
                                "updated_at": resolved_at,
                            }
                        )
                        self._buffered_incidents[inc_id] = resolved_inc
                        self._save_spool(settings)
                        return resolved_inc
            return None

    def resolve_incident_by_id(
        self,
        settings: Settings,
        *,
        incident_id: UUID,
        resolved_at: datetime,
    ) -> IncidentRecord | None:
        """Mark a specific open incident by ID as resolved after verified recovery."""
        self.flush_buffer_to_postgres(settings)
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE incidents
                        SET status = 'resolved',
                            resolved_at = %s,
                            updated_at = %s
                        WHERE id = %s AND status = 'open'
                        RETURNING id, fingerprint, title, description, severity, status, source,
                                  first_seen_at, last_seen_at, resolved_at, created_at, updated_at;
                        """,
                        (resolved_at, resolved_at, incident_id),
                    )
                    row = cur.fetchone()
                    conn.commit()
                    return self._row_to_incident(row) if row else None
        except psycopg.Error:
            with self._lock:
                self._load_spool_if_needed(settings)
                inc = self._buffered_incidents.get(incident_id)
                if inc is not None and inc.status == "open":
                    resolved_inc = inc.model_copy(
                        update={
                            "status": "resolved",
                            "resolved_at": resolved_at,
                            "updated_at": resolved_at,
                        }
                    )
                    self._buffered_incidents[incident_id] = resolved_inc
                    self._save_spool(settings)
                    return resolved_inc
            return None

    def list_incidents(
        self,
        settings: Settings,
        *,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[IncidentRecord], str]:
        """List incidents from PostgreSQL, or from the local buffer if DB is unavailable."""
        self.flush_buffer_to_postgres(settings)
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    if status:
                        cur.execute(
                            """
                            SELECT id, fingerprint, title, description, severity, status, source,
                                   first_seen_at, last_seen_at, resolved_at, created_at, updated_at
                            FROM incidents
                            WHERE status = %s
                            ORDER BY last_seen_at DESC
                            LIMIT %s OFFSET %s;
                            """,
                            (status, limit, offset),
                        )
                    else:
                        cur.execute(
                            """
                            SELECT id, fingerprint, title, description, severity, status, source,
                                   first_seen_at, last_seen_at, resolved_at, created_at, updated_at
                            FROM incidents
                            ORDER BY last_seen_at DESC
                            LIMIT %s OFFSET %s;
                            """,
                            (limit, offset),
                        )
                    rows = cur.fetchall()
            return [self._row_to_incident(row) for row in rows], "postgresql"
        except psycopg.Error:
            with self._lock:
                self._load_spool_if_needed(settings)
                items = list(self._buffered_incidents.values())
            if status:
                items = [inc for inc in items if inc.status == status]
            items.sort(key=lambda inc: inc.last_seen_at, reverse=True)
            return items[offset : offset + limit], "local_buffer"

    def get_incident(self, settings: Settings, incident_id: UUID) -> IncidentRecord | None:
        """Fetch a single incident by UUID from PostgreSQL or local buffer."""
        self.flush_buffer_to_postgres(settings)
        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id, fingerprint, title, description, severity, status, source,
                               first_seen_at, last_seen_at, resolved_at, created_at, updated_at
                        FROM incidents
                        WHERE id = %s;
                        """,
                        (incident_id,),
                    )
                    row = cur.fetchone()
            if row:
                return self._row_to_incident(row)
        except psycopg.Error:
            pass

        with self._lock:
            self._load_spool_if_needed(settings)
            return self._buffered_incidents.get(incident_id)

    def list_evidence(
        self, settings: Settings, incident_id: UUID
    ) -> list[EvidenceRecord] | None:
        """Fetch all evidence records for an incident, or None if the incident does not exist."""
        incident = self.get_incident(settings, incident_id)
        if incident is None:
            return None

        if incident.storage == "local_buffer":
            with self._lock:
                self._load_spool_if_needed(settings)
                return list(self._buffered_evidence.get(incident_id, []))

        try:
            with get_connection(settings) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id, incident_id, evidence_type, source, content, collected_at
                        FROM evidence
                        WHERE incident_id = %s
                        ORDER BY collected_at ASC;
                        """,
                        (incident_id,),
                    )
                    rows = cur.fetchall()
            return [self._row_to_evidence(row) for row in rows]
        except psycopg.Error:
            with self._lock:
                self._load_spool_if_needed(settings)
                return list(self._buffered_evidence.get(incident_id, []))


_REPOSITORY = IncidentRepository()


def get_incident_repository() -> IncidentRepository:
    """Return the shared IncidentRepository singleton."""
    return _REPOSITORY
