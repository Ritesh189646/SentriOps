"""Evidence preparation, deterministic SIE indexing, and semantic retrieval."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from uuid import UUID

import numpy as np

from app.config import Settings
from app.logging_config import get_logger, sanitize_structure, sanitize_text
from app.models.ai import (
    IndexedEvidenceItemStatus,
    IndexIncidentResponse,
    RetrievedEvidenceItem,
)
from app.models.incident import EvidenceRecord, IncidentRecord
from app.repositories.ai_repository import AIRepository, get_ai_repository
from app.repositories.incident_repository import IncidentRepository, get_incident_repository
from app.services.sie_service import (
    SIEError,
    SIEService,
    SIEUnconfiguredError,
    get_sie_service,
)

logger = get_logger("evidence_indexing")


class IncidentNotFoundError(LookupError):
    """Raised when the requested incident ID does not exist."""


def deterministic_index_id(evidence_id: UUID) -> str:
    """Return a deterministic identifier for an indexed evidence record."""
    return f"idx-{evidence_id}"


def prepare_evidence_text(ev: EvidenceRecord, secrets: tuple[str, ...]) -> tuple[str, str]:
    """Sanitize evidence content and produce deterministic embedding text + SHA-256 hash."""
    clean_content = sanitize_structure(ev.content, secrets=secrets)
    canonical_content = json.dumps(clean_content, sort_keys=True, ensure_ascii=True)
    prepared_text = sanitize_text(
        (
            f"evidence_id={ev.id} incident_id={ev.incident_id} "
            f"type={ev.evidence_type} source={ev.source} "
            f"collected_at={ev.collected_at.isoformat()} "
            f"content={canonical_content}"
        ),
        secrets=secrets,
    )
    content_hash = hashlib.sha256(prepared_text.encode("utf-8")).hexdigest()
    return prepared_text, content_hash


def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    a = np.asarray(vec_a, dtype=np.float32)
    b = np.asarray(vec_b, dtype=np.float32)
    if a.shape != b.shape or a.size == 0:
        return 0.0
    denom = float(np.linalg.norm(a) * np.linalg.norm(b))
    if denom == 0.0:
        return 0.0
    return float(np.dot(a, b) / denom)


class EvidenceIndexingService:
    """Prepares Phase 2 evidence, indexes via SIE without duplicates, and retrieves matches."""

    def __init__(
        self,
        *,
        incident_repository: IncidentRepository | None = None,
        ai_repository: AIRepository | None = None,
        sie_service: SIEService | None = None,
    ) -> None:
        self._incident_repo = (
            incident_repository if incident_repository is not None else get_incident_repository()
        )
        self._ai_repo = ai_repository if ai_repository is not None else get_ai_repository()
        self._sie = sie_service if sie_service is not None else get_sie_service()

    def index_incident_evidence(
        self, settings: Settings, incident_id: UUID
    ) -> IndexIncidentResponse:
        """Prepare and index all Phase 2 evidence for an incident using SIE."""
        incident = self._incident_repo.get_incident(settings, incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"Incident {incident_id} not found")

        evidence_items = self._incident_repo.list_evidence(settings, incident_id) or []
        if not evidence_items:
            return IndexIncidentResponse(
                incident_id=incident_id,
                sie_status="skipped",
                embedding_model=settings.sie_embedding_model,
                total_evidence=0,
                indexed_count=0,
                skipped_unchanged_count=0,
                failed_count=0,
                items=[],
            )

        secrets = settings.get_all_secrets()
        existing_map = self._ai_repo.get_indexed_evidence_map(settings, incident_id)

        prepared_by_id: dict[UUID, tuple[EvidenceRecord, str, str, str]] = {}
        to_encode: list[tuple[str, str]] = []
        item_statuses: list[IndexedEvidenceItemStatus] = []
        skipped_count = 0

        for ev in evidence_items:
            index_id = deterministic_index_id(ev.id)
            prepared_text, content_hash = prepare_evidence_text(ev, secrets=secrets)
            existing = existing_map.get(ev.id)

            if (
                existing is not None
                and existing["status"] == "indexed"
                and existing["content_hash"] == content_hash
                and existing["embedding_model"] == settings.sie_embedding_model
                and existing.get("embedding")
            ):
                skipped_count += 1
                item_statuses.append(
                    IndexedEvidenceItemStatus(
                        index_id=index_id,
                        evidence_id=ev.id,
                        evidence_type=ev.evidence_type,
                        evidence_source=ev.source,
                        evidence_collected_at=ev.collected_at,
                        status="skipped_unchanged",
                    )
                )
            else:
                prepared_by_id[ev.id] = (ev, index_id, prepared_text, content_hash)
                to_encode.append((index_id, prepared_text))

        if not to_encode:
            return IndexIncidentResponse(
                incident_id=incident_id,
                sie_status="skipped",
                embedding_model=settings.sie_embedding_model,
                total_evidence=len(evidence_items),
                indexed_count=0,
                skipped_unchanged_count=skipped_count,
                failed_count=0,
                items=item_statuses,
            )

        now = datetime.now(timezone.utc)
        indexed_count = 0
        failed_count = 0
        sie_status = "available"

        try:
            vectors = self._sie.encode_items(settings, to_encode, is_query=False)
            for ev, index_id, prepared_text, content_hash in prepared_by_id.values():
                vec = vectors.get(index_id)
                if not vec:
                    failed_count += 1
                    err = "Missing embedding vector in SIE response"
                    self._ai_repo.upsert_indexed_evidence(
                        settings,
                        index_id=index_id,
                        evidence_id=ev.id,
                        incident_id=incident_id,
                        evidence_type=ev.evidence_type,
                        evidence_source=ev.source,
                        evidence_collected_at=ev.collected_at,
                        content_hash=content_hash,
                        prepared_text=prepared_text,
                        embedding_model=settings.sie_embedding_model,
                        embedding=None,
                        status="failed",
                        error_message=err,
                        indexed_at=now,
                    )
                    item_statuses.append(
                        IndexedEvidenceItemStatus(
                            index_id=index_id,
                            evidence_id=ev.id,
                            evidence_type=ev.evidence_type,
                            evidence_source=ev.source,
                            evidence_collected_at=ev.collected_at,
                            status="failed",
                            error_message=err,
                        )
                    )
                    continue

                self._ai_repo.upsert_indexed_evidence(
                    settings,
                    index_id=index_id,
                    evidence_id=ev.id,
                    incident_id=incident_id,
                    evidence_type=ev.evidence_type,
                    evidence_source=ev.source,
                    evidence_collected_at=ev.collected_at,
                    content_hash=content_hash,
                    prepared_text=prepared_text,
                    embedding_model=settings.sie_embedding_model,
                    embedding=vec,
                    status="indexed",
                    error_message=None,
                    indexed_at=now,
                )
                indexed_count += 1
                item_statuses.append(
                    IndexedEvidenceItemStatus(
                        index_id=index_id,
                        evidence_id=ev.id,
                        evidence_type=ev.evidence_type,
                        evidence_source=ev.source,
                        evidence_collected_at=ev.collected_at,
                        status="indexed",
                    )
                )
        except SIEError as exc:
            sie_status = "unconfigured" if isinstance(exc, SIEUnconfiguredError) else "unavailable"
            safe_err = sanitize_text(str(exc), secrets=secrets)
            logger.warning("SIE indexing failed for incident %s: %s", incident_id, safe_err)
            for ev, index_id, prepared_text, content_hash in prepared_by_id.values():
                self._ai_repo.upsert_indexed_evidence(
                    settings,
                    index_id=index_id,
                    evidence_id=ev.id,
                    incident_id=incident_id,
                    evidence_type=ev.evidence_type,
                    evidence_source=ev.source,
                    evidence_collected_at=ev.collected_at,
                    content_hash=content_hash,
                    prepared_text=prepared_text,
                    embedding_model=settings.sie_embedding_model,
                    embedding=None,
                    status="failed",
                    error_message=safe_err,
                    indexed_at=now,
                )
                failed_count += 1
                item_statuses.append(
                    IndexedEvidenceItemStatus(
                        index_id=index_id,
                        evidence_id=ev.id,
                        evidence_type=ev.evidence_type,
                        evidence_source=ev.source,
                        evidence_collected_at=ev.collected_at,
                        status="failed",
                        error_message=safe_err,
                    )
                )

        return IndexIncidentResponse(
            incident_id=incident_id,
            sie_status=sie_status,
            embedding_model=settings.sie_embedding_model,
            total_evidence=len(evidence_items),
            indexed_count=indexed_count,
            skipped_unchanged_count=skipped_count,
            failed_count=failed_count,
            items=item_statuses,
        )

    def retrieve_relevant_evidence(
        self,
        settings: Settings,
        *,
        incident: IncidentRecord,
        query_text: str,
    ) -> tuple[list[RetrievedEvidenceItem], str, str | None]:
        """Retrieve semantically relevant indexed evidence for an incident via SIE."""
        if not self._sie.is_configured(settings):
            return [], "unconfigured", "SIE_BASE_URL is not configured"

        # Ensure any unindexed Phase 2 evidence is indexed first if possible.
        indexed_rows = self._ai_repo.list_successfully_indexed(settings, incident.id)
        if not indexed_rows:
            index_res = self.index_incident_evidence(settings, incident.id)
            if index_res.sie_status in ("unavailable", "unconfigured"):
                return [], index_res.sie_status, "SIE unavailable during evidence indexing"
            indexed_rows = self._ai_repo.list_successfully_indexed(settings, incident.id)

        if not indexed_rows:
            return [], "skipped", "No indexed evidence vectors available for this incident"

        secrets = settings.get_all_secrets()
        try:
            query_vecs = self._sie.encode_items(
                settings, [("query", query_text)], is_query=True
            )
            query_vec = query_vecs["query"]
        except SIEError as exc:
            status = "unconfigured" if isinstance(exc, SIEUnconfiguredError) else "unavailable"
            return [], status, sanitize_text(str(exc), secrets=secrets)

        scored: list[tuple[float, dict]] = []
        for row in indexed_rows:
            sim = _cosine_similarity(query_vec, row["embedding"])
            scored.append((sim, row))
        scored.sort(key=lambda pair: pair[0], reverse=True)

        candidate_limit = max(settings.sie_top_k * 2, settings.sie_top_k)
        top_candidates = scored[:candidate_limit]

        rerank_scores: dict[str, float] = {}
        detail_note: str | None = None
        if settings.sie_rerank_model and top_candidates:
            try:
                rerank_scores = self._sie.rerank_items(
                    settings,
                    query_text,
                    [(row["index_id"], row["prepared_text"]) for _, row in top_candidates],
                )
            except SIEError as exc:
                detail_note = sanitize_text(
                    f"Reranking skipped ({exc}); using embedding similarity",
                    secrets=secrets,
                )
                logger.warning("SIE rerank fallback for incident %s: %s", incident.id, detail_note)

        results: list[RetrievedEvidenceItem] = []
        for sim, row in top_candidates:
            r_score = rerank_scores.get(row["index_id"])
            results.append(
                RetrievedEvidenceItem(
                    index_id=row["index_id"],
                    evidence_id=row["evidence_id"],
                    incident_id=row["incident_id"],
                    evidence_type=row["evidence_type"],
                    evidence_source=row["evidence_source"],
                    evidence_collected_at=row["evidence_collected_at"],
                    prepared_text=row["prepared_text"],
                    similarity_score=sim,
                    rerank_score=r_score,
                )
            )

        if rerank_scores:
            results.sort(
                key=lambda item: (
                    item.rerank_score if item.rerank_score is not None else float("-inf"),
                    item.similarity_score,
                ),
                reverse=True,
            )

        return results[: settings.sie_top_k], "available", detail_note


_INDEXING_SERVICE = EvidenceIndexingService()


def get_evidence_indexing_service() -> EvidenceIndexingService:
    """Return the shared EvidenceIndexingService singleton."""
    return _INDEXING_SERVICE
