"""Tests for Phase 3 SIE integration, evidence indexing, Gemini analysis, and AI endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from google.genai import errors as genai_errors
from pydantic import ValidationError

from app.config import Settings, get_settings
from app.main import app
from app.models.ai import GeminiAnalysisPayload, ObservedFact
from app.models.incident import EvidenceRecord, IncidentRecord
from app.repositories.incident_repository import IncidentRepository, get_incident_repository
from app.services.analysis_service import (
    ANALYSIS_SYSTEM_INSTRUCTION,
    IncidentAnalysisService,
    _build_analysis_prompt,
    get_analysis_service,
)
from app.services.evidence_indexing_service import (
    EvidenceIndexingService,
    deterministic_index_id,
    get_evidence_indexing_service,
)
from app.services.gemini_service import (
    GeminiInvalidResponseError,
    GeminiMissingAPIKeyError,
    GeminiService,
    GeminiUnavailableError,
    get_gemini_service,
)
from app.services.sie_service import SIEService, SIEUnavailableError, get_sie_service


class _InMemoryAIRepository:
    """Isolated in-memory substitute for PostgreSQL indexed_evidence and incident_analyses."""

    def __init__(self) -> None:
        self.indexed: dict[UUID, dict[str, Any]] = {}
        self.analyses: list[dict[str, Any]] = []

    def get_indexed_evidence_map(
        self, _settings: Settings, incident_id: UUID
    ) -> dict[UUID, dict[str, Any]]:
        return {
            ev_id: row
            for ev_id, row in self.indexed.items()
            if row["incident_id"] == incident_id
        }

    def upsert_indexed_evidence(
        self,
        _settings: Settings,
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
        self.indexed[evidence_id] = {
            "index_id": index_id,
            "evidence_id": evidence_id,
            "incident_id": incident_id,
            "evidence_type": evidence_type,
            "evidence_source": evidence_source,
            "evidence_collected_at": evidence_collected_at,
            "content_hash": content_hash,
            "prepared_text": prepared_text,
            "embedding_model": embedding_model,
            "embedding": embedding,
            "status": status,
            "error_message": error_message,
            "indexed_at": indexed_at,
            "updated_at": indexed_at,
        }

    def list_successfully_indexed(
        self, settings: Settings, incident_id: UUID
    ) -> list[dict[str, Any]]:
        return [
            row
            for row in self.get_indexed_evidence_map(settings, incident_id).values()
            if row["status"] == "indexed" and row.get("embedding")
        ]

    def save_analysis(
        self,
        _settings: Settings,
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
        self.analyses.append(
            {
                "id": analysis_id,
                "incident_id": incident_id,
                "provider": provider,
                "model": model,
                "status": status,
                "error_category": error_category,
                "error_message": error_message,
                "referenced_evidence_ids": [str(eid) for eid in referenced_evidence_ids],
                "analysis_output": analysis_output,
                "analyzed_at": analyzed_at,
            }
        )


def _seed_incident_and_evidence(
    settings: Settings,
    *,
    with_evidence: bool = True,
    secret_in_log: str | None = None,
) -> tuple[IncidentRepository, IncidentRecord, list[EvidenceRecord]]:
    repo = IncidentRepository()
    now = datetime.now(timezone.utc)
    incident, _ = repo.upsert_active_incident(
        settings,
        fingerprint="postgres:connectivity_unavailable",
        title="PostgreSQL database is unavailable",
        description="PostgreSQL connectivity check failed for postgres:5432/sentri_ops.",
        severity="critical",
        source="database_probe",
        observed_at=now,
    )
    if not with_evidence:
        return repo, incident, []

    log_line = "2026-12-02 21:00:00 ERROR api Database connection refused"
    if secret_in_log:
        log_line += f" password={secret_in_log}"

    ev1 = EvidenceRecord(
        id=uuid4(),
        incident_id=incident.id,
        evidence_type="detection_summary",
        source="incident_detector",
        content={
            "incident_type": "postgres_unavailable",
            "severity": "critical",
            "error_messages": ["Database connection refused (OperationalError)"],
        },
        collected_at=now,
    )
    ev2 = EvidenceRecord(
        id=uuid4(),
        incident_id=incident.id,
        evidence_type="application_logs",
        source="log_collector",
        content={
            "available": True,
            "recent_logs": [log_line],
        },
        collected_at=now,
    )
    repo.add_evidence(settings, [ev1, ev2])
    stored_ev = repo.list_evidence(settings, incident.id) or []
    return repo, incident, stored_ev


# ---------------------------------------------------------------------------
# 1. SIE Configuration, Timeout, and Unavailable Handling
# ---------------------------------------------------------------------------


def test_sie_configuration_validation(test_settings: Settings) -> None:
    """SIE_BASE_URL must validate URL scheme and treat blank strings as None."""
    blank_settings = test_settings.model_copy(
        update={"sie_base_url": None, "sie_api_key": None}
    )
    assert SIEService.is_configured(blank_settings) is False

    # Direct instantiation with blank string converts to None
    constructed = Settings(
        postgres_host="localhost",
        postgres_db="db",
        postgres_user="usr",
        postgres_password="pw",
        sie_base_url="   ",
        gemini_api_key="",
        _env_file=None,
    )
    assert constructed.sie_base_url is None
    assert constructed.gemini_api_key is None

    with pytest.raises(ValidationError):
        Settings(
            postgres_host="localhost",
            postgres_db="db",
            postgres_user="usr",
            postgres_password="pw",
            sie_base_url="ftp://localhost:8080",
            _env_file=None,
        )


def test_sie_unavailable_and_timeout_handling(test_settings: Settings) -> None:
    """SIEService must cleanly report unavailable/timeout without crashing."""
    configured = test_settings.model_copy(update={"sie_base_url": "http://localhost:8080"})

    # Probe timeout
    timeout_sie = SIEService(
        http_get=lambda *_args, **_kwargs: (_ for _ in ()).throw(httpx.ReadTimeout("timed out"))
    )
    status_timeout = timeout_sie.check_status(configured)
    assert status_timeout.configured is True
    assert status_timeout.status == "unavailable"
    assert "timed out" in (status_timeout.detail or "").lower()

    # Encode timeout
    class _TimeoutClient:
        def encode(self, *_args, **_kwargs):
            raise httpx.ReadTimeout("encode timed out")

        def close(self) -> None:
            pass

    encode_timeout_sie = SIEService(client_factory=lambda _s: _TimeoutClient())
    with pytest.raises(SIEUnavailableError, match="timed out"):
        encode_timeout_sie.encode_items(configured, [("id-1", "sample text")])


# ---------------------------------------------------------------------------
# 2. Evidence Preparation, Deterministic Indexing, and Deduplication
# ---------------------------------------------------------------------------


def test_evidence_indexing_preserves_metadata_and_deduplicates(
    test_settings: Settings, monkeypatch
) -> None:
    """Indexing preserves metadata, uses deterministic IDs, and skips unchanged evidence."""
    import psycopg

    monkeypatch.setattr(
        "app.repositories.incident_repository.get_connection",
        lambda _s: (_ for _ in ()).throw(psycopg.OperationalError("unit test")),
    )
    settings = test_settings.model_copy(update={"sie_base_url": "http://localhost:8080"})
    repo, incident, evidence = _seed_incident_and_evidence(settings)
    ai_repo = _InMemoryAIRepository()

    encode_calls: list[list[str]] = []

    class _FakeSIEClient:
        def encode(self, _model: str, items: list[dict], *, is_query: bool = False):
            encode_calls.append([item["id"] for item in items])
            if is_query:
                return [{"id": items[0]["id"], "dense": [0.9, 0.1, 0.0]}]
            return [
                {"id": item["id"], "dense": [0.9, 0.1, 0.0] if i == 0 else [0.1, 0.9, 0.0]}
                for i, item in enumerate(items)
            ]

        def score(self, _model: str, _query: dict, items: list[dict]):
            return {
                "scores": [
                    {"item_id": item["id"], "score": 0.95 - idx * 0.1, "rank": idx + 1}
                    for idx, item in enumerate(items)
                ]
            }

        def close(self) -> None:
            pass

    sie_service = SIEService(client_factory=lambda _s: _FakeSIEClient())
    indexer = EvidenceIndexingService(
        incident_repository=repo,
        ai_repository=ai_repo,  # type: ignore[arg-type]
        sie_service=sie_service,
    )

    first = indexer.index_incident_evidence(settings, incident.id)
    assert first.indexed_count == 2
    assert first.skipped_unchanged_count == 0
    assert first.failed_count == 0
    assert len(encode_calls) == 1
    for item in first.items:
        assert item.index_id == deterministic_index_id(item.evidence_id)
        assert item.evidence_id in {ev.id for ev in evidence}

    # Re-indexing unchanged evidence must skip calling SIE encode
    second = indexer.index_incident_evidence(settings, incident.id)
    assert second.indexed_count == 0
    assert second.skipped_unchanged_count == 2
    assert len(encode_calls) == 1

    # Retrieval + reranking returns ranked evidence preserving original IDs
    retrieved, sie_status, _ = indexer.retrieve_relevant_evidence(
        settings,
        incident=incident,
        query_text="Database connection refused",
    )
    assert sie_status == "available"
    assert len(retrieved) == 2
    assert retrieved[0].rerank_score == pytest.approx(0.95)
    assert {r.evidence_id for r in retrieved} == {ev.id for ev in evidence}


# ---------------------------------------------------------------------------
# 3. Gemini Configuration, Missing Key, Retries, Invalid Output, Grounding
# ---------------------------------------------------------------------------


def test_gemini_missing_api_key_and_status_redaction(test_settings: Settings) -> None:
    """Missing GEMINI_API_KEY raises GeminiMissingAPIKeyError; status never exposes secret."""
    gemini = GeminiService()
    unconfigured_status = gemini.check_status(test_settings)
    assert unconfigured_status.configured is False
    assert unconfigured_status.status == "unconfigured"

    with pytest.raises(GeminiMissingAPIKeyError):
        gemini.generate_structured_analysis(
            test_settings,
            system_instruction=ANALYSIS_SYSTEM_INSTRUCTION,
            prompt="test",
        )

    configured = test_settings.model_copy(update={"gemini_api_key": "AIzaSecretTestKey123"})
    status_ok = gemini.check_status(configured)
    assert status_ok.configured is True
    assert status_ok.status == "available"
    assert "AIzaSecretTestKey123" not in status_ok.model_dump_json()


def test_gemini_retries_transient_server_error_but_not_client_error(
    test_settings: Settings,
) -> None:
    """ServerError triggers bounded retry; ClientError fails immediately without retry."""
    settings = test_settings.model_copy(
        update={"gemini_api_key": "AIzaSecretTestKey123", "gemini_max_retries": 2}
    )

    attempts = {"count": 0}
    valid_payload = GeminiAnalysisPayload(
        summary="Database connection refused.",
        observed_facts=[],
        evidence_references=[],
        uncertainty="Only one error observed.",
    )

    class _FakeModelsTransient:
        def generate_content(self, **_kwargs):
            attempts["count"] += 1
            if attempts["count"] < 2:
                raise genai_errors.ServerError(503, {"error": {"message": "overloaded"}}, None)

            class _Resp:
                parsed = valid_payload

            return _Resp()

    class _FakeClientTransient:
        models = _FakeModelsTransient()

    gemini_ok = GeminiService(
        client_factory=lambda _s: _FakeClientTransient(),
        sleep_fn=lambda _d: None,
    )
    out = gemini_ok.generate_structured_analysis(
        settings, system_instruction="sys", prompt="prompt"
    )
    assert attempts["count"] == 2
    assert out.summary == "Database connection refused."

    # ClientError (e.g. 401/403) must NOT retry
    client_attempts = {"count": 0}

    class _FakeModelsClientErr:
        def generate_content(self, **_kwargs):
            client_attempts["count"] += 1
            raise genai_errors.ClientError(403, {"error": {"message": "forbidden"}}, None)

    class _FakeClientErr:
        models = _FakeModelsClientErr()

    gemini_err = GeminiService(
        client_factory=lambda _s: _FakeClientErr(),
        sleep_fn=lambda _d: None,
    )
    with pytest.raises(GeminiUnavailableError) as exc_info:
        gemini_err.generate_structured_analysis(
            settings, system_instruction="sys", prompt="AIzaSecretTestKey123"
        )
    assert client_attempts["count"] == 1
    assert exc_info.value.error_category == "client_error"
    assert "AIzaSecretTestKey123" not in str(exc_info.value)


def test_gemini_invalid_structured_output_rejected(test_settings: Settings) -> None:
    """Malformed JSON from Gemini raises GeminiInvalidResponseError."""
    settings = test_settings.model_copy(update={"gemini_api_key": "AIzaSecretTestKey123"})

    class _BadModels:
        def generate_content(self, **_kwargs):
            class _Resp:
                parsed = None
                text = "{not valid json"

            return _Resp()

    class _BadClient:
        models = _BadModels()

    gemini = GeminiService(client_factory=lambda _s: _BadClient())
    with pytest.raises(GeminiInvalidResponseError):
        gemini.generate_structured_analysis(settings, system_instruction="sys", prompt="prompt")


def test_analysis_rejects_invented_evidence_reference(
    test_settings: Settings, monkeypatch
) -> None:
    """AnalysisService must reject any Gemini output citing non-existent evidence_id."""
    import psycopg

    monkeypatch.setattr(
        "app.repositories.incident_repository.get_connection",
        lambda _s: (_ for _ in ()).throw(psycopg.OperationalError("unit test")),
    )
    settings = test_settings.model_copy(update={"gemini_api_key": "AIzaSecretTestKey123"})
    repo, incident, _evidence = _seed_incident_and_evidence(settings)
    ai_repo = _InMemoryAIRepository()

    invented_id = uuid4()

    class _HallucinatingModels:
        def generate_content(self, **_kwargs):
            class _Resp:
                parsed = GeminiAnalysisPayload(
                    summary="Database failure",
                    observed_facts=[
                        ObservedFact(statement="Fake fact", evidence_id=invented_id)
                    ],
                    evidence_references=[invented_id],
                    uncertainty="None",
                )

            return _Resp()

    class _HallucinatingClient:
        models = _HallucinatingModels()

    service = IncidentAnalysisService(
        incident_repository=repo,
        ai_repository=ai_repo,  # type: ignore[arg-type]
        indexing_service=EvidenceIndexingService(
            incident_repository=repo,
            ai_repository=ai_repo,  # type: ignore[arg-type]
            sie_service=SIEService(),
        ),
        gemini_service=GeminiService(client_factory=lambda _s: _HallucinatingClient()),
    )

    with pytest.raises(GeminiInvalidResponseError, match="non-existent evidence_id"):
        service.analyze_incident(settings, incident.id)

    assert len(ai_repo.analyses) == 1
    assert ai_repo.analyses[0]["status"] == "failed"
    assert ai_repo.analyses[0]["error_category"] == "invalid_evidence_reference"


def test_analysis_insufficient_evidence_returns_explicit_uncertainty(
    test_settings: Settings, monkeypatch
) -> None:
    """Incident with zero evidence returns explicit uncertainty without calling Gemini."""
    import psycopg

    monkeypatch.setattr(
        "app.repositories.incident_repository.get_connection",
        lambda _s: (_ for _ in ()).throw(psycopg.OperationalError("unit test")),
    )
    repo, incident, _ = _seed_incident_and_evidence(test_settings, with_evidence=False)
    ai_repo = _InMemoryAIRepository()

    service = IncidentAnalysisService(
        incident_repository=repo,
        ai_repository=ai_repo,  # type: ignore[arg-type]
        indexing_service=EvidenceIndexingService(
            incident_repository=repo,
            ai_repository=ai_repo,  # type: ignore[arg-type]
            sie_service=SIEService(),
        ),
        gemini_service=GeminiService(),
    )

    result = service.analyze_incident(test_settings, incident.id)
    assert result.observed_facts == []
    assert result.evidence_references == []
    assert "no phase 2 evidence" in result.uncertainty.lower()
    assert result.service_status.gemini == "skipped"


def test_secret_redaction_in_ai_prompt(test_settings: Settings, monkeypatch) -> None:
    """Secrets in evidence/env must never appear in prompts sent to Gemini."""
    import psycopg

    monkeypatch.setattr(
        "app.repositories.incident_repository.get_connection",
        lambda _s: (_ for _ in ()).throw(psycopg.OperationalError("unit test")),
    )
    settings = test_settings.model_copy(
        update={
            "gemini_api_key": "AIzaTopSecretKey",
            "sie_api_key": "sk-sie-topsecret",
        }
    )
    _repo, incident, evidence = _seed_incident_and_evidence(
        settings, secret_in_log="test_only_secret_value"
    )
    prompt = _build_analysis_prompt(
        incident=incident,
        evidence=evidence,
        retrieved=[],
        secrets=settings.get_all_secrets(),
    )

    assert "test_only_secret_value" not in prompt
    assert "AIzaTopSecretKey" not in prompt
    assert "sk-sie-topsecret" not in prompt
    assert "<untrusted_evidence_data>" in prompt


# ---------------------------------------------------------------------------
# 4. API Endpoint Integration Tests (with mocked AI backends)
# ---------------------------------------------------------------------------


def test_ai_endpoints_and_existing_phase2_routes(
    test_settings: Settings, monkeypatch
) -> None:
    """Verify /ai/status, /ai/index-incident, /ai/analyze-incident, and existing /incidents."""
    import psycopg

    monkeypatch.setattr(
        "app.repositories.incident_repository.get_connection",
        lambda _s: (_ for _ in ()).throw(psycopg.OperationalError("unit test")),
    )
    settings = test_settings.model_copy(
        update={
            "sie_base_url": "http://localhost:8080",
            "gemini_api_key": "AIzaFakeTestKey",
        }
    )
    repo, incident, evidence = _seed_incident_and_evidence(settings)
    ai_repo = _InMemoryAIRepository()

    class _FakeSIE:
        def encode(self, _model: str, items: list[dict], *, is_query: bool = False):
            return [{"id": item["id"], "dense": [0.5, 0.5]} for item in items]

        def score(self, _model: str, _query: dict, items: list[dict]):
            return {
                "scores": [
                    {"item_id": item["id"], "score": 0.9, "rank": 1}
                    for item in items
                ]
            }

        def close(self) -> None:
            pass

    class _FakeRespHTTP:
        status_code = 200

    sie_service = SIEService(
        client_factory=lambda _s: _FakeSIE(),
        http_get=lambda *_a, **_kw: _FakeRespHTTP(),
    )
    indexing = EvidenceIndexingService(
        incident_repository=repo,
        ai_repository=ai_repo,  # type: ignore[arg-type]
        sie_service=sie_service,
    )

    first_ev_id = evidence[0].id

    class _FakeGeminiModels:
        def generate_content(self, **_kwargs):
            class _Resp:
                parsed = GeminiAnalysisPayload(
                    summary="PostgreSQL connectivity failed.",
                    observed_facts=[
                        ObservedFact(
                            statement="Database connection was refused.",
                            evidence_id=first_ev_id,
                        )
                    ],
                    evidence_references=[first_ev_id],
                    uncertainty="Further host network telemetry was not collected.",
                )

            return _Resp()

    class _FakeGeminiClient:
        models = _FakeGeminiModels()

    gemini_service = GeminiService(client_factory=lambda _s: _FakeGeminiClient())
    analysis_service = IncidentAnalysisService(
        incident_repository=repo,
        ai_repository=ai_repo,  # type: ignore[arg-type]
        indexing_service=indexing,
        gemini_service=gemini_service,
    )

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_incident_repository] = lambda: repo
    app.dependency_overrides[get_sie_service] = lambda: sie_service
    app.dependency_overrides[get_gemini_service] = lambda: gemini_service
    app.dependency_overrides[get_evidence_indexing_service] = lambda: indexing
    app.dependency_overrides[get_analysis_service] = lambda: analysis_service

    try:
        with TestClient(app) as client:
            status_resp = client.get("/ai/status")
            assert status_resp.status_code == 200
            assert status_resp.json()["sie"]["status"] == "available"
            assert status_resp.json()["gemini"]["status"] == "available"
            assert "AIzaFakeTestKey" not in status_resp.text

            idx_resp = client.post(f"/ai/index-incident/{incident.id}")
            assert idx_resp.status_code == 200
            assert idx_resp.json()["indexed_count"] == 2

            ana_resp = client.post(f"/ai/analyze-incident/{incident.id}")
            assert ana_resp.status_code == 200
            ana_data = ana_resp.json()
            assert ana_data["incident_id"] == str(incident.id)
            assert ana_data["evidence_references"] == [str(first_ev_id)]
            assert ana_data["service_status"]["sie"] == "available"
            assert ana_data["service_status"]["gemini"] == "available"

            # Existing Phase 2 endpoints still work
            inc_resp = client.get("/incidents")
            assert inc_resp.status_code == 200
            assert inc_resp.json()["count"] == 1
    finally:
        app.dependency_overrides.clear()
