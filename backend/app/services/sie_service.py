"""Superlinked Inference Engine (SIE) client service abstraction."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
from sie_sdk import SIEClient
from sie_sdk.types import Item

from app.config import Settings
from app.logging_config import get_logger, sanitize_text
from app.models.ai import ServiceHealthSummary

logger = get_logger("sie_service")


class SIEError(RuntimeError):
    """Base error for Superlinked Inference Engine operations."""


class SIEUnconfiguredError(SIEError):
    """Raised when SIE_BASE_URL / credentials are not configured."""


class SIEUnavailableError(SIEError):
    """Raised when the SIE server is unreachable, times out, or returns 5xx."""


class SIEInvalidResponseError(SIEError):
    """Raised when the SIE server returns a malformed or incomplete response."""


def _default_client_factory(settings: Settings) -> SIEClient:
    api_key = settings.get_sie_api_key()
    return SIEClient(
        base_url=settings.sie_base_url,
        timeout_s=settings.sie_timeout_seconds,
        api_key=api_key,
    )


class SIEService:
    """Wraps official sie-sdk SIEClient for embeddings, reranking, and health checks."""

    def __init__(
        self,
        *,
        client_factory: Callable[[Settings], Any] = _default_client_factory,
        http_get: Callable[..., httpx.Response] = httpx.get,
    ) -> None:
        self._client_factory = client_factory
        self._http_get = http_get

    @staticmethod
    def is_configured(settings: Settings) -> bool:
        """Return True if an SIE endpoint or API key is configured."""
        return bool(settings.sie_base_url or settings.sie_api_key)

    def check_status(self, settings: Settings) -> ServiceHealthSummary:
        """Probe SIE server liveness/readiness without exposing API keys."""
        if not self.is_configured(settings):
            return ServiceHealthSummary(
                configured=False,
                status="unconfigured",
                model=settings.sie_embedding_model,
                rerank_model=settings.sie_rerank_model,
                base_url=None,
                detail="SIE_BASE_URL is not configured",
            )

        secrets = settings.get_all_secrets()
        if settings.sie_base_url:
            probe_timeout = min(settings.sie_timeout_seconds, 5.0)
            for path in ("/readyz", "/healthz"):
                url = f"{settings.sie_base_url}{path}"
                try:
                    response = self._http_get(url, timeout=probe_timeout)
                    if response.status_code == 200:
                        return ServiceHealthSummary(
                            configured=True,
                            status="available",
                            model=settings.sie_embedding_model,
                            rerank_model=settings.sie_rerank_model,
                            base_url=settings.sie_base_url,
                            detail=f"SIE responded 200 on {path}",
                        )
                except httpx.TimeoutException:
                    return ServiceHealthSummary(
                        configured=True,
                        status="unavailable",
                        model=settings.sie_embedding_model,
                        rerank_model=settings.sie_rerank_model,
                        base_url=settings.sie_base_url,
                        detail=f"SIE health probe timed out after {probe_timeout}s",
                    )
                except Exception as exc:
                    return ServiceHealthSummary(
                        configured=True,
                        status="unavailable",
                        model=settings.sie_embedding_model,
                        rerank_model=settings.sie_rerank_model,
                        base_url=settings.sie_base_url,
                        detail=sanitize_text(
                            f"SIE health probe failed ({type(exc).__name__})",
                            secrets=secrets,
                        ),
                    )

            return ServiceHealthSummary(
                configured=True,
                status="unavailable",
                model=settings.sie_embedding_model,
                rerank_model=settings.sie_rerank_model,
                base_url=settings.sie_base_url,
                detail="SIE did not return HTTP 200 on /readyz or /healthz",
            )

        # Serverless API key without custom base_url
        try:
            client = self._client_factory(settings)
            try:
                client.list_models()
            finally:
                client.close()
            return ServiceHealthSummary(
                configured=True,
                status="available",
                model=settings.sie_embedding_model,
                rerank_model=settings.sie_rerank_model,
                base_url=None,
                detail="SIE serverless client reachable",
            )
        except Exception as exc:
            return ServiceHealthSummary(
                configured=True,
                status="unavailable",
                model=settings.sie_embedding_model,
                rerank_model=settings.sie_rerank_model,
                base_url=None,
                detail=sanitize_text(f"SIE unreachable ({type(exc).__name__})", secrets=secrets),
            )

    def encode_items(
        self,
        settings: Settings,
        items: list[tuple[str, str]],
        *,
        is_query: bool = False,
    ) -> dict[str, list[float]]:
        """Encode (item_id, text) pairs into dense embedding vectors via SIE."""
        if not items:
            return {}
        if not self.is_configured(settings):
            raise SIEUnconfiguredError("SIE_BASE_URL is not configured")

        secrets = settings.get_all_secrets()
        sdk_items = [Item(id=item_id, text=text) for item_id, text in items]

        client = self._client_factory(settings)
        try:
            raw_result = client.encode(
                settings.sie_embedding_model,
                sdk_items,
                is_query=is_query,
            )
        except (httpx.TimeoutException, TimeoutError) as exc:
            raise SIEUnavailableError(
                f"SIE encode timed out after {settings.sie_timeout_seconds}s"
            ) from exc
        except (httpx.HTTPError, ConnectionError, OSError) as exc:
            raise SIEUnavailableError(
                sanitize_text(f"SIE encode unavailable ({type(exc).__name__})", secrets=secrets)
            ) from exc
        except Exception as exc:
            raise SIEUnavailableError(
                sanitize_text(f"SIE encode failed ({type(exc).__name__})", secrets=secrets)
            ) from exc
        finally:
            try:
                client.close()
            except Exception:
                pass

        results = raw_result if isinstance(raw_result, list) else [raw_result]
        if len(results) != len(items):
            raise SIEInvalidResponseError(
                f"Expected {len(items)} embedding(s) from SIE, got {len(results)}"
            )

        vectors: dict[str, list[float]] = {}
        for (expected_id, _), entry in zip(items, results):
            if not isinstance(entry, dict) or "dense" not in entry or entry["dense"] is None:
                raise SIEInvalidResponseError(
                    f"SIE encode response missing dense vector for item {expected_id}"
                )
            dense = entry["dense"]
            vec = dense.tolist() if hasattr(dense, "tolist") else list(dense)
            if not vec:
                raise SIEInvalidResponseError(
                    f"SIE returned empty embedding vector for item {expected_id}"
                )
            vectors[expected_id] = [float(x) for x in vec]

        return vectors

    def rerank_items(
        self,
        settings: Settings,
        query_text: str,
        candidates: list[tuple[str, str]],
    ) -> dict[str, float]:
        """Rerank candidate texts against query_text using SIEClient.score when configured."""
        if not candidates or not settings.sie_rerank_model:
            return {}
        if not self.is_configured(settings):
            raise SIEUnconfiguredError("SIE_BASE_URL is not configured")

        secrets = settings.get_all_secrets()
        query_item = Item(id="query", text=query_text)
        candidate_items = [Item(id=item_id, text=text) for item_id, text in candidates]

        client = self._client_factory(settings)
        try:
            score_result = client.score(
                settings.sie_rerank_model,
                query_item,
                candidate_items,
            )
        except (httpx.TimeoutException, TimeoutError) as exc:
            raise SIEUnavailableError(
                f"SIE rerank timed out after {settings.sie_timeout_seconds}s"
            ) from exc
        except (httpx.HTTPError, ConnectionError, OSError) as exc:
            raise SIEUnavailableError(
                sanitize_text(f"SIE rerank unavailable ({type(exc).__name__})", secrets=secrets)
            ) from exc
        except Exception as exc:
            raise SIEUnavailableError(
                sanitize_text(f"SIE rerank failed ({type(exc).__name__})", secrets=secrets)
            ) from exc
        finally:
            try:
                client.close()
            except Exception:
                pass

        if not isinstance(score_result, dict) or "scores" not in score_result:
            raise SIEInvalidResponseError("SIE score response missing 'scores' field")

        rerank_scores: dict[str, float] = {}
        for entry in score_result["scores"]:
            if not isinstance(entry, dict) or "item_id" not in entry or "score" not in entry:
                raise SIEInvalidResponseError("SIE score entry missing 'item_id' or 'score'")
            rerank_scores[str(entry["item_id"])] = float(entry["score"])
        return rerank_scores


_SIE_SERVICE = SIEService()


def get_sie_service() -> SIEService:
    """Return the shared SIEService singleton."""
    return _SIE_SERVICE
