"""Official Google Gen AI SDK client abstraction for limited structured analysis."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any, TypeVar

from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types
from pydantic import BaseModel, ValidationError

from app.config import Settings
from app.logging_config import get_logger, sanitize_text
from app.models.ai import GeminiAnalysisPayload, ServiceHealthSummary

SchemaT = TypeVar("SchemaT", bound=BaseModel)

logger = get_logger("gemini_service")


class GeminiError(RuntimeError):
    """Base error for Gemini API operations."""

    error_category: str = "gemini_error"


class GeminiMissingAPIKeyError(GeminiError):
    """Raised when GEMINI_API_KEY is not configured."""

    error_category = "missing_api_key"


class GeminiUnavailableError(GeminiError):
    """Raised when Gemini API is unreachable, timed out, or returned an API error."""

    def __init__(self, message: str, *, error_category: str = "service_unavailable") -> None:
        super().__init__(message)
        self.error_category = error_category


class GeminiInvalidResponseError(GeminiError):
    """Raised when Gemini returns invalid, empty, or ungrounded structured output."""

    def __init__(self, message: str, *, error_category: str = "invalid_output") -> None:
        super().__init__(message)
        self.error_category = error_category


def _default_client_factory(settings: Settings) -> genai.Client:
    api_key = settings.get_gemini_api_key() or ""
    timeout_ms = int(settings.gemini_timeout_seconds * 1000)
    return genai.Client(
        api_key=api_key,
        http_options=genai_types.HttpOptions(timeout=timeout_ms),
    )


class GeminiService:
    """Wraps google-genai SDK with timeout, transient-only retry, and Pydantic validation."""

    def __init__(
        self,
        *,
        client_factory: Callable[[Settings], Any] = _default_client_factory,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client_factory = client_factory
        self._sleep_fn = sleep_fn

    @staticmethod
    def is_configured(settings: Settings) -> bool:
        """Return True if a non-empty GEMINI_API_KEY is configured."""
        return bool(settings.get_gemini_api_key())

    def check_status(self, settings: Settings) -> ServiceHealthSummary:
        """Return non-secret Gemini configuration status."""
        if not self.is_configured(settings):
            return ServiceHealthSummary(
                configured=False,
                status="unconfigured",
                model=settings.gemini_model,
                detail="GEMINI_API_KEY is not configured",
            )
        return ServiceHealthSummary(
            configured=True,
            status="available",
            model=settings.gemini_model,
            detail="GEMINI_API_KEY is configured",
        )

    def generate_structured_output(
        self,
        settings: Settings,
        *,
        system_instruction: str,
        prompt: str,
        response_schema: type[SchemaT],
        temperature: float = 0.1,
    ) -> SchemaT:
        """Call Gemini to produce a Pydantic-validated structured response."""
        if not self.is_configured(settings):
            raise GeminiMissingAPIKeyError("GEMINI_API_KEY is not configured")

        secrets = settings.get_all_secrets()
        client = self._client_factory(settings)
        config = genai_types.GenerateContentConfig(
            system_instruction=system_instruction,
            response_mime_type="application/json",
            response_schema=response_schema,
            temperature=temperature,
        )

        max_attempts = settings.gemini_max_retries + 1
        delay = 0.5
        response: Any = None

        for attempt in range(max_attempts):
            try:
                response = client.models.generate_content(
                    model=settings.gemini_model,
                    contents=prompt,
                    config=config,
                )
                break
            except (genai_errors.ServerError, TimeoutError, ConnectionError, OSError) as exc:
                is_timeout = isinstance(exc, TimeoutError) or "timeout" in str(exc).lower()
                if attempt == max_attempts - 1:
                    category = "timeout" if is_timeout else "service_unavailable"
                    safe_msg = sanitize_text(
                        f"Gemini API request failed after {max_attempts} attempt(s) ({type(exc).__name__})",
                        secrets=secrets,
                    )
                    raise GeminiUnavailableError(safe_msg, error_category=category) from exc
                logger.warning(
                    "Transient Gemini error (%s); retrying attempt %d/%d",
                    type(exc).__name__,
                    attempt + 2,
                    max_attempts,
                )
                self._sleep_fn(delay)
                delay *= 2
            except genai_errors.ClientError as exc:
                safe_msg = sanitize_text(
                    f"Gemini API client error ({type(exc).__name__})",
                    secrets=secrets,
                )
                raise GeminiUnavailableError(safe_msg, error_category="client_error") from exc
            except genai_errors.APIError as exc:
                safe_msg = sanitize_text(
                    f"Gemini API error ({type(exc).__name__})",
                    secrets=secrets,
                )
                raise GeminiUnavailableError(safe_msg, error_category="api_error") from exc
            except Exception as exc:
                safe_msg = sanitize_text(
                    f"Unexpected Gemini error ({type(exc).__name__})",
                    secrets=secrets,
                )
                raise GeminiUnavailableError(safe_msg, error_category="service_unavailable") from exc

        if response is None:
            raise GeminiInvalidResponseError("Gemini returned an empty response")

        parsed = getattr(response, "parsed", None)
        if isinstance(parsed, response_schema):
            return parsed
        if isinstance(parsed, dict):
            try:
                return response_schema.model_validate(parsed)
            except ValidationError as exc:
                raise GeminiInvalidResponseError(
                    f"Gemini parsed output failed schema validation ({type(exc).__name__})"
                ) from exc

        raw_text = getattr(response, "text", None)
        if not raw_text or not str(raw_text).strip():
            raise GeminiInvalidResponseError("Gemini response contained no JSON text or parsed payload")

        try:
            return response_schema.model_validate_json(str(raw_text))
        except ValidationError as exc:
            raise GeminiInvalidResponseError(
                f"Gemini JSON output failed schema validation ({type(exc).__name__})"
            ) from exc

    def generate_structured_analysis(
        self,
        settings: Settings,
        *,
        system_instruction: str,
        prompt: str,
    ) -> GeminiAnalysisPayload:
        """Call Gemini to produce a Pydantic-validated limited incident analysis."""
        return self.generate_structured_output(
            settings,
            system_instruction=system_instruction,
            prompt=prompt,
            response_schema=GeminiAnalysisPayload,
        )


_GEMINI_SERVICE = GeminiService()


def get_gemini_service() -> GeminiService:
    """Return the shared GeminiService singleton."""
    return _GEMINI_SERVICE
