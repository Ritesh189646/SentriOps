"""Optional live smoke tests for SIE and Gemini (skipped unless explicitly enabled)."""

import os

import pytest

from app.config import Settings
from app.services.gemini_service import GeminiService
from app.services.sie_service import SIEService


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_SIE_SMOKE") != "1",
    reason="Set RUN_LIVE_SIE_SMOKE=1 with a running SIE server to run live SIE smoke test.",
)
def test_live_sie_encode_smoke() -> None:
    """Verify live SIE server health and embedding generation."""
    settings = Settings()
    sie = SIEService()
    status = sie.check_status(settings)
    assert status.status == "available"
    vectors = sie.encode_items(settings, [("smoke-1", "PostgreSQL connection refused")])
    assert "smoke-1" in vectors
    assert len(vectors["smoke-1"]) > 0


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_GEMINI_SMOKE") != "1",
    reason="Set RUN_LIVE_GEMINI_SMOKE=1 with GEMINI_API_KEY to run live Gemini smoke test.",
)
def test_live_gemini_smoke() -> None:
    """Verify live Gemini structured generation using configured credentials."""
    settings = Settings()
    gemini = GeminiService()
    assert gemini.is_configured(settings)
    payload = gemini.generate_structured_analysis(
        settings,
        system_instruction="Respond concisely in JSON matching the requested schema.",
        prompt="Summarize: test smoke event with no evidence available.",
    )
    assert payload.summary
    assert payload.uncertainty
