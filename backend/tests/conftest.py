"""Shared Pytest fixtures for SentriOps backend tests."""

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Ensure backend/ is importable regardless of where pytest is invoked from.
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Provide safe test defaults before importing app.main/Settings.
os.environ.setdefault("APP_NAME", "sentriops")
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("APP_VERSION", "0.1.0")
os.environ.setdefault("LOG_LEVEL", "INFO")
os.environ.setdefault("LOG_FILE", "")
os.environ.setdefault("POSTGRES_HOST", "localhost")
os.environ.setdefault("POSTGRES_PORT", "5432")
os.environ.setdefault("POSTGRES_DB", "sentri_ops_test")
os.environ.setdefault("POSTGRES_USER", "test_user")
os.environ.setdefault("POSTGRES_PASSWORD", "test_only_secret_value")
os.environ.setdefault("DB_CONNECT_TIMEOUT", "2")
os.environ.setdefault("MONITORING_ENABLED", "false")
os.environ.setdefault("PENDING_INCIDENTS_FILE", "")

from app.config import Settings, get_settings  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture
def test_settings() -> Settings:
    """Return isolated Settings instance for unit tests."""
    return Settings(
        app_name="sentriops",
        app_env="test",
        app_version="0.1.0",
        log_level="INFO",
        log_file=None,
        postgres_host="localhost",
        postgres_port=5432,
        postgres_db="sentri_ops_test",
        postgres_user="test_user",
        postgres_password="test_only_secret_value",
        db_connect_timeout=2,
        monitoring_enabled=False,
        monitoring_interval_seconds=30,
        error_log_window_seconds=300,
        error_log_threshold=3,
        http_5xx_window_seconds=300,
        http_5xx_threshold=3,
        evidence_log_lines=50,
        pending_incidents_file=None,
        sie_base_url=None,
        sie_api_key=None,
        sie_embedding_model="BAAI/bge-m3",
        sie_rerank_model="BAAI/bge-reranker-v2-m3",
        sie_timeout_seconds=5.0,
        sie_top_k=5,
        gemini_api_key=None,
        gemini_model="gemini-2.5-flash",
        gemini_timeout_seconds=10.0,
        gemini_max_retries=1,
        diagnosis_max_context_chars=24000,
        diagnosis_max_response_chars=12000,
        diagnosis_require_sie=False,
        mcp_transport="inprocess",
        mcp_server_url=None,
        mcp_tool_timeout_seconds=10.0,
        investigation_max_tool_calls=4,
        investigation_max_log_lines=50,
        investigation_max_output_chars=8000,
        approval_expiry_minutes=30,
        approval_admin_token=None,
        safety_allow_low_risk_auto=True,
        diagnostic_marker_dir="",
        remediation_api_restart_mode="inprocess_reset",
        remediation_require_llm=False,
        dev_fault_file=None,
        service_test_timeout_seconds=5.0,
        service_test_allow_local_targets=False,
        service_test_allowed_hosts=[],
        _env_file=None,
    )


@pytest.fixture
def client(test_settings: Settings) -> Iterator[TestClient]:
    """Provide a FastAPI TestClient with isolated test settings."""
    app.dependency_overrides[get_settings] = lambda: test_settings
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
