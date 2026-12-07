"""Tests for root and health API endpoints."""

from fastapi.testclient import TestClient

from app.database import DatabaseStatus


def test_root_endpoint(client: TestClient) -> None:
    """GET / should return application metadata and health endpoint pointer."""
    response = client.get("/")

    assert response.status_code == 200
    payload = response.json()
    assert payload["application"] == "sentriops"
    assert payload["environment"] == "test"
    assert payload["status"] == "running"
    assert payload["health_endpoint"] == "/health"


def test_health_endpoint_healthy(client: TestClient, monkeypatch) -> None:
    """GET /health should return 200 and connected status when PostgreSQL responds."""
    monkeypatch.setattr(
        "app.services.health_service.check_database_connection",
        lambda _settings: DatabaseStatus(connected=True, status="connected"),
    )

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "application": "sentriops",
        "database": "connected",
    }


def test_health_endpoint_unhealthy_when_db_down(client: TestClient, monkeypatch) -> None:
    """GET /health must return 503 and unhealthy status when PostgreSQL is unavailable."""
    monkeypatch.setattr(
        "app.services.health_service.check_database_connection",
        lambda _settings: DatabaseStatus(
            connected=False,
            status="disconnected",
            error="Database connection refused (OperationalError)",
        ),
    )

    response = client.get("/health")

    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "unhealthy"
    assert payload["application"] == "sentriops"
    assert payload["database"] == "disconnected"
    assert "OperationalError" in payload["detail"]
    assert "test_only_secret_value" not in response.text


def test_api_prefixed_health_and_root_routes(client: TestClient, monkeypatch) -> None:
    """GET /api/ and GET /api/health must match root routes for Vercel /api rewrites."""
    monkeypatch.setattr(
        "app.services.health_service.check_database_connection",
        lambda _settings: DatabaseStatus(connected=True, status="connected"),
    )

    root_resp = client.get("/api/")
    health_resp = client.get("/api/health")

    assert root_resp.status_code == 200
    assert root_resp.json()["status"] == "running"
    assert health_resp.status_code == 200
    assert health_resp.json() == {
        "status": "healthy",
        "application": "sentriops",
        "database": "connected",
    }


def test_health_reports_503_when_database_env_unconfigured(monkeypatch) -> None:
    """GET /api/health returns structured 503 JSON rather than crashing when DB env is missing."""
    from pydantic import ValidationError
    from app.config import get_settings
    from app.main import app

    def _raise_validation():
        Settings_cls = __import__("app.config", fromlist=["Settings"]).Settings
        return Settings_cls(_env_file=None)

    monkeypatch.delenv("DATABASE_URL", raising=False)
    for key in ("POSTGRES_HOST", "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD"):
        monkeypatch.delenv(key, raising=False)

    prev_override = app.dependency_overrides.pop(get_settings, None)
    monkeypatch.setattr("app.routes.health.get_settings", _raise_validation)
    try:
        local_client = TestClient(app)
        resp = local_client.get("/api/health")
    finally:
        if prev_override is not None:
            app.dependency_overrides[get_settings] = prev_override

    assert resp.status_code == 503
    assert resp.json()["database"] == "unconfigured"
