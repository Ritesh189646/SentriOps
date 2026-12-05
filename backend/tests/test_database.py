"""Tests for PostgreSQL connectivity helper and failure sanitization."""

import os

import psycopg
import pytest

from app.config import Settings
from app.database import check_database_connection


class _FakeCursor:
    def __init__(self, row: tuple[int, ...] = (1,)) -> None:
        self._row = row
        self.executed_sql: str | None = None

    def __enter__(self) -> "_FakeCursor":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def execute(self, sql: str) -> None:
        self.executed_sql = sql

    def fetchone(self) -> tuple[int, ...]:
        return self._row


class _FakeConnection:
    def __init__(self, row: tuple[int, ...] = (1,)) -> None:
        self.cursor_obj = _FakeCursor(row=row)

    def __enter__(self) -> "_FakeConnection":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def cursor(self) -> _FakeCursor:
        return self.cursor_obj


def test_check_database_connection_success(test_settings: Settings, monkeypatch) -> None:
    """check_database_connection should execute SELECT 1 and return connected."""
    fake_conn = _FakeConnection()
    captured_kwargs: dict = {}

    def _fake_connect(**kwargs):
        captured_kwargs.update(kwargs)
        return fake_conn

    monkeypatch.setattr("app.database.psycopg.connect", _fake_connect)

    result = check_database_connection(test_settings)

    assert result.connected is True
    assert result.status == "connected"
    assert result.error is None
    assert fake_conn.cursor_obj.executed_sql == "SELECT 1"
    assert captured_kwargs["host"] == test_settings.postgres_host
    assert captured_kwargs["connect_timeout"] == test_settings.db_connect_timeout


def test_check_database_connection_operational_error_hides_credentials(
    test_settings: Settings, monkeypatch
) -> None:
    """Database errors must return disconnected without exposing credentials."""

    def _failing_connect(**_kwargs):
        raise psycopg.OperationalError(
            "connection refused for user test_user with password test_only_secret_value"
        )

    monkeypatch.setattr("app.database.psycopg.connect", _failing_connect)

    result = check_database_connection(test_settings)

    assert result.connected is False
    assert result.status == "disconnected"
    assert result.error is not None
    assert "connection refused" in result.error.lower()
    assert "test_only_secret_value" not in result.error
    assert "test_user" not in result.error


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_DB_TEST") != "1",
    reason="Set RUN_LIVE_DB_TEST=1 to run against a live PostgreSQL instance.",
)
def test_live_postgresql_connectivity() -> None:
    """Optional integration test verifying connectivity to the running PostgreSQL container."""
    live_settings = Settings()
    result = check_database_connection(live_settings)
    assert result.connected is True
    assert result.status == "connected"
