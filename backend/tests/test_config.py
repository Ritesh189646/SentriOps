"""Tests for configuration validation and secret redaction in logs."""

import logging

import pytest
from pydantic import ValidationError

from app.config import Settings
from app.logging_config import SensitiveDataFilter


def test_valid_settings_and_safe_target() -> None:
    """Valid environment fields should construct Settings and hide secrets in safe target."""
    settings = Settings(
        postgres_host="postgres",
        postgres_port=5432,
        postgres_db="sentri_ops",
        postgres_user="sentri_user",
        postgres_password="super_secret_password",
        log_level="debug",
        _env_file=None,
    )

    assert settings.log_level == "DEBUG"
    assert settings.get_safe_db_target() == "postgres:5432/sentri_ops"
    assert "super_secret_password" not in repr(settings)


@pytest.mark.parametrize("bad_port", [0, -1, 70000])
def test_invalid_postgres_port_rejected(bad_port: int) -> None:
    """Ports outside 1..65535 must fail configuration validation."""
    with pytest.raises(ValidationError):
        Settings(
            postgres_host="postgres",
            postgres_port=bad_port,
            postgres_db="sentri_ops",
            postgres_user="sentri_user",
            postgres_password="valid_password",
            _env_file=None,
        )


def test_blank_postgres_host_rejected() -> None:
    """Blank whitespace hostnames must fail configuration validation."""
    with pytest.raises(ValidationError):
        Settings(
            postgres_host="   ",
            postgres_port=5432,
            postgres_db="sentri_ops",
            postgres_user="sentri_user",
            postgres_password="valid_password",
            _env_file=None,
        )


def test_invalid_log_level_rejected() -> None:
    """Unsupported log levels must fail configuration validation."""
    with pytest.raises(ValidationError):
        Settings(
            postgres_host="postgres",
            postgres_port=5432,
            postgres_db="sentri_ops",
            postgres_user="sentri_user",
            postgres_password="valid_password",
            log_level="VERBOSE",
            _env_file=None,
        )


def test_missing_password_rejected(monkeypatch) -> None:
    """POSTGRES_PASSWORD must be provided via environment and not blank."""
    monkeypatch.delenv("POSTGRES_PASSWORD", raising=False)
    with pytest.raises(ValidationError):
        Settings(
            postgres_host="postgres",
            postgres_port=5432,
            postgres_db="sentri_ops",
            postgres_user="sentri_user",
            _env_file=None,
        )


def test_sensitive_data_filter_redacts_secrets() -> None:
    """SensitiveDataFilter must mask passwords and connection string credentials."""
    secret_filter = SensitiveDataFilter(secrets=("my_local_secret",))
    record = logging.LogRecord(
        name="sentri_ops.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="Failed postgresql://user:secretpass@postgres:5432/db with my_local_secret",
        args=(),
        exc_info=None,
    )

    assert secret_filter.filter(record) is True
    assert "secretpass" not in record.getMessage()
    assert "my_local_secret" not in record.getMessage()
    assert "***" in record.getMessage()


def test_database_url_and_serverless_defaults(monkeypatch) -> None:
    """DATABASE_URL populates Postgres settings and Vercel defaults avoid /app/logs and bg loops."""
    for key in (
        "POSTGRES_HOST",
        "POSTGRES_PORT",
        "POSTGRES_DB",
        "POSTGRES_USER",
        "POSTGRES_PASSWORD",
        "POSTGRES_SSLMODE",
        "LOG_FILE",
        "MCP_TRANSPORT",
        "MONITORING_ENABLED",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("VERCEL", "1")
    settings = Settings(
        database_url="postgresql://neon_user:neon_secret@ep-demo.us-east-2.aws.neon.tech:5432/sentriops?sslmode=require",
        _env_file=None,
    )

    assert settings.postgres_host == "ep-demo.us-east-2.aws.neon.tech"
    assert settings.postgres_port == 5432
    assert settings.postgres_db == "sentriops"
    assert settings.postgres_user == "neon_user"
    assert settings.postgres_password.get_secret_value() == "neon_secret"
    assert settings.postgres_sslmode == "require"
    assert settings.log_file is None
    assert settings.mcp_transport == "inprocess"
    assert settings.monitoring_enabled is False
    assert "neon_secret" in settings.get_all_secrets()
