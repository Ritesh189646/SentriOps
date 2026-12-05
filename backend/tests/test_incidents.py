"""Tests for reversible incident injection and reset helpers."""

import sys
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent.parent / "scripts"
if SCRIPTS_DIR.exists() and str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

inject_incident = pytest.importorskip(
    "inject_incident",
    reason="Host scripts/ directory is outside the backend container image.",
)
reset_incident = pytest.importorskip(
    "reset_incident",
    reason="Host scripts/ directory is outside the backend container image.",
)
inject_config_error = inject_incident.inject_config_error
restore_env_file = reset_incident.restore_env_file


def test_config_error_injection_and_reset_roundtrip(tmp_path: Path) -> None:
    """Injecting a config error and resetting must restore the original .env exactly."""
    original_content = (
        "APP_NAME=sentriops\n"
        "POSTGRES_HOST=postgres\n"
        "POSTGRES_PORT=5432\n"
        "POSTGRES_PASSWORD=local_dev_password_change_me\n"
    )
    env_path = tmp_path / ".env"
    backup_path = tmp_path / ".env.backup"
    env_path.write_text(original_content, encoding="utf-8")

    key, bad_value = inject_config_error(env_path, backup_path, fault="invalid-host")

    assert key == "POSTGRES_HOST"
    assert bad_value == "invalid-postgres-host"
    assert backup_path.exists()
    assert "POSTGRES_HOST=invalid-postgres-host" in env_path.read_text(encoding="utf-8")

    restored = restore_env_file(env_path, backup_path)

    assert restored is True
    assert not backup_path.exists()
    assert env_path.read_text(encoding="utf-8") == original_content


def test_reset_without_backup_is_safe_noop(tmp_path: Path) -> None:
    """Calling restore_env_file when no backup exists must leave .env untouched."""
    env_path = tmp_path / ".env"
    backup_path = tmp_path / ".env.backup"
    env_path.write_text("POSTGRES_HOST=postgres\n", encoding="utf-8")

    restored = restore_env_file(env_path, backup_path)

    assert restored is False
    assert env_path.read_text(encoding="utf-8") == "POSTGRES_HOST=postgres\n"
