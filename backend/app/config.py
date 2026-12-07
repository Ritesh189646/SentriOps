"""Environment-based configuration for the SentriOps backend."""

from functools import lru_cache
import os
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qs, unquote, urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

VALID_ENVIRONMENTS = {"development", "staging", "production", "test"}
VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_PROJECT_ENV_FILE = Path(__file__).resolve().parent.parent.parent / ".env"


def is_serverless_runtime() -> bool:
    """Return True when executing in a serverless environment such as Vercel."""
    return bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))


class Settings(BaseSettings):
    """Application and database settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=str(_PROJECT_ENV_FILE) if _PROJECT_ENV_FILE.exists() else ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="sentriops", min_length=1)
    app_env: Literal["development", "staging", "production", "test"] = "development"
    app_version: str = Field(default="0.1.0", min_length=1)
    log_level: str = "INFO"
    log_file: str | None = "/app/logs/sentriops.log"

    postgres_host: str = Field(..., min_length=1)
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    postgres_db: str = Field(..., min_length=1)
    postgres_user: str = Field(..., min_length=1)
    postgres_password: SecretStr = Field(..., min_length=1)
    postgres_sslmode: str | None = None
    database_url: SecretStr | None = None
    db_connect_timeout: int = Field(default=3, ge=1, le=60)

    # Phase 2: Monitoring and Incident Detection settings
    monitoring_enabled: bool = True
    monitoring_interval_seconds: int = Field(default=30, ge=5, le=3600)
    error_log_window_seconds: int = Field(default=300, ge=10, le=86400)
    error_log_threshold: int = Field(default=3, ge=1, le=1000)
    http_5xx_window_seconds: int = Field(default=300, ge=10, le=86400)
    http_5xx_threshold: int = Field(default=3, ge=1, le=1000)
    evidence_log_lines: int = Field(default=50, ge=5, le=500)
    pending_incidents_file: str | None = "/app/logs/pending_incidents.json"

    # Phase 3: SIE (Superlinked Inference Engine) settings
    sie_base_url: str | None = None
    sie_api_key: SecretStr | None = None
    sie_embedding_model: str = Field(default="BAAI/bge-m3", min_length=1)
    sie_rerank_model: str | None = "BAAI/bge-reranker-v2-m3"
    sie_timeout_seconds: float = Field(default=15.0, ge=1.0, le=120.0)
    sie_top_k: int = Field(default=5, ge=1, le=50)

    # Phase 3: Google Gemini API settings
    gemini_api_key: SecretStr | None = None
    gemini_model: str = Field(default="gemini-2.5-flash", min_length=1)
    gemini_timeout_seconds: float = Field(default=30.0, ge=1.0, le=180.0)
    gemini_max_retries: int = Field(default=2, ge=0, le=5)

    # Phase 4: Diagnosis Agent settings
    diagnosis_max_context_chars: int = Field(default=24000, ge=1000, le=100000)
    diagnosis_max_response_chars: int = Field(default=12000, ge=500, le=50000)
    diagnosis_require_sie: bool = False

    # Phase 5: MCP Tool Integration & Controlled Execution settings
    mcp_transport: Literal["inprocess", "stdio", "streamable_http"] = "stdio"
    mcp_server_url: str | None = None
    mcp_tool_timeout_seconds: float = Field(default=10.0, ge=1.0, le=120.0)
    investigation_max_tool_calls: int = Field(default=4, ge=1, le=20)
    investigation_max_log_lines: int = Field(default=50, ge=5, le=200)
    investigation_max_output_chars: int = Field(default=8000, ge=500, le=50000)

    # Phase 6: Safety Policy, Human Approval & Audit settings
    approval_expiry_minutes: int = Field(default=30, ge=1, le=1440)
    approval_admin_token: SecretStr | None = None
    safety_allow_low_risk_auto: bool = True
    diagnostic_marker_dir: str = "/app/logs/markers"

    # Phase 7: Controlled Remediation & Recovery Verification settings
    remediation_api_restart_mode: Literal[
        "inprocess_reset", "docker_compose", "pending_manual"
    ] = "inprocess_reset"
    remediation_require_llm: bool = False
    dev_fault_file: str | None = "/app/logs/dev_api_fault.json"

    # Phase 8: Dashboard CORS settings
    cors_allowed_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:4173",
            "http://127.0.0.1:4173",
        ]
    )

    # Service Testing module settings (SSRF & timeout safeguards)
    service_test_timeout_seconds: float = Field(default=10.0, ge=1.0, le=30.0)
    service_test_allow_local_targets: bool = False
    service_test_allowed_hosts: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def apply_database_url_and_serverless_defaults(cls, data: Any) -> Any:
        """Populate Postgres fields from DATABASE_URL and serverless-safe defaults when unset."""
        if not isinstance(data, dict):
            return data
        updated = dict(data)

        raw_db_url = updated.get("database_url")
        if raw_db_url is None:
            raw_db_url = os.getenv("DATABASE_URL")
        if isinstance(raw_db_url, SecretStr):
            raw_db_url = raw_db_url.get_secret_value()
        if isinstance(raw_db_url, str) and raw_db_url.strip():
            parsed = urlsplit(raw_db_url.strip())
            if parsed.scheme in {"postgres", "postgresql"} and parsed.hostname:
                updated.setdefault("postgres_host", parsed.hostname)
                if parsed.port:
                    updated.setdefault("postgres_port", parsed.port)
                db_name = parsed.path.lstrip("/")
                if db_name:
                    updated.setdefault("postgres_db", unquote(db_name))
                if parsed.username:
                    updated.setdefault("postgres_user", unquote(parsed.username))
                if parsed.password is not None:
                    updated.setdefault("postgres_password", unquote(parsed.password))
                query_params = parse_qs(parsed.query)
                sslmode_vals = query_params.get("sslmode")
                if sslmode_vals and sslmode_vals[0].strip():
                    updated.setdefault("postgres_sslmode", sslmode_vals[0].strip())

        if is_serverless_runtime():
            if "LOG_FILE" not in os.environ and "log_file" not in updated:
                updated["log_file"] = None
            if "PENDING_INCIDENTS_FILE" not in os.environ and "pending_incidents_file" not in updated:
                updated["pending_incidents_file"] = "/tmp/sentriops/pending_incidents.json"
            if "DIAGNOSTIC_MARKER_DIR" not in os.environ and "diagnostic_marker_dir" not in updated:
                updated["diagnostic_marker_dir"] = "/tmp/sentriops/markers"
            if "DEV_FAULT_FILE" not in os.environ and "dev_fault_file" not in updated:
                updated["dev_fault_file"] = "/tmp/sentriops/dev_api_fault.json"
            if "MCP_TRANSPORT" not in os.environ and "mcp_transport" not in updated:
                updated["mcp_transport"] = "inprocess"
            if "MONITORING_ENABLED" not in os.environ and "monitoring_enabled" not in updated:
                updated["monitoring_enabled"] = False
            if "DB_CONNECT_TIMEOUT" not in os.environ and "db_connect_timeout" not in updated:
                updated["db_connect_timeout"] = 10

        return updated

    @field_validator(
        "sie_base_url",
        "sie_rerank_model",
        "mcp_server_url",
        "dev_fault_file",
        "postgres_sslmode",
        mode="before",
    )
    @classmethod
    def empty_str_to_none(cls, value: Any) -> Any:
        """Convert blank optional string env values into None."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("sie_api_key", "gemini_api_key", "approval_admin_token", "database_url", mode="before")
    @classmethod
    def empty_secret_to_none(cls, value: Any) -> Any:
        """Convert blank optional secret env values into None."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("sie_base_url")
    @classmethod
    def validate_sie_base_url(cls, value: str | None) -> str | None:
        """Validate SIE_BASE_URL scheme when configured."""
        if value is None:
            return None
        cleaned = value.strip().rstrip("/")
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("SIE_BASE_URL must start with http:// or https://")
        return cleaned

    @field_validator(
        "app_name",
        "app_version",
        "postgres_host",
        "postgres_db",
        "postgres_user",
        "sie_embedding_model",
        "gemini_model",
    )
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        """Ensure string configuration fields are not blank whitespace."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Configuration value must not be empty or whitespace")
        return cleaned

    @field_validator("postgres_password")
    @classmethod
    def validate_password_non_empty(cls, value: SecretStr) -> SecretStr:
        """Ensure the database password is not blank whitespace."""
        if not value.get_secret_value().strip():
            raise ValueError("POSTGRES_PASSWORD must not be empty or whitespace")
        return value

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        """Normalize and validate the configured Python log level."""
        normalized = value.strip().upper()
        if normalized not in VALID_LOG_LEVELS:
            allowed = ", ".join(sorted(VALID_LOG_LEVELS))
            raise ValueError(f"LOG_LEVEL must be one of: {allowed}")
        return normalized

    def get_safe_db_target(self) -> str:
        """Return a credential-free database target string safe for logs."""
        return f"{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"

    @staticmethod
    def _extract_secret(value: SecretStr | str | None) -> str | None:
        if value is None:
            return None
        raw = value.get_secret_value() if isinstance(value, SecretStr) else str(value)
        cleaned = raw.strip()
        return cleaned or None

    def get_gemini_api_key(self) -> str | None:
        """Return the configured Gemini API key string, if any."""
        return self._extract_secret(self.gemini_api_key)

    def get_sie_api_key(self) -> str | None:
        """Return the configured SIE API key string, if any."""
        return self._extract_secret(self.sie_api_key)

    def get_approval_admin_token(self) -> str | None:
        """Return the optional local approval token if configured."""
        return self._extract_secret(self.approval_admin_token)

    def get_all_secrets(self) -> tuple[str, ...]:
        """Return all configured secret values for log and evidence redaction."""
        secrets: list[str] = []
        for candidate in (
            self.postgres_password,
            self.database_url,
            self.gemini_api_key,
            self.sie_api_key,
            self.approval_admin_token,
        ):
            val = self._extract_secret(candidate)
            if val:
                secrets.append(val)
        return tuple(secrets)

    def is_serverless(self) -> bool:
        """Return True when running in a serverless runtime such as Vercel."""
        return is_serverless_runtime()


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings loaded from environment variables."""
    return Settings()
