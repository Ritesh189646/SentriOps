"""Structured logging setup, in-memory log ring buffer, and secret redaction."""

from __future__ import annotations

import logging
import re
import sys
import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

LOG_FORMAT = "%(asctime)s %(levelname)s %(service)s %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# Redact credential-bearing URI patterns, Bearer tokens, or key=value secrets.
_DSN_SECRET_PATTERN = re.compile(r"(postgres(?:ql)?://[^:\s]+:)([^@\s]+)(@)", re.IGNORECASE)
_KV_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api_key|authorization)\s*([=:])\s*([^\s,;'\"]+)"
)
_BEARER_PATTERN = re.compile(r"(?i)\b(Bearer)\s+([A-Za-z0-9\-._~+/]+=*)")


def sanitize_text(text: str, secrets: tuple[str, ...] = ()) -> str:
    """Redact credentials, tokens, and known secret strings from text."""
    masked = _DSN_SECRET_PATTERN.sub(r"\1***\3", text)
    masked = _KV_SECRET_PATTERN.sub(r"\1\2***", masked)
    masked = _BEARER_PATTERN.sub(r"\1 ***", masked)
    for secret in secrets:
        if secret and secret in masked:
            masked = masked.replace(secret, "***")
    return masked


def sanitize_structure(value: Any, secrets: tuple[str, ...] = ()) -> Any:
    """Recursively redact secrets across dicts, lists, and strings for evidence storage."""
    if isinstance(value, str):
        return sanitize_text(value, secrets=secrets)
    if isinstance(value, list):
        return [sanitize_structure(item, secrets=secrets) for item in value]
    if isinstance(value, tuple):
        return [sanitize_structure(item, secrets=secrets) for item in value]
    if isinstance(value, dict):
        redacted_dict: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            lowered = key_str.lower()
            if any(
                sensitive in lowered
                for sensitive in ("password", "passwd", "secret", "token", "api_key", "dsn")
            ):
                redacted_dict[key_str] = "***"
            else:
                redacted_dict[key_str] = sanitize_structure(v, secrets=secrets)
        return redacted_dict
    return value


@dataclass(frozen=True)
class CapturedLogEntry:
    """Structured representation of a sanitized log line captured in memory."""

    timestamp: datetime
    level: str
    service: str
    logger_name: str
    message: str
    formatted: str


class InMemoryLogRingBuffer(logging.Handler):
    """Thread-safe bounded handler keeping recent sanitized log entries for detection/evidence."""

    def __init__(self, maxlen: int = 500) -> None:
        super().__init__()
        self._entries: deque[CapturedLogEntry] = deque(maxlen=maxlen)
        self._lock = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            formatted = self.format(record)
            entry = CapturedLogEntry(
                timestamp=datetime.fromtimestamp(record.created, tz=timezone.utc),
                level=record.levelname,
                service=getattr(record, "service", "api"),
                logger_name=record.name,
                message=record.getMessage(),
                formatted=formatted,
            )
            with self._lock:
                self._entries.append(entry)
        except Exception:
            self.handleError(record)

    def recent_entries(self, limit: int = 50) -> list[CapturedLogEntry]:
        """Return up to `limit` most recent entries in chronological order."""
        with self._lock:
            items = list(self._entries)
        return items[-limit:]

    def clear(self) -> None:
        """Clear buffered entries (useful for isolated unit tests)."""
        with self._lock:
            self._entries.clear()


_RING_BUFFER = InMemoryLogRingBuffer(maxlen=500)


def get_log_ring_buffer() -> InMemoryLogRingBuffer:
    """Return the shared in-memory log ring buffer."""
    return _RING_BUFFER


class ServiceContextFilter(logging.Filter):
    """Attach a consistent service name to every log record."""

    def __init__(self, service_name: str = "api") -> None:
        super().__init__()
        self.service_name = service_name

    def filter(self, record: logging.LogRecord) -> bool:
        if not hasattr(record, "service"):
            record.service = self.service_name
        return True


class SensitiveDataFilter(logging.Filter):
    """Redact known secrets and credential patterns from log messages."""

    def __init__(self, secrets: tuple[str, ...] = ()) -> None:
        super().__init__()
        self._secrets = tuple(s for s in secrets if s)

    def _redact(self, text: str) -> str:
        return sanitize_text(text, secrets=self._secrets)

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        redacted = self._redact(message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


def configure_logging(
    log_level: str = "INFO",
    log_file: str | None = None,
    service_name: str = "api",
    secrets: tuple[str, ...] = (),
) -> logging.Logger:
    """Configure application logging for stdout, ring buffer, and optional rotating log file."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    formatter = logging.Formatter(fmt=LOG_FORMAT, datefmt=LOG_DATE_FORMAT)

    service_filter = ServiceContextFilter(service_name=service_name)
    secret_filter = SensitiveDataFilter(secrets=secrets)

    root_logger = logging.getLogger("sentri_ops")
    root_logger.setLevel(level)
    root_logger.propagate = False

    # Clear existing handlers to avoid duplicate lines during reloads or tests.
    root_logger.handlers.clear()

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setLevel(level)
    stream_handler.setFormatter(formatter)
    stream_handler.addFilter(service_filter)
    stream_handler.addFilter(secret_filter)
    root_logger.addHandler(stream_handler)

    _RING_BUFFER.setLevel(level)
    _RING_BUFFER.setFormatter(formatter)
    _RING_BUFFER.filters.clear()
    _RING_BUFFER.addFilter(service_filter)
    _RING_BUFFER.addFilter(secret_filter)
    root_logger.addHandler(_RING_BUFFER)

    if log_file:
        try:
            log_path = Path(log_file)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = RotatingFileHandler(
                log_path,
                maxBytes=5 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            file_handler.setLevel(level)
            file_handler.setFormatter(formatter)
            file_handler.addFilter(service_filter)
            file_handler.addFilter(secret_filter)
            root_logger.addHandler(file_handler)
        except OSError as exc:
            root_logger.warning(
                "File logging disabled because log path could not be opened (%s)",
                type(exc).__name__,
            )

    return root_logger


def get_logger(name: str = "sentri_ops") -> logging.Logger:
    """Return an application logger under the sentri_ops hierarchy."""
    if not name.startswith("sentri_ops"):
        return logging.getLogger(f"sentri_ops.{name}")
    return logging.getLogger(name)
