"""In-memory HTTP 5xx request metrics tracker for Phase 2 incident detection."""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


@dataclass(frozen=True)
class Http5xxEvent:
    """Single HTTP 5xx response observation."""

    timestamp: datetime
    method: str
    path: str
    status_code: int


class RequestMetricsTracker:
    """Thread-safe bounded tracker recording HTTP 5xx responses."""

    def __init__(self, maxlen: int = 500) -> None:
        self._events: deque[Http5xxEvent] = deque(maxlen=maxlen)
        self._lock = threading.Lock()

    def record_response(self, method: str, path: str, status_code: int) -> None:
        """Record an HTTP response if its status code is 5xx."""
        if status_code < 500:
            return
        event = Http5xxEvent(
            timestamp=datetime.now(timezone.utc),
            method=method,
            path=path,
            status_code=status_code,
        )
        with self._lock:
            self._events.append(event)

    def recent_5xx(self, window_seconds: int, now: datetime | None = None) -> list[Http5xxEvent]:
        """Return HTTP 5xx events within the trailing time window."""
        reference = now or datetime.now(timezone.utc)
        cutoff = reference - timedelta(seconds=window_seconds)
        with self._lock:
            return [event for event in self._events if event.timestamp >= cutoff]

    def clear(self) -> None:
        """Reset recorded events (primarily for tests)."""
        with self._lock:
            self._events.clear()


_METRICS_TRACKER = RequestMetricsTracker()


def get_request_metrics() -> RequestMetricsTracker:
    """Return the shared RequestMetricsTracker singleton."""
    return _METRICS_TRACKER
