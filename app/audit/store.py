"""Ephemeral in-memory session audit store (never records DB credentials)."""

from __future__ import annotations

import secrets
import threading
import time
from typing import Literal

from pydantic import BaseModel, Field

from app.security.redact import redact_text

AuditStatus = Literal[
    "draft_tests",
    "tests_approved",
    "sandbox_passed",
    "sandbox_failed",
    "awaiting_main_approval",
    "executed",
    "blocked",
    "rejected",
    "expired",
    "failed",
    "tool_called",
]


class AuditEvent(BaseModel):
    """Immutable audit record for one harness action or query lifecycle step."""

    event_id: str = Field(default_factory=lambda: secrets.token_hex(8))
    timestamp: float = Field(default_factory=time.time)
    connection_id: str
    run_id: str | None = None
    event_type: str
    status: AuditStatus
    prompt: str = ""
    sql: str = ""
    operation: str = ""
    sql_hash: str | None = None
    test_suite_hash: str | None = None
    row_count: int | None = None
    duration_ms: float | None = None
    error: str | None = None


class AuditStore:
    """Thread-safe in-memory per-connection audit trail with redaction."""

    def __init__(self, max_events_per_connection: int = 500) -> None:
        self._max_events = max_events_per_connection
        self._events: dict[str, list[AuditEvent]] = {}
        self._lock = threading.RLock()

    def record(self, event: AuditEvent) -> AuditEvent:
        safe_event = event.model_copy(
            update={
                "prompt": redact_text(event.prompt),
                "sql": redact_text(event.sql),
                "error": redact_text(event.error) if event.error else None,
            }
        )
        with self._lock:
            bucket = self._events.setdefault(safe_event.connection_id, [])
            bucket.append(safe_event)
            if len(bucket) > self._max_events:
                del bucket[:-self._max_events]
        return safe_event

    def list_for_connection(
        self,
        connection_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditEvent]:
        with self._lock:
            bucket = list(reversed(self._events.get(connection_id, [])))
        return bucket[offset : offset + limit]

    def clear_for_connection(self, connection_id: str) -> None:
        with self._lock:
            self._events.pop(connection_id, None)
