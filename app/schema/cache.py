"""Thread-safe per-connection schema snapshot cache."""

from __future__ import annotations

import threading
import time

from app.schema.models import SchemaGraph


class SchemaCache:
    """Caches introspected SchemaGraph objects strictly per connection_id."""

    def __init__(self, ttl_seconds: float = 900.0) -> None:
        self._ttl_seconds = ttl_seconds
        self._entries: dict[str, tuple[float, SchemaGraph]] = {}
        self._lock = threading.RLock()

    def get(self, connection_id: str) -> SchemaGraph | None:
        with self._lock:
            entry = self._entries.get(connection_id)
            if entry is None:
                return None
            stored_at, graph = entry
            if (time.time() - stored_at) > self._ttl_seconds:
                self._entries.pop(connection_id, None)
                return None
            return graph

    def set(self, connection_id: str, graph: SchemaGraph) -> None:
        with self._lock:
            self._entries[connection_id] = (time.time(), graph)

    def invalidate(self, connection_id: str) -> None:
        with self._lock:
            self._entries.pop(connection_id, None)
