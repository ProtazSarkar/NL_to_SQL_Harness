"""Thread-safe ephemeral store for VerificationRun objects."""

from __future__ import annotations

import threading
import time

from app.runs.models import VerificationRun


class RunNotFoundError(KeyError):
    """Raised when a run_id does not exist or belongs to another session/connection."""


class RunStore:
    """In-memory store keyed by run_id with strict session + connection ownership."""

    def __init__(self) -> None:
        self._runs: dict[str, VerificationRun] = {}
        self._lock = threading.RLock()

    def save(self, run: VerificationRun) -> VerificationRun:
        run.updated_at = time.time()
        with self._lock:
            self._runs[run.run_id] = run
        return run

    def get(self, *, session_id: str, connection_id: str, run_id: str) -> VerificationRun:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None or run.session_id != session_id or run.connection_id != connection_id:
                raise RunNotFoundError("Verification run not found or access denied.")
            return run

    def list_for_connection(self, *, session_id: str, connection_id: str) -> list[VerificationRun]:
        with self._lock:
            items = [
                r
                for r in self._runs.values()
                if r.session_id == session_id and r.connection_id == connection_id
            ]
        items.sort(key=lambda r: r.created_at, reverse=True)
        return items

    def clear_for_connection(self, connection_id: str) -> None:
        with self._lock:
            for run_id in [k for k, v in self._runs.items() if v.connection_id == connection_id]:
                self._runs.pop(run_id, None)
