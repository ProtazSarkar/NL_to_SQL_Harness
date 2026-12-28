"""Opaque server-side session manager and sliding-window rate limiter."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field


@dataclass
class SessionInfo:
    """Server-side session metadata (stores token hash only, never raw token)."""

    session_id: str
    token_hash: str
    created_at: float = field(default_factory=time.time)
    last_seen_at: float = field(default_factory=time.time)


class SessionManager:
    """Creates and verifies opaque session tokens bound to connections and runs."""

    def __init__(self) -> None:
        self._by_id: dict[str, SessionInfo] = {}
        self._id_by_hash: dict[str, str] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _hash_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def create_session(self) -> tuple[SessionInfo, str]:
        """Return (SessionInfo, raw_token). Caller sets raw_token as cookie/header."""
        raw_token = secrets.token_urlsafe(32)
        token_hash = self._hash_token(raw_token)
        session_id = secrets.token_hex(16)
        info = SessionInfo(session_id=session_id, token_hash=token_hash)
        with self._lock:
            self._by_id[session_id] = info
            self._id_by_hash[token_hash] = session_id
        return info, raw_token

    def verify_session(self, raw_token: str | None) -> SessionInfo | None:
        if not raw_token:
            return None
        candidate_hash = self._hash_token(raw_token)
        with self._lock:
            session_id = self._id_by_hash.get(candidate_hash)
            if not session_id:
                return None
            info = self._by_id.get(session_id)
            if info is None:
                return None
            if not hmac.compare_digest(info.token_hash, candidate_hash):
                return None
            info.last_seen_at = time.time()
            return info

    def revoke_session(self, session_id: str) -> None:
        with self._lock:
            info = self._by_id.pop(session_id, None)
            if info is not None:
                self._id_by_hash.pop(info.token_hash, None)


class RateLimiter:
    """Thread-safe sliding-window rate limiter keyed by session ID."""

    def __init__(self, max_requests: int = 30, window_seconds: float = 60.0) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.RLock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                return False
            bucket.append(now)
            return True
