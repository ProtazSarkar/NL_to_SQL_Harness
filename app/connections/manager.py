"""Ephemeral session-scoped connection manager with SSRF checks and idle TTL reaping."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from app.adapters.base import DatabaseAdapter
from app.adapters.postgres import PostgresAdapter
from app.config import Settings
from app.logging_config import get_logger
from app.policies.models import OperationPolicy
from app.schema.cache import SchemaCache
from app.schema.models import SchemaGraph
from app.security.redact import mask_dsn_preview
from app.security.ssrf import ResolvedDSN, SSRFGuard
from app.security.vault import CredentialVault


class ConnectionErrorBase(RuntimeError):
    """Base error for connection manager operations."""


class ConnectionNotFoundError(ConnectionErrorBase):
    """Raised when a connection_id does not exist or belongs to another session."""


class ConnectionLimitError(ConnectionErrorBase):
    """Raised when per-session or global connection caps are exceeded."""


@dataclass
class ConnectionContext:
    """Isolated runtime state for one active user database connection."""

    connection_id: str
    session_id: str
    dialect: str
    dsn_preview: str
    sslmode: str
    adapter: DatabaseAdapter
    policy: OperationPolicy
    created_at: float = field(default_factory=time.time)
    last_used_at: float = field(default_factory=time.time)


AdapterFactory = Callable[[ResolvedDSN], DatabaseAdapter]


class ConnectionManager:
    """Manages ephemeral encrypted DB URLs, isolated adapters, schema cache, and cleanup."""

    _logger = get_logger(__name__)

    def __init__(
        self,
        settings: Settings,
        *,
        ssrf_guard: SSRFGuard | None = None,
        vault: CredentialVault | None = None,
        schema_cache: SchemaCache | None = None,
        adapter_factory: AdapterFactory | None = None,
        on_disconnect: Callable[[str], None] | None = None,
    ) -> None:
        self._settings = settings
        self._ssrf_guard = ssrf_guard or SSRFGuard()
        self._vault = vault or CredentialVault()
        self._schema_cache = schema_cache or SchemaCache()
        self._adapter_factory = adapter_factory or (lambda resolved: PostgresAdapter(resolved))
        self._on_disconnect = on_disconnect
        self._contexts: dict[str, ConnectionContext] = {}
        self._lock = threading.RLock()

    @property
    def schema_cache(self) -> SchemaCache:
        return self._schema_cache

    def connect(
        self,
        *,
        session_id: str,
        dsn: str,
        sslmode: str | None = None,
        initial_policy: OperationPolicy | None = None,
    ) -> tuple[ConnectionContext, SchemaGraph]:
        with self._lock:
            session_count = sum(1 for c in self._contexts.values() if c.session_id == session_id)
            if session_count >= self._settings.max_connections_per_session:
                raise ConnectionLimitError(
                    f"Session connection limit reached ({self._settings.max_connections_per_session})."
                )
            if len(self._contexts) >= self._settings.max_total_connections:
                raise ConnectionLimitError("Server connection capacity reached. Try again later.")

        resolved = self._ssrf_guard.validate_and_resolve(
            dsn,
            allow_private=self._settings.allow_private_db_hosts,
            default_sslmode=self._settings.default_sslmode,
            override_sslmode=sslmode,
        )

        adapter = self._adapter_factory(resolved)
        try:
            adapter.ping()
            schema = adapter.introspect_schema()
        except Exception:
            adapter.dispose()
            raise

        connection_id = secrets.token_hex(12)
        policy = initial_policy.model_copy(deep=True) if initial_policy else OperationPolicy()
        self._vault.store(connection_id, dsn)
        self._schema_cache.set(connection_id, schema)

        ctx = ConnectionContext(
            connection_id=connection_id,
            session_id=session_id,
            dialect=adapter.dialect,
            dsn_preview=mask_dsn_preview(dsn),
            sslmode=resolved.sslmode,
            adapter=adapter,
            policy=policy,
        )
        with self._lock:
            self._contexts[connection_id] = ctx
        self._logger.info(
            "Connected conn=%s dialect=%s target=%s sslmode=%s tables=%d",
            connection_id,
            ctx.dialect,
            ctx.dsn_preview,
            ctx.sslmode,
            len(schema.tables),
        )
        if len(schema.tables) == 0:
            self._logger.warning(
                "Connected DB %s has 0 accessible tables/views — seed data or grant schema access before running queries.",
                ctx.dsn_preview,
            )
        return ctx, schema

    def get_context(self, session_id: str, connection_id: str) -> ConnectionContext:
        with self._lock:
            ctx = self._contexts.get(connection_id)
            if ctx is None or ctx.session_id != session_id:
                raise ConnectionNotFoundError("Connection not found or access denied.")
            ctx.last_used_at = time.time()
            return ctx

    def get_schema(self, session_id: str, connection_id: str, *, refresh: bool = False) -> SchemaGraph:
        ctx = self.get_context(session_id, connection_id)
        if not refresh:
            cached = self._schema_cache.get(connection_id)
            if cached is not None:
                return cached
        schema = ctx.adapter.introspect_schema()
        self._schema_cache.set(connection_id, schema)
        return schema

    def update_policy(self, session_id: str, connection_id: str, new_policy: OperationPolicy) -> ConnectionContext:
        with self._lock:
            ctx = self.get_context(session_id, connection_id)
            ctx.policy = new_policy
            return ctx

    def disconnect(self, session_id: str, connection_id: str) -> None:
        with self._lock:
            ctx = self._contexts.get(connection_id)
            if ctx is None or ctx.session_id != session_id:
                raise ConnectionNotFoundError("Connection not found or access denied.")
            self._contexts.pop(connection_id, None)
        self._dispose_context(ctx)

    def _dispose_context(self, ctx: ConnectionContext) -> None:
        self._logger.info("Disposing connection conn=%s target=%s", ctx.connection_id, ctx.dsn_preview)
        try:
            ctx.adapter.dispose()
        finally:
            self._vault.shred(ctx.connection_id)
            self._schema_cache.invalidate(ctx.connection_id)
            if self._on_disconnect is not None:
                self._on_disconnect(ctx.connection_id)

    def reap_idle_connections(self) -> int:
        now = time.time()
        ttl = self._settings.connection_idle_ttl_seconds
        expired: list[ConnectionContext] = []
        with self._lock:
            for conn_id, ctx in list(self._contexts.items()):
                if (now - ctx.last_used_at) > ttl:
                    expired.append(self._contexts.pop(conn_id))
        for ctx in expired:
            self._dispose_context(ctx)
        return len(expired)

    def shutdown_all(self) -> None:
        with self._lock:
            contexts = list(self._contexts.values())
            self._contexts.clear()
        for ctx in contexts:
            self._dispose_context(ctx)

    def list_for_session(self, session_id: str) -> list[ConnectionContext]:
        with self._lock:
            return [c for c in self._contexts.values() if c.session_id == session_id]
