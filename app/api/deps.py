"""Dependency container and session/rate-limit dependencies for FastAPI."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import HTTPException, Request, status

from app.audit.store import AuditStore
from app.config import Settings
from app.connections.manager import ConnectionManager
from app.llm.base import LLMProvider
from app.llm.factory import LLMFactory
from app.pipeline.ast_guard import ASTGuard
from app.pipeline.orchestrator import NLToSQLOrchestrator
from app.policies.approvals import ApprovalStore
from app.runs.store import RunStore
from app.sandbox.engine import SandboxEngine, build_sandbox_engine
from app.sandbox.verifier import SandboxVerifier
from app.security.session import RateLimiter, SessionInfo, SessionManager
from app.security.ssrf import SSRFGuard
from app.security.vault import CredentialVault
from app.tools.base import ToolRegistry
from app.tools.builtins import build_default_tool_registry


@dataclass
class AppContainer:
    """Wires all harness services together without global mutable singletons."""

    settings: Settings
    sessions: SessionManager
    rate_limiter: RateLimiter
    connections: ConnectionManager
    runs: RunStore
    approvals: ApprovalStore
    audit: AuditStore
    llm: LLMProvider
    ast_guard: ASTGuard
    sandbox_verifier: SandboxVerifier
    orchestrator: NLToSQLOrchestrator
    tools: ToolRegistry

    @classmethod
    def create(
        cls,
        settings: Settings,
        *,
        llm: LLMProvider | None = None,
        sandbox_engine: SandboxEngine | None = None,
        ssrf_guard: SSRFGuard | None = None,
        adapter_factory=None,
    ) -> "AppContainer":
        sessions = SessionManager()
        rate_limiter = RateLimiter(max_requests=settings.rate_limit_requests_per_minute)
        vault = CredentialVault()
        runs = RunStore()
        approvals = ApprovalStore(default_ttl_seconds=settings.approval_ttl_seconds)
        audit = AuditStore()

        def _cleanup_connection(connection_id: str) -> None:
            approvals.revoke_for_connection(connection_id)
            runs.clear_for_connection(connection_id)
            audit.clear_for_connection(connection_id)

        connections = ConnectionManager(
            settings,
            ssrf_guard=ssrf_guard,
            vault=vault,
            adapter_factory=adapter_factory,
            on_disconnect=_cleanup_connection,
        )
        resolved_llm = llm or LLMFactory.create(settings)
        ast_guard = ASTGuard()
        resolved_sandbox = sandbox_engine or build_sandbox_engine(settings)
        sandbox_verifier = SandboxVerifier(resolved_sandbox, ast_guard=ast_guard)
        orchestrator = NLToSQLOrchestrator(
            settings=settings,
            llm=resolved_llm,
            sandbox_verifier=sandbox_verifier,
            run_store=runs,
            approval_store=approvals,
            audit_store=audit,
            ast_guard=ast_guard,
        )
        tools = build_default_tool_registry(connections.schema_cache, audit, ast_guard)
        return cls(
            settings=settings,
            sessions=sessions,
            rate_limiter=rate_limiter,
            connections=connections,
            runs=runs,
            approvals=approvals,
            audit=audit,
            llm=resolved_llm,
            ast_guard=ast_guard,
            sandbox_verifier=sandbox_verifier,
            orchestrator=orchestrator,
            tools=tools,
        )


def get_container(request: Request) -> AppContainer:
    return request.app.state.container


def extract_session_token(request: Request, container: AppContainer) -> str | None:
    header_token = request.headers.get("X-Session-Token")
    if header_token:
        return header_token.strip()
    return request.cookies.get(container.settings.session_cookie_name)


def require_session(request: Request) -> SessionInfo:
    container = get_container(request)
    token = extract_session_token(request, container)
    info = container.sessions.verify_session(token)
    if info is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid session. Connect to a database first.",
        )
    return info


def enforce_rate_limit(request: Request, session: SessionInfo) -> None:
    container = get_container(request)
    if not container.rate_limiter.allow(session.session_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please wait briefly before retrying.",
        )
