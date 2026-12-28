"""Connection, schema, and policy endpoints."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.adapters.base import DatabaseExecutionError
from app.api.deps import get_container, extract_session_token, require_session
from app.connections.manager import ConnectionLimitError, ConnectionNotFoundError
from app.policies.models import OperationPolicy, PolicyUpdate
from app.security.session import SessionInfo
from app.security.ssrf import SSRFValidationError

router = APIRouter(prefix="/api/connections", tags=["connections"])


class ConnectRequest(BaseModel):
    db_url: str = Field(..., min_length=1, max_length=2048)
    sslmode: Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"] | None = None
    policy: OperationPolicy | None = None


class DefaultConnectRequest(BaseModel):
    sslmode: Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"] | None = None
    policy: OperationPolicy | None = None


def _connect_with_dsn(
    *,
    dsn: str,
    sslmode: str | None,
    policy: OperationPolicy | None,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    container = get_container(request)
    existing_token = extract_session_token(request, container)
    session = container.sessions.verify_session(existing_token)
    created_token: str | None = None
    if session is None:
        session, created_token = container.sessions.create_session()
        response.set_cookie(
            key=container.settings.session_cookie_name,
            value=created_token,
            httponly=True,
            samesite="lax",
            secure=container.settings.session_cookie_secure,
        )

    try:
        ctx, schema = container.connections.connect(
            session_id=session.session_id,
            dsn=dsn,
            sslmode=sslmode,
            initial_policy=policy,
        )
    except SSRFValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ConnectionLimitError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
    except DatabaseExecutionError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    body: dict[str, Any] = {
        "connection_id": ctx.connection_id,
        "dialect": ctx.dialect,
        "dsn_preview": ctx.dsn_preview,
        "sslmode": ctx.sslmode,
        "policy": ctx.policy.model_dump(),
        "table_count": len(schema.tables),
        "tables": schema.table_names(),
        "sandbox_parity_mode": container.sandbox_verifier.parity_mode,
        "sandbox_engine": container.sandbox_verifier.engine_name,
    }
    if created_token is not None:
        body["session_token"] = created_token
    return body


@router.post("", status_code=status.HTTP_201_CREATED)
def connect_database(
    payload: ConnectRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    return _connect_with_dsn(
        dsn=payload.db_url,
        sslmode=payload.sslmode,
        policy=payload.policy,
        request=request,
        response=response,
    )


@router.post("/default", status_code=status.HTTP_201_CREATED)
def connect_default_database(
    payload: DefaultConnectRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Connect using the server-side .env DB URL without exposing credentials to the client."""
    container = get_container(request)
    dsn = container.settings.default_database_url.strip()
    if not dsn:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No default database URL is configured in .env.",
        )
    return _connect_with_dsn(
        dsn=dsn,
        sslmode=payload.sslmode,
        policy=payload.policy,
        request=request,
        response=response,
    )


@router.get("")
def list_connections(
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    container = get_container(request)
    contexts = container.connections.list_for_session(session.session_id)
    return {
        "connections": [
            {
                "connection_id": c.connection_id,
                "dialect": c.dialect,
                "dsn_preview": c.dsn_preview,
                "sslmode": c.sslmode,
                "policy": c.policy.model_dump(),
            }
            for c in contexts
        ]
    }


@router.get("/{connection_id}/schema")
def get_schema(
    connection_id: str,
    request: Request,
    refresh: bool = False,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    container = get_container(request)
    try:
        schema = container.connections.get_schema(
            session.session_id, connection_id, refresh=refresh
        )
    except ConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DatabaseExecutionError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    return schema.model_dump()


@router.get("/{connection_id}/policy")
def get_policy(
    connection_id: str,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    container = get_container(request)
    try:
        ctx = container.connections.get_context(session.session_id, connection_id)
    except ConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return ctx.policy.model_dump()


@router.patch("/{connection_id}/policy")
def update_policy(
    connection_id: str,
    payload: PolicyUpdate,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    container = get_container(request)
    try:
        ctx = container.connections.get_context(session.session_id, connection_id)
        updated = payload.apply_to(ctx.policy)
        container.connections.update_policy(session.session_id, connection_id, updated)
    except ConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return updated.model_dump()


@router.delete("/{connection_id}")
def disconnect_database(
    connection_id: str,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    container = get_container(request)
    try:
        container.connections.disconnect(session.session_id, connection_id)
    except ConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return {"disconnected": True, "connection_id": connection_id}
