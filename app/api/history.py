"""Audit history endpoint."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.api.deps import get_container, require_session
from app.connections.manager import ConnectionNotFoundError
from app.security.session import SessionInfo

router = APIRouter(prefix="/api/connections/{connection_id}/history", tags=["audit"])


@router.get("")
def list_history(
    connection_id: str,
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    container = get_container(request)
    try:
        container.connections.get_context(session.session_id, connection_id)
    except ConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    events = container.audit.list_for_connection(connection_id, limit=limit, offset=offset)
    return {"events": [e.model_dump() for e in events]}
