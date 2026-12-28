"""Optional fast-lane read-only query endpoint."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.adapters.base import DatabaseExecutionError
from app.api.deps import enforce_rate_limit, get_container, require_session
from app.connections.manager import ConnectionNotFoundError
from app.llm.base import LLMProviderError
from app.pipeline.input_guard import InputValidationError
from app.pipeline.orchestrator import RunStateError
from app.security.session import SessionInfo

router = APIRouter(prefix="/api/connections/{connection_id}/query", tags=["quick-query"])


class QuickQueryRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=10_000)
    dry_run: bool = False


@router.post("")
def quick_read_query(
    connection_id: str,
    payload: QuickQueryRequest,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    enforce_rate_limit(request, session)
    container = get_container(request)
    try:
        ctx = container.connections.get_context(session.session_id, connection_id)
        schema = container.connections.get_schema(session.session_id, connection_id)
        outcome = container.orchestrator.quick_read_query(
            ctx, schema, payload.prompt, dry_run=payload.dry_run
        )
    except ConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (InputValidationError, RunStateError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except (LLMProviderError, DatabaseExecutionError) as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    return asdict(outcome)
