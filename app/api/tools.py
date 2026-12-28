"""ToolRegistry inspection and invocation endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, ValidationError

from app.adapters.base import DatabaseExecutionError
from app.api.deps import enforce_rate_limit, get_container, require_session
from app.connections.manager import ConnectionNotFoundError
from app.security.session import SessionInfo
from app.tools.base import ToolPolicyError

router = APIRouter(tags=["tools"])


class ToolInvokeRequest(BaseModel):
    args: dict[str, Any] = Field(default_factory=dict)


@router.get("/api/tools")
def list_registered_tools(request: Request) -> dict[str, Any]:
    container = get_container(request)
    return {"tools": container.tools.list_tools()}


@router.post("/api/connections/{connection_id}/tools/{tool_name}")
def invoke_tool(
    connection_id: str,
    tool_name: str,
    payload: ToolInvokeRequest,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    enforce_rate_limit(request, session)
    container = get_container(request)
    try:
        ctx = container.connections.get_context(session.session_id, connection_id)
        result = container.tools.execute(tool_name, payload.args, ctx)
    except ConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ToolPolicyError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=exc.errors()) from exc
    except DatabaseExecutionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"tool": tool_name, "result": result}
