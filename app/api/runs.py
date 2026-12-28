"""Two-stage HITL sandbox verification run endpoints."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.adapters.base import DatabaseExecutionError
from app.api.deps import enforce_rate_limit, get_container, require_session
from app.connections.manager import ConnectionNotFoundError
from app.llm.base import LLMProviderError
from app.pipeline.input_guard import InputValidationError
from app.pipeline.orchestrator import RunStateError
from app.policies.approvals import ApprovalError
from app.runs.store import RunNotFoundError
from app.sandbox.models import TestCase
from app.security.session import SessionInfo

router = APIRouter(prefix="/api/connections/{connection_id}/runs", tags=["verification-runs"])


class CreateRunRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=10_000)


class UpdateTestsRequest(BaseModel):
    cases: list[TestCase]
    operation_intent: Literal["read", "write"] | None = None
    tables_used: list[str] | None = None


class ApplyRunRequest(BaseModel):
    approval_token: str = Field(..., min_length=1)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_run(
    connection_id: str,
    payload: CreateRunRequest,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    enforce_rate_limit(request, session)
    container = get_container(request)
    try:
        ctx = container.connections.get_context(session.session_id, connection_id)
        schema = container.connections.get_schema(session.session_id, connection_id)
        run = container.orchestrator.propose_test_cases(ctx, schema, payload.prompt)
    except ConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (InputValidationError, RunStateError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except LLMProviderError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    return run.model_dump()


@router.get("")
def list_runs(
    connection_id: str,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    container = get_container(request)
    try:
        container.connections.get_context(session.session_id, connection_id)
    except ConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    items = container.runs.list_for_connection(session_id=session.session_id, connection_id=connection_id)
    return {"runs": [r.model_dump() for r in items]}


@router.get("/{run_id}")
def get_run(
    connection_id: str,
    run_id: str,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    container = get_container(request)
    try:
        run = container.runs.get(
            session_id=session.session_id, connection_id=connection_id, run_id=run_id
        )
    except RunNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return run.model_dump()


@router.patch("/{run_id}/tests")
def update_tests(
    connection_id: str,
    run_id: str,
    payload: UpdateTestsRequest,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    container = get_container(request)
    try:
        ctx = container.connections.get_context(session.session_id, connection_id)
        schema = container.connections.get_schema(session.session_id, connection_id)
        run = container.orchestrator.update_test_cases(
            ctx,
            schema,
            run_id,
            cases=payload.cases,
            operation_intent=payload.operation_intent,
            tables_used=payload.tables_used,
        )
    except (ConnectionNotFoundError, RunNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RunStateError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return run.model_dump()


@router.post("/{run_id}/tests/approve")
def approve_tests(
    connection_id: str,
    run_id: str,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    """HITL Gate 1: validate and lock synthetic test cases before SQL generation."""
    container = get_container(request)
    try:
        ctx = container.connections.get_context(session.session_id, connection_id)
        schema = container.connections.get_schema(session.session_id, connection_id)
        run = container.orchestrator.approve_test_cases(ctx, schema, run_id)
    except (ConnectionNotFoundError, RunNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RunStateError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return run.model_dump()


@router.post("/{run_id}/verify")
def verify_run(
    connection_id: str,
    run_id: str,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    enforce_rate_limit(request, session)
    container = get_container(request)
    try:
        ctx = container.connections.get_context(session.session_id, connection_id)
        schema = container.connections.get_schema(session.session_id, connection_id)
        outcome = container.orchestrator.generate_and_verify(ctx, schema, run_id)
    except (ConnectionNotFoundError, RunNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RunStateError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except LLMProviderError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    body = outcome.run.model_dump()
    if outcome.approval_token is not None:
        body["approval_token"] = outcome.approval_token
    return body


@router.post("/{run_id}/apply")
def apply_run(
    connection_id: str,
    run_id: str,
    payload: ApplyRunRequest,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    """HITL Gate 2: execute exact sandbox-verified SQL on main DB using single-use token."""
    enforce_rate_limit(request, session)
    container = get_container(request)
    try:
        ctx = container.connections.get_context(session.session_id, connection_id)
        schema = container.connections.get_schema(session.session_id, connection_id)
        run = container.orchestrator.apply_to_main(
            ctx, schema, run_id, payload.approval_token
        )
    except (ConnectionNotFoundError, RunNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (RunStateError, ApprovalError) as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except DatabaseExecutionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return run.model_dump()


@router.post("/{run_id}/reject")
def reject_run(
    connection_id: str,
    run_id: str,
    request: Request,
    session: SessionInfo = Depends(require_session),
) -> dict[str, Any]:
    container = get_container(request)
    try:
        ctx = container.connections.get_context(session.session_id, connection_id)
        run = container.orchestrator.reject_run(ctx, run_id)
    except (ConnectionNotFoundError, RunNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return run.model_dump()
