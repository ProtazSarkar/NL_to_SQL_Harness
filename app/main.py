"""FastAPI application entrypoint with redaction filter, idle reaper, and static UI."""

from __future__ import annotations

import asyncio
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api import connections, history, query, runs, tools
from app.api.deps import AppContainer
from app.config import Settings, get_settings
from app.logging_config import configure_logging, extract_error_origin, get_logger, request_id_var
from app.security.redact import mask_dsn_preview, redact_text, sanitize_error

STATIC_DIR = Path(__file__).parent / "static"
logger = get_logger(__name__)


def _configure_logging(settings: Settings) -> None:
    configure_logging(
        level=settings.log_level,
        log_format=settings.log_format,
        log_file=settings.log_file,
    )


def create_app(
    settings: Settings | None = None,
    *,
    container: AppContainer | None = None,
) -> FastAPI:
    resolved_settings = settings or get_settings()
    _configure_logging(resolved_settings)
    resolved_container = container or AppContainer.create(resolved_settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        stop_event = asyncio.Event()

        async def _reaper() -> None:
            while not stop_event.is_set():
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=60.0)
                except asyncio.TimeoutError:
                    resolved_container.connections.reap_idle_connections()
                    resolved_container.approvals.purge_expired()

        task = asyncio.create_task(_reaper())
        try:
            yield
        finally:
            stop_event.set()
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            resolved_container.connections.shutdown_all()

    app = FastAPI(
        title=resolved_settings.app_name,
        version="0.1.0",
        description=(
            "Security-first NL-to-SQL harness with isolated synthetic test-case sandbox, "
            "two-stage HITL verification, sqlglot AST guardrails, and pluggable ToolRegistry."
        ),
        lifespan=lifespan,
    )
    app.state.container = resolved_container

    @app.middleware("http")
    async def request_logging_middleware(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID") or secrets.token_hex(4)
        token = request_id_var.set(req_id)
        started = time.perf_counter()
        client_host = request.client.host if request.client else "-"
        try:
            response = await call_next(request)
        except Exception:
            duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
            logger.exception(
                "Unhandled error on %s %s (client=%s, %.2fms)",
                request.method,
                request.url.path,
                client_host,
                duration_ms,
            )
            request_id_var.reset(token)
            raise
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        response.headers["X-Request-ID"] = req_id
        log_fn = (
            logger.error
            if response.status_code >= 500
            else logger.warning
            if response.status_code >= 400
            else logger.info
        )
        log_fn(
            "%s %s -> %d (%.2fms, client=%s)",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
            client_host,
        )
        request_id_var.reset(token)
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        req_id = request_id_var.get("-")
        issues = []
        for err in exc.errors():
            loc = ".".join(str(p) for p in err.get("loc", []))
            msg = redact_text(str(err.get("msg", "invalid value")))
            issues.append(f"{loc}: {msg}")
        summary = "; ".join(issues) or "Invalid request payload."
        logger.warning(
            "VALIDATION 422 on %s %s | field_errors=%s",
            request.method,
            request.url.path,
            summary,
        )
        return JSONResponse(
            status_code=422,
            content={"detail": summary, "errors": exc.errors(), "request_id": req_id},
            headers={"X-Request-ID": req_id},
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        req_id = request_id_var.get("-")
        origin = extract_error_origin(exc)
        safe_detail = redact_text(str(exc.detail))
        log_fn = logger.error if exc.status_code >= 500 else logger.warning
        log_fn(
            "ERROR %d on %s %s | origin=%s | detail=%s",
            exc.status_code,
            request.method,
            request.url.path,
            origin,
            safe_detail,
            exc_info=(exc if exc.status_code >= 500 else None),
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": safe_detail, "request_id": req_id, "origin": origin},
            headers={"X-Request-ID": req_id},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        req_id = request_id_var.get("-")
        origin = extract_error_origin(exc)
        logger.exception(
            "UNHANDLED 500 on %s %s | origin=%s | error=%s",
            request.method,
            request.url.path,
            origin,
            sanitize_error(exc),
        )
        return JSONResponse(
            status_code=500,
            content={
                "detail": f"Internal server error (request_id={req_id}). Check server logs.",
                "request_id": req_id,
                "origin": origin,
            },
            headers={"X-Request-ID": req_id},
        )

    app.include_router(connections.router)
    app.include_router(runs.router)
    app.include_router(query.router)
    app.include_router(history.router)
    app.include_router(tools.router)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(status_code=204)

    @app.get("/api/health", tags=["health"])
    def health() -> dict[str, Any]:
        c: AppContainer = app.state.container
        default_dsn = c.settings.default_database_url.strip()
        return {
            "status": "ok",
            "app": c.settings.app_name,
            "llm_provider": c.llm.provider_name,
            "llm_model": c.llm.model_name,
            "sandbox_parity_mode": c.sandbox_verifier.parity_mode,
            "sandbox_engine": c.sandbox_verifier.engine_name,
            "allow_private_db_hosts": c.settings.allow_private_db_hosts,
            "registered_tools": len(c.tools.list_tools()),
            "has_default_database": bool(default_dsn),
            "default_database_preview": mask_dsn_preview(default_dsn) if default_dsn else None,
        }

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
