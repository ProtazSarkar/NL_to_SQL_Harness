"""Structured, secret-redacting application logging with exact error-origin tracing."""

from __future__ import annotations

import contextvars
import datetime as dt
import json
import logging
import sys
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Literal

from app.security.redact import RedactionFilter, redact_text

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")

_CONFIGURED = False
_PROJECT_ROOT = Path(__file__).resolve().parent.parent

_ANSI_RESET = "\x1b[0m"
_ANSI_DIM = "\x1b[2m"
_ANSI_LEVEL = {
    "DEBUG": "\x1b[36m",     # cyan
    "INFO": "\x1b[32m",      # green
    "WARNING": "\x1b[33m",   # yellow
    "ERROR": "\x1b[31m",     # red
    "CRITICAL": "\x1b[1;31m",  # bold red
}


def extract_error_origin(exc: BaseException | None) -> str:
    """Return the deepest frame inside `app/` plus exception class for fast debugging.

    Walks `__cause__` / `__context__` so chained `raise HTTPException(...) from err`
    points straight to the original line that raised the underlying error.
    """
    if exc is None:
        return "unknown"

    # Follow explicit cause chain to the root application error.
    target: BaseException = exc
    seen: set[int] = set()
    while id(target) not in seen:
        seen.add(id(target))
        next_exc = target.__cause__ or (
            target.__context__ if not getattr(target, "__suppress_context__", False) else None
        )
        if next_exc is None:
            break
        target = next_exc

    tb_frames = traceback.extract_tb(target.__traceback__) if target.__traceback__ else []
    chosen = None
    for frame in reversed(tb_frames):
        norm = frame.filename.replace("\\", "/")
        if "/app/" in norm and "/.venv/" not in norm and "site-packages" not in norm:
            chosen = frame
            break
    if chosen is None and tb_frames:
        chosen = tb_frames[-1]

    exc_type = type(target).__name__
    if chosen is None:
        return exc_type

    try:
        rel_path = str(Path(chosen.filename).resolve().relative_to(_PROJECT_ROOT)).replace("\\", "/")
    except Exception:
        rel_path = Path(chosen.filename).name
    return f"{rel_path}:{chosen.lineno} in {chosen.name}() [{exc_type}]"


def _local_timestamp(created: float) -> str:
    local_dt = dt.datetime.fromtimestamp(created).astimezone()
    offset = local_dt.strftime("%z")
    tz = f"{offset[:3]}:{offset[3:]}" if len(offset) == 5 else offset
    return local_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + tz


class _RequestContextFilter(logging.Filter):
    """Attaches the active request_id from contextvars to every log record."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id_var.get("-")
        return True


class _TextFormatter(logging.Formatter):
    """Readable debug-friendly formatter showing timestamp, level, req ID, source location, and msg."""

    def __init__(self, *, use_color: bool = False) -> None:
        super().__init__()
        self._use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        ts = _local_timestamp(record.created)
        req_id = getattr(record, "request_id", "-")
        try:
            rel_file = str(Path(record.pathname).resolve().relative_to(_PROJECT_ROOT)).replace("\\", "/")
        except Exception:
            rel_file = record.filename
        location = f"{rel_file}:{record.lineno}:{record.funcName}"
        msg = redact_text(record.getMessage())

        if self._use_color:
            lvl_color = _ANSI_LEVEL.get(record.levelname, "")
            line = (
                f"{_ANSI_DIM}{ts}{_ANSI_RESET} | "
                f"{lvl_color}{record.levelname:<7}{_ANSI_RESET} | "
                f"req={req_id} | "
                f"{_ANSI_DIM}{location}{_ANSI_RESET} | "
                f"{msg}"
            )
        else:
            line = f"{ts} | {record.levelname:<7} | req={req_id} | {location} | {msg}"

        if record.exc_info:
            exc_text = self.formatException(record.exc_info)
            line += "\n" + redact_text(exc_text)
        return line


class _JsonFormatter(logging.Formatter):
    """Structured JSON formatter suitable for log aggregators."""

    def format(self, record: logging.LogRecord) -> str:
        try:
            rel_file = str(Path(record.pathname).resolve().relative_to(_PROJECT_ROOT)).replace("\\", "/")
        except Exception:
            rel_file = record.filename
        payload: dict[str, object] = {
            "ts": _local_timestamp(record.created),
            "level": record.levelname,
            "request_id": getattr(record, "request_id", "-"),
            "source": f"{rel_file}:{record.lineno}:{record.funcName}",
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(
    *,
    level: str = "INFO",
    log_format: Literal["text", "json"] = "text",
    log_file: str = "logs/app.log",
    force: bool = False,
) -> logging.Logger:
    """Configure colored TTY console + plain rotating file logging with secret redaction."""
    global _CONFIGURED
    app_logger = logging.getLogger("nl2sql")
    if _CONFIGURED and not force:
        return app_logger

    resolved_level = getattr(logging, (level or "INFO").upper(), logging.INFO)
    is_tty = hasattr(sys.stderr, "isatty") and sys.stderr.isatty()
    console_formatter: logging.Formatter = (
        _JsonFormatter() if log_format == "json" else _TextFormatter(use_color=is_tty)
    )
    file_formatter: logging.Formatter = (
        _JsonFormatter() if log_format == "json" else _TextFormatter(use_color=False)
    )
    redactor = RedactionFilter()
    req_filter = _RequestContextFilter()

    app_logger.setLevel(resolved_level)
    app_logger.propagate = False
    if force:
        app_logger.handlers.clear()

    if not app_logger.handlers:
        console = logging.StreamHandler()
        console.setLevel(resolved_level)
        console.setFormatter(console_formatter)
        console.addFilter(req_filter)
        console.addFilter(redactor)
        app_logger.addHandler(console)

        if log_file and log_file.strip():
            try:
                path = Path(log_file.strip())
                path.parent.mkdir(parents=True, exist_ok=True)
                file_handler = RotatingFileHandler(
                    path,
                    maxBytes=5 * 1024 * 1024,
                    backupCount=3,
                    encoding="utf-8",
                )
                file_handler.setLevel(resolved_level)
                file_handler.setFormatter(file_formatter)
                file_handler.addFilter(req_filter)
                file_handler.addFilter(redactor)
                app_logger.addHandler(file_handler)
            except OSError as exc:
                app_logger.warning("Could not open log file '%s': %s", log_file, exc)

    root = logging.getLogger()
    if not any(isinstance(f, RedactionFilter) for f in root.filters):
        root.addFilter(redactor)
    for uv_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(uv_name)
        if not any(isinstance(f, RedactionFilter) for f in uv_logger.filters):
            uv_logger.addFilter(redactor)

    _CONFIGURED = True
    return app_logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under the `nl2sql` namespace."""
    clean = name.removeprefix("app.").strip() or "app"
    return logging.getLogger(f"nl2sql.{clean}")
