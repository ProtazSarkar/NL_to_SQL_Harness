"""Credential and DSN redaction utilities for logs and error responses."""

from __future__ import annotations

import logging
import re
from urllib.parse import urlsplit

_DSN_PATTERN = re.compile(
    r"(?i)\b(postgres(?:ql)?(?:\+[a-z0-9_]+)?://)([^\s/@]+@)([^\s'\"`]+)"
)
_KV_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|authorization)\s*([=:])\s*(['\"]?)([^\s,;'\"]+)\3"
)
_BEARER_PATTERN = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]+")
_API_KEY_PATTERN = re.compile(r"\b(?:gsk_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_\-]{16,}|AIza[A-Za-z0-9_\-]{20,})")


def redact_text(text: str) -> str:
    """Scrub database credentials, bearer tokens, API keys, and key-value secrets."""
    if not text:
        return text
    cleaned = _DSN_PATTERN.sub(r"\1***:***@\3", text)
    cleaned = _KV_SECRET_PATTERN.sub(r"\1\2***", cleaned)
    cleaned = _BEARER_PATTERN.sub("Bearer ***", cleaned)
    cleaned = _API_KEY_PATTERN.sub("***API_KEY***", cleaned)
    return cleaned


def sanitize_error(exc: Exception, max_length: int = 400) -> str:
    """Convert an exception into a safe, redacted message suitable for API responses."""
    raw = f"{type(exc).__name__}: {exc}"
    cleaned = redact_text(raw)
    if len(cleaned) > max_length:
        return cleaned[: max_length - 3] + "..."
    return cleaned


def mask_dsn_preview(dsn: str) -> str:
    """Return a display-safe summary of a DSN with user and password redacted."""
    try:
        parts = urlsplit(dsn)
        host = parts.hostname or "unknown"
        port = f":{parts.port}" if parts.port else ""
        dbname = parts.path.lstrip("/") or "default"
        scheme = parts.scheme or "postgresql"
        return f"{scheme}://***:***@{host}{port}/{dbname}"
    except Exception:
        return "postgresql://***:***@unknown/unknown"


class RedactionFilter(logging.Filter):
    """Logging filter that strips DSNs and secret tokens from every log record."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        redacted = redact_text(rendered)
        if redacted != rendered:
            record.msg = redacted
            record.args = ()
        if record.exc_info and record.exc_info[1] is not None:
            record.exc_text = redact_text(str(record.exc_info[1]))
        return True
