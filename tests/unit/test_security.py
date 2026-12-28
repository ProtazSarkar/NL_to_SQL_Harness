"""Unit tests for redaction, SSRF guard, Fernet vault, and session auth."""

from __future__ import annotations

import logging
import socket

import pytest

from app.security.redact import RedactionFilter, mask_dsn_preview, redact_text, sanitize_error
from app.security.session import RateLimiter, SessionManager
from app.security.ssrf import SSRFGuard, SSRFValidationError
from app.security.vault import CredentialVault


def _fake_resolver(mapping: dict[str, list[str]]):
    def _resolve(host: str, port: int):
        if host not in mapping:
            raise socket.gaierror("not found")
        return [
            (socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
            for ip in mapping[host]
        ]

    return _resolve


def test_redact_text_and_log_filter():
    secret_msg = "Failed connecting to postgresql://alice:s3cr3t@db.example.com:5432/prod password=abc123 Bearer tok_xyz"
    cleaned = redact_text(secret_msg)
    assert "s3cr3t" not in cleaned
    assert "abc123" not in cleaned
    assert "tok_xyz" not in cleaned
    assert "postgresql://***:***@db.example.com:5432/prod" in cleaned

    record = logging.LogRecord("t", logging.ERROR, "", 1, "dsn=%s", ("postgres://u:p@h/d",), None)
    assert RedactionFilter().filter(record) is True
    assert "u:p" not in record.getMessage()

    preview = mask_dsn_preview("postgresql://admin:hunter2@db.prod.io:5432/analytics")
    assert preview == "postgresql://***:***@db.prod.io:5432/analytics"
    assert "hunter2" not in sanitize_error(RuntimeError("bad dsn postgresql://a:b@h/db"))


def test_ssrf_blocks_schemes_params_and_private_ips():
    guard = SSRFGuard(
        resolver=_fake_resolver(
            {
                "public.db": ["93.184.216.34"],
                "internal.db": ["10.0.0.5"],
                "meta.db": ["169.254.169.254"],
                "mapped.db": ["::ffff:127.0.0.1"],
                "local.db": ["127.0.0.1"],
            }
        )
    )

    # Unsupported scheme
    with pytest.raises(SSRFValidationError):
        guard.validate_and_resolve("sqlite:///etc/passwd")

    # Blocked libpq params
    for bad_param in ("options=-c+log_statement=all", "passfile=/etc/shadow", "sslkey=/tmp/k", "hostaddr=127.0.0.1"):
        with pytest.raises(SSRFValidationError):
            guard.validate_and_resolve(f"postgresql://u:p@public.db:5432/app?{bad_param}")

    # Private / loopback / mapped IPv6 blocked when allow_private=False
    for host in ("internal.db", "meta.db", "mapped.db", "local.db"):
        with pytest.raises(SSRFValidationError):
            guard.validate_and_resolve(f"postgresql://u:p@{host}:5432/app", allow_private=False)

    # Metadata stays blocked EVEN when allow_private=True
    with pytest.raises(SSRFValidationError):
        guard.validate_and_resolve("postgresql://u:p@meta.db:5432/app", allow_private=True)

    # Localhost allowed only when allow_private=True
    resolved_local = guard.validate_and_resolve("postgresql://u:p@local.db:5432/app", allow_private=True)
    assert resolved_local.resolved_ip == "127.0.0.1"

    # Public hostname pins hostaddr while preserving host for TLS SNI
    resolved_pub = guard.validate_and_resolve("postgresql://u:p@public.db:5432/app")
    params = guard.pin_connection_params(resolved_pub)
    assert params["host"] == "public.db"
    assert params["hostaddr"] == "93.184.216.34"
    assert params["sslmode"] == "require"


def test_vault_and_session_manager():
    vault = CredentialVault()
    vault.store("c1", "postgresql://u:secret@db.example.com/app")
    assert vault.retrieve("c1") == "postgresql://u:secret@db.example.com/app"
    vault.shred("c1")
    assert vault.active_count() == 0
    with pytest.raises(KeyError):
        vault.retrieve("c1")

    sm = SessionManager()
    info, raw = sm.create_session()
    assert sm.verify_session(raw) is not None
    assert sm.verify_session("wrong-token") is None
    sm.revoke_session(info.session_id)
    assert sm.verify_session(raw) is None

    rl = RateLimiter(max_requests=2, window_seconds=60)
    assert rl.allow("s1") is True
    assert rl.allow("s1") is True
    assert rl.allow("s1") is False
