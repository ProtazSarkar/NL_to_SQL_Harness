"""Convenience launcher for the NL-to-SQL Harness server (API + Web UI)."""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
import threading
import time
import webbrowser

from app.config import get_settings
from app.security.redact import mask_dsn_preview

REQUIRED_MODULES = (
    "fastapi",
    "uvicorn",
    "pydantic",
    "pydantic_settings",
    "sqlalchemy",
    "sqlglot",
    "cryptography",
    "httpx",
)


def _check_environment(llm_provider: str) -> None:
    if sys.version_info < (3, 12):
        raise SystemExit(
            f"Python 3.12+ is required (found {sys.version_info.major}.{sys.version_info.minor})."
        )

    missing = [name for name in REQUIRED_MODULES if importlib.util.find_spec(name) is None]
    has_pg = (
        importlib.util.find_spec("psycopg") is not None
        or importlib.util.find_spec("psycopg2") is not None
    )
    if not has_pg:
        missing.append("psycopg (or psycopg2-binary)")
    if llm_provider in ("groq", "openai") and importlib.util.find_spec("openai") is None:
        missing.append("openai")
    if llm_provider == "gemini" and importlib.util.find_spec("google.genai") is None:
        missing.append("google-genai")
    if llm_provider == "anthropic" and importlib.util.find_spec("anthropic") is None:
        missing.append("anthropic")

    if missing:
        raise SystemExit(
            "Missing required Python packages: "
            + ", ".join(missing)
            + "\nInstall them with: pip install -e \".[llm,dev]\""
        )


def _open_browser_later(url: str, delay_seconds: float = 1.2) -> None:
    def _worker() -> None:
        time.sleep(delay_seconds)
        try:
            webbrowser.open(url)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def _print_banner(host: str, port: int) -> None:
    settings = get_settings()
    url = f"http://{host}:{port}"
    has_default_db = bool(settings.default_database_url.strip())
    db_display = (
        mask_dsn_preview(settings.default_database_url.strip())
        if has_default_db
        else "not set (enter URL in UI)"
    )
    has_llm_key = bool(settings.llm_api_key or settings.groq_api_key)
    key_status = "configured" if (settings.llm_provider == "mock" or has_llm_key) else "MISSING"
    sandbox_display = (
        "postgres_native (isolated SANDBOX_DATABASE_URL)"
        if settings.sandbox_database_url.strip()
        else "transpiled_fallback (in-memory SQLite; main DB never touched)"
    )

    print("=" * 64)
    print(f"  {settings.app_name}")
    print("=" * 64)
    print(f"  URL             : {url}")
    print(f"  API Docs        : {url}/docs")
    print(f"  LLM Provider    : {settings.llm_provider} ({settings.llm_model or 'default'}) [key: {key_status}]")
    print(f"  Default DB (.env): {db_display}")
    print(f"  Sandbox Mode    : {sandbox_display}")
    print(f"  Log File        : {settings.log_file or 'stdout only'} (level={settings.log_level})")
    print(f"  Private Hosts   : {'ALLOWED (dev)' if settings.allow_private_db_hosts else 'BLOCKED (SSRF guard on)'}")
    print("=" * 64)


def main() -> None:
    parser = argparse.ArgumentParser(description="Start the NL-to-SQL Harness server.")
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host (defaults to 0.0.0.0 on Render/when PORT is set, else APP_HOST).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (defaults to PORT env var, else APP_PORT).",
    )
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload for development.")
    parser.add_argument("--no-browser", action="store_true", help="Do not open the browser automatically.")
    args = parser.parse_args()

    get_settings.cache_clear()
    settings = get_settings()
    _check_environment(settings.llm_provider)

    env_port = os.getenv("PORT", "").strip()
    is_cloud = bool(os.getenv("RENDER") or env_port)

    if args.port is not None:
        port = args.port
    elif env_port:
        try:
            port = int(env_port)
        except ValueError as exc:
            raise SystemExit(f"Invalid PORT environment variable: {env_port!r}") from exc
    else:
        port = settings.app_port

    host = args.host or (
        "0.0.0.0"
        if os.getenv("RENDER") or (env_port and not os.getenv("APP_HOST"))
        else settings.app_host
    )
    _print_banner(host, port)

    if not args.no_browser and not is_cloud and host != "0.0.0.0":
        _open_browser_later(f"http://{host}:{port}")

    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=host,
        port=port,
        reload=args.reload,
        access_log=False,
    )


if __name__ == "__main__":
    main()
