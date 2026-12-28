"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime settings with safe defaults."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    app_name: str = "NL-to-SQL Harness"
    app_host: str = "127.0.0.1"
    app_port: int = 8000
    app_env: Literal["development", "staging", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["text", "json"] = "text"
    log_file: str = "logs/app.log"
    session_cookie_name: str = "nl2sql_session"
    session_cookie_secure: bool = False

    # Optional server-side default DB URL (never echoed to clients).
    default_database_url: str = Field(
        default="",
        validation_alias="DATABASE_URL",
    )

    # Security / SSRF
    allow_private_db_hosts: bool = False
    default_sslmode: Literal["require", "prefer", "verify-full", "disable"] = "require"
    connection_idle_ttl_seconds: int = Field(default=1800, ge=30, le=86400)
    max_connections_per_session: int = Field(default=5, ge=1, le=50)
    max_total_connections: int = Field(default=50, ge=1, le=500)
    approval_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    max_prompt_length: int = Field(default=2000, ge=50, le=10000)
    rate_limit_requests_per_minute: int = Field(default=30, ge=1, le=600)
    max_response_bytes: int = Field(default=2_097_152, ge=10_000, le=20_971_520)

    # Sandbox
    sandbox_database_url: str = ""
    sandbox_statement_timeout_ms: int = Field(default=5000, ge=250, le=30000)
    sandbox_allow_fallback: bool = True
    sandbox_preferred_fallback: Literal["duckdb", "sqlite"] = "duckdb"

    # LLM
    llm_provider: Literal["mock", "groq", "gemini", "openai", "anthropic", "ollama"] = "mock"
    llm_model: str = ""
    llm_api_key: str = ""
    groq_api_key: str = Field(
        default="",
        validation_alias="GROQ_API_KEY",
    )
    llm_base_url: str = ""
    llm_timeout_seconds: int = Field(default=45, ge=5, le=180)
    max_self_correction_retries: int = Field(default=3, ge=0, le=5)

    # Integration tests
    test_database_url: str = ""


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings singleton."""
    return Settings()
