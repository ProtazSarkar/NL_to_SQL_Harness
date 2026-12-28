"""Declarative per-connection operation policies."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator


class OperationPolicy(BaseModel):
    """Per-connection guardrail policy enforced deterministically by code."""

    mode: Literal["read_only", "safe_write"] = "read_only"
    allowed_tables: list[str] | None = None
    blocked_tables: list[str] = Field(default_factory=list)
    blocked_columns: list[str] = Field(default_factory=list)
    masked_columns: list[str] = Field(default_factory=list)
    max_rows: int = Field(default=500, ge=1, le=5000)
    max_affected_rows: int = Field(default=1000, ge=1, le=100_000)
    statement_timeout_ms: int = Field(default=10_000, ge=500, le=60_000)
    lock_timeout_ms: int = Field(default=3_000, ge=200, le=30_000)
    require_where_on_mutation: bool = True
    auto_explain: bool = True
    preview_write_rows: bool = True
    allow_quick_read_without_sandbox: bool = True
    version: int = 1

    @field_validator("blocked_tables", "blocked_columns", "masked_columns")
    @classmethod
    def _clean_names(cls, values: list[str]) -> list[str]:
        return [v.strip() for v in values if v and v.strip()]

    @field_validator("allowed_tables")
    @classmethod
    def _clean_allowed(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        cleaned = [v.strip() for v in values if v and v.strip()]
        return cleaned

    def allows_writes(self) -> bool:
        return self.mode == "safe_write"


class PolicyUpdate(BaseModel):
    """Partial update payload for PATCH /api/connections/{id}/policy."""

    mode: Literal["read_only", "safe_write"] | None = None
    allowed_tables: list[str] | None = None
    clear_allowed_tables: bool = False
    blocked_tables: list[str] | None = None
    blocked_columns: list[str] | None = None
    masked_columns: list[str] | None = None
    max_rows: int | None = Field(default=None, ge=1, le=5000)
    max_affected_rows: int | None = Field(default=None, ge=1, le=100_000)
    statement_timeout_ms: int | None = Field(default=None, ge=500, le=60_000)
    lock_timeout_ms: int | None = Field(default=None, ge=200, le=30_000)
    require_where_on_mutation: bool | None = None
    auto_explain: bool | None = None
    preview_write_rows: bool | None = None
    allow_quick_read_without_sandbox: bool | None = None

    def apply_to(self, current: OperationPolicy) -> OperationPolicy:
        data = current.model_dump()
        for field_name in (
            "mode",
            "blocked_tables",
            "blocked_columns",
            "masked_columns",
            "max_rows",
            "max_affected_rows",
            "statement_timeout_ms",
            "lock_timeout_ms",
            "require_where_on_mutation",
            "auto_explain",
            "preview_write_rows",
            "allow_quick_read_without_sandbox",
        ):
            val = getattr(self, field_name)
            if val is not None:
                data[field_name] = val
        if self.clear_allowed_tables:
            data["allowed_tables"] = None
        elif self.allowed_tables is not None:
            data["allowed_tables"] = self.allowed_tables
        data["version"] = current.version + 1
        return OperationPolicy.model_validate(data)
