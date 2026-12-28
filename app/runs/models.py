"""VerificationRun state-machine models."""

from __future__ import annotations

import secrets
import time
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.sandbox.models import SandboxRunReport, TestSuite

RunState = Literal[
    "draft_tests",
    "tests_approved",
    "generating_sql",
    "sandbox_running",
    "sandbox_passed",
    "sandbox_failed",
    "blocked",
    "awaiting_main_approval",
    "executed_on_main",
    "rejected",
    "expired",
]


class ExplainSummary(BaseModel):
    """Serializable EXPLAIN plan summary attached to a run or query response."""

    total_cost: float | None = None
    plan_rows: float | None = None
    node_type: str | None = None
    has_seq_scan: bool = False
    warnings: list[str] = Field(default_factory=list)


class WritePreviewSummary(BaseModel):
    """Serializable dry-run write impact preview (rolled back on main DB)."""

    preview_mode: str = "explain_only"
    estimated_affected_rows: int | None = None
    preview_columns: list[str] = Field(default_factory=list)
    preview_rows: list[list[Any]] = Field(default_factory=list)
    caveats: list[str] = Field(default_factory=list)


class ExecutionOutputSummary(BaseModel):
    """JSON-safe output returned after executing on the main DB."""

    columns: list[str] = Field(default_factory=list)
    rows: list[list[Any]] = Field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    masked_columns: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0
    operation: str = "SELECT"


class VerificationRun(BaseModel):
    """State object tracking one end-to-end intent -> test -> sandbox -> apply lifecycle."""

    run_id: str = Field(default_factory=lambda: f"run_{secrets.token_hex(6)}")
    connection_id: str
    session_id: str
    prompt: str
    state: RunState = "draft_tests"
    relevant_tables: list[str] = Field(default_factory=list)
    input_warnings: list[str] = Field(default_factory=list)
    test_suite: TestSuite
    approved_suite_hash: str | None = None
    candidate_sql: str = ""
    canonical_sql_hash: str | None = None
    operation: str = ""
    is_write: bool = False
    explanation: str = ""
    assumptions: list[str] = Field(default_factory=list)
    clarification_question: str | None = None
    guardrail_violations: list[str] = Field(default_factory=list)
    guardrail_warnings: list[str] = Field(default_factory=list)
    attempts: int = 0
    attempt_log: list[dict[str, Any]] = Field(default_factory=list)
    sandbox_report: SandboxRunReport | None = None
    explain_plan: ExplainSummary | None = None
    write_preview: WritePreviewSummary | None = None
    policy_version_at_verify: int | None = None
    approval_id: str | None = None
    approval_expires_at: float | None = None
    main_result: ExecutionOutputSummary | None = None
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)
