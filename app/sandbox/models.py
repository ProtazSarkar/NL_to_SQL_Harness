"""Typed models for intent-driven synthetic test cases and sandbox reports."""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any, Literal

from pydantic import BaseModel, Field


class FixtureTable(BaseModel):
    """Synthetic fixture rows seeded into one sandbox table via bound parameters."""

    table: str
    rows: list[dict[str, Any]] = Field(default_factory=list)


class TestAssertion(BaseModel):
    """Expected outcome asserted deterministically after executing SQL in the sandbox."""

    kind: Literal["rows_match", "row_count", "state_diff"] = "rows_match"
    expected_rows: list[dict[str, Any]] | None = None
    expected_count: int | None = None
    ordered: bool = False
    numeric_tolerance: float = Field(default=1e-4, ge=0.0)
    # For write tests (state_diff): assert resulting table state & unchanged tables.
    target_table: str | None = None
    expected_table_rows: list[dict[str, Any]] | None = None
    unchanged_tables: list[str] = Field(default_factory=list)


class TestCase(BaseModel):
    """A single human-reviewable synthetic test case."""

    id: str = Field(default_factory=lambda: f"tc_{secrets.token_hex(4)}")
    name: str
    description: str = ""
    case_type: Literal["happy_path", "edge_case", "negative_guard"] = "happy_path"
    fixtures: list[FixtureTable] = Field(default_factory=list)
    assertion: TestAssertion


class TestSuite(BaseModel):
    """Collection of test cases validated by HITL Gate 1 before SQL verification."""

    suite_id: str = Field(default_factory=lambda: f"ts_{secrets.token_hex(6)}")
    operation_intent: Literal["read", "write"] = "read"
    tables_used: list[str] = Field(default_factory=list)
    cases: list[TestCase] = Field(default_factory=list)
    status: Literal["draft", "approved"] = "draft"
    notes: list[str] = Field(default_factory=list)

    def compute_hash(self) -> str:
        """Compute deterministic tamper-evident SHA-256 hash of test fixtures and assertions."""
        payload = {
            "operation_intent": self.operation_intent,
            "tables_used": sorted(t.lower() for t in self.tables_used),
            "cases": [
                {
                    "id": c.id,
                    "name": c.name,
                    "case_type": c.case_type,
                    "fixtures": [
                        {"table": f.table.lower(), "rows": f.rows} for f in c.fixtures
                    ],
                    "assertion": c.assertion.model_dump(mode="json"),
                }
                for c in self.cases
            ],
        }
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class CaseExecutionOutput(BaseModel):
    """Raw execution result captured from an isolated sandbox run."""

    columns: list[str] = Field(default_factory=list)
    rows: list[dict[str, Any]] = Field(default_factory=list)
    row_count: int = 0
    table_snapshots_before: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    table_snapshots_after: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    duration_ms: float = 0.0
    error: str | None = None


class TestCaseResult(BaseModel):
    """Pass/fail verdict and readable diff for a single test case."""

    case_id: str
    name: str
    case_type: str
    passed: bool
    error: str | None = None
    row_count: int = 0
    actual_rows: list[dict[str, Any]] = Field(default_factory=list)
    expected_rows: list[dict[str, Any]] | None = None
    diff_summary: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0


class SandboxRunReport(BaseModel):
    """Aggregate report binding a sandbox pass to exact SQL and test suite hashes."""

    parity_mode: Literal["postgres_native", "transpiled_fallback"]
    engine_name: str
    all_passed: bool
    passed_count: int
    failed_count: int
    sql_hash: str
    test_suite_hash: str
    warnings: list[str] = Field(default_factory=list)
    case_results: list[TestCaseResult] = Field(default_factory=list)
