"""Database adapter protocol and shared execution DTOs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from app.policies.models import OperationPolicy
from app.schema.models import SchemaGraph


class DatabaseExecutionError(RuntimeError):
    """Raised when a target database rejects or fails to execute SQL."""

    def __init__(self, message: str, *, error_code: str | None = None, recoverable: bool = True) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.recoverable = recoverable


@dataclass
class ExplainPlan:
    """Summary of PostgreSQL EXPLAIN (FORMAT JSON) plan."""

    raw_plan: dict[str, Any] | list[Any]
    total_cost: float | None = None
    plan_rows: float | None = None
    node_type: str | None = None
    has_seq_scan: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass
class QueryResult:
    """Raw result returned from a read or write query execution."""

    columns: list[str] = field(default_factory=list)
    rows: list[tuple[Any, ...]] = field(default_factory=list)
    row_count: int = 0
    truncated: bool = False
    duration_ms: float = 0.0
    operation: str = "SELECT"


@dataclass
class WritePreview:
    """Dry-run impact estimate for a write query (always rolled back)."""

    explain_plan: ExplainPlan | None = None
    estimated_affected_rows: int | None = None
    preview_columns: list[str] = field(default_factory=list)
    preview_rows: list[tuple[Any, ...]] = field(default_factory=list)
    preview_mode: str = "explain_only"
    caveats: list[str] = field(default_factory=list)


@dataclass
class TableBrowseResult:
    """Paginated read-only preview of rows from one table."""

    columns: list[str] = field(default_factory=list)
    rows: list[tuple[Any, ...]] = field(default_factory=list)
    total_count: int | None = None
    duration_ms: float = 0.0


class DatabaseAdapter(Protocol):
    """Extensible interface implemented per database engine (Postgres first)."""

    dialect: str

    def ping(self) -> None: ...

    def introspect_schema(self) -> SchemaGraph: ...

    def explain(self, sql: str, policy: OperationPolicy) -> ExplainPlan: ...

    def execute_read(self, sql: str, policy: OperationPolicy) -> QueryResult: ...

    def browse_table_rows(
        self,
        schema_name: str,
        table_name: str,
        columns: list[str],
        *,
        limit: int,
        offset: int,
        order_by: str | None,
        order_dir: str,
        policy: OperationPolicy,
    ) -> TableBrowseResult: ...

    def preview_write(self, sql: str, policy: OperationPolicy) -> WritePreview: ...

    def execute_write(self, sql: str, policy: OperationPolicy) -> QueryResult: ...

    def dispose(self) -> None: ...
