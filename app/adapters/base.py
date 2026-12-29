"""Shared adapter protocol export."""

from app.adapters import (
    DatabaseAdapter,
    DatabaseExecutionError,
    ExplainPlan,
    QueryResult,
    TableBrowseResult,
    WritePreview,
)

__all__ = [
    "DatabaseAdapter",
    "DatabaseExecutionError",
    "ExplainPlan",
    "QueryResult",
    "TableBrowseResult",
    "WritePreview",
]
