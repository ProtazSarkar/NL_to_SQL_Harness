"""Built-in starter tools demonstrating the pluggable ToolRegistry pattern."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from app.audit.store import AuditStore
from app.connections.manager import ConnectionContext
from app.pipeline.ast_guard import ASTGuard
from app.schema.cache import SchemaCache
from app.schema.linker import SchemaLinker
from app.tools.base import ToolRegistry, ToolSpec


class _EmptyArgs(BaseModel):
    pass


class _SearchSchemaArgs(BaseModel):
    query: str = Field(..., min_length=1, max_length=200)
    max_tables: int = Field(default=6, ge=1, le=20)


class _ValidateSQLArgs(BaseModel):
    sql: str = Field(..., min_length=1, max_length=10_000)


class ListTablesTool:
    spec = ToolSpec(
        name="list_tables",
        description="List introspected table names permitted by the active operation policy.",
        args_schema=_EmptyArgs,
        risk_level="safe",
    )

    def __init__(self, schema_cache: SchemaCache) -> None:
        self._schema_cache = schema_cache

    def run(self, ctx: ConnectionContext, args: BaseModel) -> dict[str, Any]:
        graph = self._schema_cache.get(ctx.connection_id) or ctx.adapter.introspect_schema()
        blocked = {t.lower() for t in ctx.policy.blocked_tables}
        allowed = (
            {t.lower() for t in ctx.policy.allowed_tables}
            if ctx.policy.allowed_tables is not None
            else None
        )
        tables = [
            {"name": t.name, "schema": t.schema_name, "type": t.table_type, "approx_rows": t.approx_row_count}
            for t in graph.tables
            if t.name.lower() not in blocked
            and (allowed is None or t.name.lower() in allowed or t.qualified_name.lower() in allowed)
        ]
        return {"tables": tables}


class SearchSchemaTool:
    spec = ToolSpec(
        name="search_schema",
        description="Find relevant tables and render compact DDL (omitting policy-blocked columns).",
        args_schema=_SearchSchemaArgs,
        risk_level="safe",
    )

    def __init__(self, schema_cache: SchemaCache, linker: SchemaLinker | None = None) -> None:
        self._schema_cache = schema_cache
        self._linker = linker or SchemaLinker()

    def run(self, ctx: ConnectionContext, args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, _SearchSchemaArgs)
        graph = self._schema_cache.get(ctx.connection_id) or ctx.adapter.introspect_schema()
        names = self._linker.select_relevant_tables(
            args.query,
            graph,
            allowed_tables=ctx.policy.allowed_tables,
            blocked_tables=ctx.policy.blocked_tables,
            max_tables=args.max_tables,
        )
        ddl = self._linker.render_compact_ddl(
            graph, names, blocked_columns=ctx.policy.blocked_columns
        )
        return {"tables": names, "ddl": ddl}


class ValidateSQLTool:
    spec = ToolSpec(
        name="validate_sql",
        description="Run the deterministic sqlglot AST guardrail check on a SQL statement without executing it.",
        args_schema=_ValidateSQLArgs,
        risk_level="safe",
    )

    def __init__(self, schema_cache: SchemaCache, ast_guard: ASTGuard | None = None) -> None:
        self._schema_cache = schema_cache
        self._ast_guard = ast_guard or ASTGuard()

    def run(self, ctx: ConnectionContext, args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, _ValidateSQLArgs)
        graph = self._schema_cache.get(ctx.connection_id)
        result = self._ast_guard.validate(args.sql, ctx.policy, graph)
        return {
            "allowed": result.allowed,
            "operation": result.operation,
            "normalized_sql": result.normalized_sql,
            "sql_hash": result.sql_hash,
            "violations": result.violations,
            "warnings": result.warnings,
        }


class ExplainQueryTool:
    spec = ToolSpec(
        name="explain_query",
        description="Run PostgreSQL EXPLAIN (FORMAT JSON) on an AST-validated query without executing writes.",
        args_schema=_ValidateSQLArgs,
        risk_level="read_db",
    )

    def __init__(self, schema_cache: SchemaCache, ast_guard: ASTGuard | None = None) -> None:
        self._schema_cache = schema_cache
        self._ast_guard = ast_guard or ASTGuard()

    def run(self, ctx: ConnectionContext, args: BaseModel) -> dict[str, Any]:
        assert isinstance(args, _ValidateSQLArgs)
        graph = self._schema_cache.get(ctx.connection_id)
        guard = self._ast_guard.validate(args.sql, ctx.policy, graph, apply_limit=False)
        if not guard.allowed:
            return {"allowed": False, "violations": guard.violations}
        plan = ctx.adapter.explain(guard.normalized_sql, ctx.policy)
        return {
            "allowed": True,
            "total_cost": plan.total_cost,
            "plan_rows": plan.plan_rows,
            "node_type": plan.node_type,
            "has_seq_scan": plan.has_seq_scan,
            "warnings": plan.warnings,
        }


def build_default_tool_registry(
    schema_cache: SchemaCache,
    audit_store: AuditStore,
    ast_guard: ASTGuard | None = None,
) -> ToolRegistry:
    """Create a ToolRegistry pre-populated with safe built-in starter tools."""
    registry = ToolRegistry(audit_store=audit_store)
    guard = ast_guard or ASTGuard()
    registry.register(ListTablesTool(schema_cache))
    registry.register(SearchSchemaTool(schema_cache))
    registry.register(ValidateSQLTool(schema_cache, guard))
    registry.register(ExplainQueryTool(schema_cache, guard))
    return registry
