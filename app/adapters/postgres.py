"""PostgreSQL adapter supporting psycopg v3 (preferred) and psycopg2 fallback."""

from __future__ import annotations

import json
import time
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.pool import QueuePool

from app.adapters.base import (
    DatabaseExecutionError,
    ExplainPlan,
    QueryResult,
    TableBrowseResult,
    WritePreview,
)
from app.logging_config import get_logger
from app.policies.models import OperationPolicy
from app.schema.models import ColumnInfo, ForeignKeyInfo, SchemaGraph, TableInfo
from app.security.redact import sanitize_error
from app.security.ssrf import ResolvedDSN, SSRFGuard

_logger = get_logger(__name__)

_EXCLUDED_SCHEMAS = ("pg_catalog", "information_schema", "pg_toast")
_NON_RECOVERABLE_SQLSTATES = frozenset(
    {
        "42501",  # insufficient_privilege
        "25006",  # read_only_sql_transaction
        "57014",  # query_canceled (statement timeout)
        "55P03",  # lock_not_available
        "08000",  # connection_exception
        "08003",  # connection_does_not_exist
        "08006",  # connection_failure
        "28P01",  # invalid_password
    }
)


def load_pg_driver() -> tuple[str, Any, Any]:
    """Return (driver_name, driver_module, sql_module), preferring psycopg v3."""
    try:
        import psycopg  # type: ignore[import-not-found]
        from psycopg import sql as pg_sql  # type: ignore[import-not-found]

        return "psycopg", psycopg, pg_sql
    except ImportError:
        import psycopg2  # type: ignore[import-not-found]
        from psycopg2 import sql as pg_sql  # type: ignore[import-not-found]

        return "psycopg2", psycopg2, pg_sql


def _extract_pgcode(exc: Exception) -> str | None:
    orig = getattr(exc, "orig", exc)
    code = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    return str(code) if code else None


def _scan_plan_nodes(node: dict[str, Any]) -> tuple[bool, float | None, float | None, str | None]:
    has_seq_scan = node.get("Node Type") == "Seq Scan"
    total_cost = node.get("Total Cost")
    plan_rows = node.get("Plan Rows")
    node_type = node.get("Node Type")
    for child in node.get("Plans") or []:
        child_seq, _, _, _ = _scan_plan_nodes(child)
        has_seq_scan = has_seq_scan or child_seq
    return has_seq_scan, total_cost, plan_rows, node_type


class PostgresAdapter:
    """Pooled PostgreSQL adapter with DNS-pinned connections and tx-level guardrails."""

    dialect = "postgres"

    def __init__(self, resolved: ResolvedDSN, *, pool_size: int = 3, max_overflow: int = 2) -> None:
        self._resolved = resolved
        self._driver_name, self._driver, self._pg_sql = load_pg_driver()
        connect_kwargs = SSRFGuard.pin_connection_params(resolved)

        def _creator() -> Any:
            return self._driver.connect(**connect_kwargs)

        sa_url = "postgresql+psycopg://" if self._driver_name == "psycopg" else "postgresql+psycopg2://"
        self._engine: Engine = create_engine(
            sa_url,
            creator=_creator,
            poolclass=QueuePool,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_pre_ping=True,
            pool_timeout=10,
            future=True,
        )

    def _apply_timeouts(self, conn: Any, policy: OperationPolicy) -> None:
        stmt_ms = int(policy.statement_timeout_ms)
        lock_ms = int(policy.lock_timeout_ms)
        conn.exec_driver_sql(f"SET LOCAL statement_timeout = '{stmt_ms}ms'")
        conn.exec_driver_sql(f"SET LOCAL lock_timeout = '{lock_ms}ms'")

    def ping(self) -> None:
        try:
            with self._engine.connect() as conn:
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                conn.exec_driver_sql("SELECT 1")
                conn.rollback()
        except Exception as exc:
            safe_err = sanitize_error(exc)
            _logger.error("Postgres introspection failed code=%s error=%s", _extract_pgcode(exc), safe_err)
            raise DatabaseExecutionError(
                safe_err,
                error_code=_extract_pgcode(exc),
                recoverable=False,
            ) from exc

    def introspect_schema(self) -> SchemaGraph:
        try:
            with self._engine.connect() as conn:
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                conn.exec_driver_sql("SET LOCAL statement_timeout = '15000ms'")

                tables_rows = conn.exec_driver_sql(
                    """
                    SELECT t.table_schema,
                           t.table_name,
                           t.table_type,
                           obj_description(c.oid) AS table_comment,
                           CASE WHEN c.reltuples >= 0 THEN c.reltuples::bigint ELSE NULL END AS approx_rows
                    FROM information_schema.tables t
                    LEFT JOIN pg_namespace n ON n.nspname = t.table_schema
                    LEFT JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = t.table_name
                    WHERE t.table_schema NOT IN (%s, %s, %s)
                      AND t.table_type IN ('BASE TABLE', 'VIEW')
                    ORDER BY t.table_schema, t.table_name
                    """,
                    _EXCLUDED_SCHEMAS,
                ).fetchall()

                columns_rows = conn.exec_driver_sql(
                    """
                    SELECT c.table_schema,
                           c.table_name,
                           c.column_name,
                           c.data_type,
                           c.udt_name,
                           c.numeric_precision,
                           c.numeric_scale,
                           c.character_maximum_length,
                           c.is_nullable,
                           c.column_default,
                           col_description(cls.oid, c.ordinal_position) AS column_comment
                    FROM information_schema.columns c
                    LEFT JOIN pg_namespace n ON n.nspname = c.table_schema
                    LEFT JOIN pg_class cls ON cls.relnamespace = n.oid AND cls.relname = c.table_name
                    WHERE c.table_schema NOT IN (%s, %s, %s)
                    ORDER BY c.table_schema, c.table_name, c.ordinal_position
                    """,
                    _EXCLUDED_SCHEMAS,
                ).fetchall()

                pk_rows = conn.exec_driver_sql(
                    """
                    SELECT tc.table_schema, tc.table_name, kcu.column_name
                    FROM information_schema.table_constraints tc
                    JOIN information_schema.key_column_usage kcu
                      ON tc.constraint_name = kcu.constraint_name
                     AND tc.table_schema = kcu.table_schema
                    WHERE tc.constraint_type = 'PRIMARY KEY'
                      AND tc.table_schema NOT IN (%s, %s, %s)
                    """,
                    _EXCLUDED_SCHEMAS,
                ).fetchall()

                fk_rows = conn.exec_driver_sql(
                    """
                    SELECT tc.table_schema,
                           tc.table_name,
                           kcu.column_name,
                           ccu.table_schema AS target_schema,
                           ccu.table_name AS target_table,
                           ccu.column_name AS target_column
                    FROM information_schema.table_constraints tc
                    JOIN information_schema.key_column_usage kcu
                      ON tc.constraint_name = kcu.constraint_name
                     AND tc.table_schema = kcu.table_schema
                    JOIN information_schema.constraint_column_usage ccu
                      ON ccu.constraint_name = tc.constraint_name
                     AND ccu.constraint_schema = tc.table_schema
                    WHERE tc.constraint_type = 'FOREIGN KEY'
                      AND tc.table_schema NOT IN (%s, %s, %s)
                    """,
                    _EXCLUDED_SCHEMAS,
                ).fetchall()

                enum_rows = conn.exec_driver_sql(
                    """
                    SELECT t.typname, e.enumlabel
                    FROM pg_type t
                    JOIN pg_enum e ON t.oid = e.enumtypid
                    JOIN pg_namespace n ON n.oid = t.typnamespace
                    WHERE n.nspname NOT IN (%s, %s, %s)
                    ORDER BY t.typname, e.enumsortorder
                    """,
                    _EXCLUDED_SCHEMAS,
                ).fetchall()

                conn.rollback()
        except Exception as exc:
            safe_err = sanitize_error(exc)
            _logger.error("Postgres introspection failed code=%s error=%s", _extract_pgcode(exc), safe_err)
            raise DatabaseExecutionError(
                safe_err,
                error_code=_extract_pgcode(exc),
                recoverable=False,
            ) from exc

        enum_map: dict[str, list[str]] = {}
        for typname, enumlabel in enum_rows:
            enum_map.setdefault(str(typname), []).append(str(enumlabel))

        pk_set = {(str(s), str(t), str(c)) for s, t, c in pk_rows}
        table_map: dict[tuple[str, str], TableInfo] = {}
        for schema_name, table_name, table_type, table_comment, approx_rows in tables_rows:
            key = (str(schema_name), str(table_name))
            table_map[key] = TableInfo(
                schema_name=key[0],
                name=key[1],
                table_type="VIEW" if str(table_type) == "VIEW" else "BASE TABLE",
                comment=str(table_comment) if table_comment else None,
                approx_row_count=int(approx_rows) if approx_rows is not None else None,
            )

        for (
            schema_name,
            table_name,
            col_name,
            data_type,
            udt_name,
            num_prec,
            num_scale,
            char_len,
            is_nullable,
            col_default,
            col_comment,
        ) in columns_rows:
            key = (str(schema_name), str(table_name))
            if key not in table_map:
                continue
            rendered_type = str(data_type)
            if rendered_type == "numeric" and num_prec is not None:
                rendered_type = (
                    f"numeric({num_prec},{num_scale})"
                    if num_scale is not None
                    else f"numeric({num_prec})"
                )
            elif rendered_type == "character varying" and char_len is not None:
                rendered_type = f"varchar({char_len})"
            elif rendered_type == "USER-DEFINED" and udt_name:
                rendered_type = str(udt_name)
            elif rendered_type == "ARRAY" and udt_name:
                rendered_type = f"{str(udt_name).lstrip('_')}[]"

            table_map[key].columns.append(
                ColumnInfo(
                    name=str(col_name),
                    data_type=rendered_type,
                    udt_name=str(udt_name or ""),
                    is_nullable=str(is_nullable).upper() == "YES",
                    is_primary_key=(key[0], key[1], str(col_name)) in pk_set,
                    default=str(col_default) if col_default is not None else None,
                    comment=str(col_comment) if col_comment else None,
                    enum_values=enum_map.get(str(udt_name or ""), []),
                )
            )

        for schema_name, table_name, col_name, target_schema, target_table, target_col in fk_rows:
            key = (str(schema_name), str(table_name))
            if key not in table_map:
                continue
            table_map[key].foreign_keys.append(
                ForeignKeyInfo(
                    column=str(col_name),
                    target_schema=str(target_schema),
                    target_table=str(target_table),
                    target_column=str(target_col),
                )
            )

        schema = SchemaGraph(dialect=self.dialect, tables=list(table_map.values()))
        _logger.info("Introspected %d tables/views from PostgreSQL", len(schema.tables))
        return schema

    def explain(self, sql: str, policy: OperationPolicy) -> ExplainPlan:
        """Run EXPLAIN (FORMAT JSON) without ANALYZE inside a read-only transaction."""
        try:
            with self._engine.connect() as conn:
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                self._apply_timeouts(conn, policy)
                row = conn.exec_driver_sql(f"EXPLAIN (FORMAT JSON) {sql}").fetchone()
                conn.rollback()
        except Exception as exc:
            code = _extract_pgcode(exc)
            raise DatabaseExecutionError(
                sanitize_error(exc),
                error_code=code,
                recoverable=code not in _NON_RECOVERABLE_SQLSTATES,
            ) from exc

        raw_val = row[0] if row else []
        parsed = json.loads(raw_val) if isinstance(raw_val, str) else raw_val
        plan_obj = parsed[0].get("Plan", {}) if isinstance(parsed, list) and parsed else {}
        has_seq, total_cost, plan_rows, node_type = _scan_plan_nodes(plan_obj)
        warnings: list[str] = []
        if has_seq and plan_rows is not None and plan_rows >= 50_000:
            warnings.append(f"Sequential scan estimated over {int(plan_rows):,} rows.")
        if total_cost is not None and total_cost >= 100_000:
            warnings.append(f"High planner cost estimate ({total_cost:,.1f}).")
        return ExplainPlan(
            raw_plan=parsed,
            total_cost=float(total_cost) if total_cost is not None else None,
            plan_rows=float(plan_rows) if plan_rows is not None else None,
            node_type=str(node_type) if node_type else None,
            has_seq_scan=has_seq,
            warnings=warnings,
        )

    def execute_read(self, sql: str, policy: OperationPolicy) -> QueryResult:
        started = time.perf_counter()
        try:
            with self._engine.connect() as conn:
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                self._apply_timeouts(conn, policy)
                cursor = conn.exec_driver_sql(sql)
                columns = list(cursor.keys()) if cursor.returns_rows else []
                fetched = cursor.fetchmany(policy.max_rows + 1) if cursor.returns_rows else []
                conn.rollback()
        except Exception as exc:
            code = _extract_pgcode(exc)
            raise DatabaseExecutionError(
                sanitize_error(exc),
                error_code=code,
                recoverable=code not in _NON_RECOVERABLE_SQLSTATES,
            ) from exc

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        truncated = len(fetched) > policy.max_rows
        rows = [tuple(r) for r in fetched[: policy.max_rows]]
        return QueryResult(
            columns=columns,
            rows=rows,
            row_count=len(rows),
            truncated=truncated,
            duration_ms=duration_ms,
            operation="SELECT",
        )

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
    ) -> TableBrowseResult:
        """Read-only paginated table preview using Identifier quoting and bound limit/offset."""
        pg_sql = self._pg_sql
        started = time.perf_counter()
        stmt_ms = int(policy.statement_timeout_ms)
        lock_ms = int(policy.lock_timeout_ms)
        safe_dir = "DESC" if order_dir.lower() == "desc" else "ASC"

        col_list = pg_sql.SQL(", ").join(pg_sql.Identifier(c) for c in columns)
        table_ref = pg_sql.SQL("{}.{}").format(
            pg_sql.Identifier(schema_name),
            pg_sql.Identifier(table_name),
        )
        query = pg_sql.SQL("SELECT {} FROM {}").format(col_list, table_ref)
        if order_by:
            query = pg_sql.SQL("{} ORDER BY {} {}").format(
                query,
                pg_sql.Identifier(order_by),
                pg_sql.SQL(safe_dir),
            )
        query = pg_sql.SQL("{} LIMIT %s OFFSET %s").format(query)
        count_query = pg_sql.SQL("SELECT COUNT(*) FROM {}").format(table_ref)

        try:
            with self._engine.connect() as conn:
                raw_conn = conn.connection.driver_connection
                with raw_conn.cursor() as cur:
                    cur.execute("SET TRANSACTION READ ONLY")
                    cur.execute(f"SET LOCAL statement_timeout = '{stmt_ms}ms'")
                    cur.execute(f"SET LOCAL lock_timeout = '{lock_ms}ms'")
                    cur.execute(count_query)
                    count_row = cur.fetchone()
                    total_count = int(count_row[0]) if count_row and count_row[0] is not None else None
                    cur.execute(query, (int(limit), int(offset)))
                    out_cols = [d[0] for d in (cur.description or [])]
                    rows = [tuple(r) for r in cur.fetchall()]
                raw_conn.rollback()
        except Exception as exc:
            code = _extract_pgcode(exc)
            safe_err = sanitize_error(exc)
            _logger.error("Table browse failed table=%s.%s code=%s error=%s", schema_name, table_name, code, safe_err)
            raise DatabaseExecutionError(
                safe_err,
                error_code=code,
                recoverable=code not in _NON_RECOVERABLE_SQLSTATES,
            ) from exc

        return TableBrowseResult(
            columns=out_cols,
            rows=rows,
            total_count=total_count,
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
        )

    def preview_write(self, sql: str, policy: OperationPolicy) -> WritePreview:
        """Estimate write impact using EXPLAIN and optional rolled-back transaction preview."""
        explain_plan = self.explain(sql, policy)
        caveats: list[str] = []
        estimated_rows: int | None = (
            int(explain_plan.plan_rows) if explain_plan.plan_rows is not None else None
        )
        preview_cols: list[str] = []
        preview_rows: list[tuple[Any, ...]] = []
        preview_mode = "explain_only"

        if policy.preview_write_rows:
            caveats.append(
                "Transactional preview rolls back DML changes, but sequences (SERIAL/IDENTITY) "
                "and volatile trigger side effects are not rolled back by PostgreSQL."
            )
            try:
                with self._engine.connect() as conn:
                    self._apply_timeouts(conn, policy)
                    cursor = conn.exec_driver_sql(sql)
                    if cursor.rowcount is not None and cursor.rowcount >= 0:
                        estimated_rows = int(cursor.rowcount)
                    if cursor.returns_rows:
                        preview_cols = list(cursor.keys())
                        preview_rows = [tuple(r) for r in cursor.fetchmany(20)]
                    conn.rollback()
                    preview_mode = "transactional_rollback"
            except Exception as exc:
                code = _extract_pgcode(exc)
                raise DatabaseExecutionError(
                    sanitize_error(exc),
                    error_code=code,
                    recoverable=code not in _NON_RECOVERABLE_SQLSTATES,
                ) from exc

        return WritePreview(
            explain_plan=explain_plan,
            estimated_affected_rows=estimated_rows,
            preview_columns=preview_cols,
            preview_rows=preview_rows,
            preview_mode=preview_mode,
            caveats=caveats,
        )

    def execute_write(self, sql: str, policy: OperationPolicy) -> QueryResult:
        """Execute an approved write statement with row-count rollback safeguard."""
        started = time.perf_counter()
        try:
            with self._engine.connect() as conn:
                self._apply_timeouts(conn, policy)
                cursor = conn.exec_driver_sql(sql)
                affected = int(cursor.rowcount) if cursor.rowcount is not None and cursor.rowcount >= 0 else 0
                if affected > policy.max_affected_rows:
                    conn.rollback()
                    raise DatabaseExecutionError(
                        f"Write rolled back: affected {affected} rows, exceeding policy max_affected_rows={policy.max_affected_rows}.",
                        error_code="POLICY_MAX_AFFECTED_ROWS",
                        recoverable=False,
                    )
                columns = list(cursor.keys()) if cursor.returns_rows else []
                fetched = cursor.fetchmany(policy.max_rows + 1) if cursor.returns_rows else []
                conn.commit()
        except DatabaseExecutionError:
            raise
        except Exception as exc:
            code = _extract_pgcode(exc)
            raise DatabaseExecutionError(
                sanitize_error(exc),
                error_code=code,
                recoverable=code not in _NON_RECOVERABLE_SQLSTATES,
            ) from exc

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        truncated = len(fetched) > policy.max_rows
        rows = [tuple(r) for r in fetched[: policy.max_rows]]
        return QueryResult(
            columns=columns,
            rows=rows,
            row_count=affected if not rows else len(rows),
            truncated=truncated,
            duration_ms=duration_ms,
            operation="WRITE",
        )

    def dispose(self) -> None:
        self._engine.dispose()
