"""Isolated sandbox engines: Postgres native (primary) + DuckDB/SQLite fallback."""

from __future__ import annotations

import datetime as dt
import decimal
import json
import secrets
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

import sqlglot

from app.adapters.postgres import load_pg_driver
from app.config import Settings
from app.pipeline.output_guard import make_json_safe
from app.policies.models import OperationPolicy
from app.sandbox.models import CaseExecutionOutput, FixtureTable, TestCase
from app.schema.models import TableInfo
from app.security.redact import sanitize_error


@dataclass
class SandboxHandle:
    """Handle pointing to one ephemeral isolated sandbox schema or in-memory DB."""

    sandbox_id: str
    schema_name: str
    table_names: list[str] = field(default_factory=list)
    conn: Any = None


class SandboxEngine(Protocol):
    """Protocol for isolated synthetic-fixture SQL test execution."""

    parity_mode: Literal["postgres_native", "transpiled_fallback"]
    engine_name: str

    def provision(self, tables: list[TableInfo]) -> SandboxHandle: ...

    def seed(self, handle: SandboxHandle, fixtures: list[FixtureTable]) -> None: ...

    def execute_case(
        self,
        handle: SandboxHandle,
        sql: str,
        test_case: TestCase,
        policy: OperationPolicy,
    ) -> CaseExecutionOutput: ...

    def teardown(self, handle: SandboxHandle) -> None: ...


def _sqlite_type(pg_type: str) -> str:
    t = pg_type.lower()
    if any(k in t for k in ("int", "serial")):
        return "INTEGER"
    if any(k in t for k in ("bool",)):
        return "INTEGER"
    if any(k in t for k in ("numeric", "decimal", "real", "double", "float")):
        return "REAL"
    return "TEXT"


def _normalize_fixture_value_for_sqlite(val: Any) -> Any:
    if isinstance(val, bool):
        return 1 if val else 0
    if isinstance(val, (dict, list)):
        return json.dumps(val)
    if isinstance(val, (dt.datetime, dt.date, dt.time)):
        return val.isoformat()
    if isinstance(val, decimal.Decimal):
        return float(val)
    return val


def _quote_ident(name: str) -> str:
    escaped = name.replace('"', '""')
    return f'"{escaped}"'


def _restore_bool_columns(rows: list[dict[str, Any]], bool_cols: set[str]) -> list[dict[str, Any]]:
    if not bool_cols:
        return rows
    restored: list[dict[str, Any]] = []
    for row in rows:
        new_row = {}
        for k, v in row.items():
            if k.lower() in bool_cols and isinstance(v, int) and v in (0, 1):
                new_row[k] = bool(v)
            else:
                new_row[k] = v
        restored.append(new_row)
    return restored


def _rows_to_dicts(columns: list[str], rows: list[tuple[Any, ...]]) -> list[dict[str, Any]]:
    return [
        {col: make_json_safe(val) for col, val in zip(columns, row)}
        for row in rows
    ]


class PostgresSandboxEngine:
    """Dedicated isolated PostgreSQL sandbox using ephemeral sbx_<uuid> schemas."""

    parity_mode: Literal["postgres_native", "transpiled_fallback"] = "postgres_native"
    engine_name = "postgresql"

    def __init__(self, sandbox_dsn: str, *, statement_timeout_ms: int = 5000) -> None:
        self._sandbox_dsn = sandbox_dsn
        self._statement_timeout_ms = int(statement_timeout_ms)
        _, self._driver, self._pg_sql = load_pg_driver()

    def provision(self, tables: list[TableInfo]) -> SandboxHandle:
        sandbox_id = secrets.token_hex(8)
        schema_name = f"sbx_{sandbox_id}"
        conn = self._driver.connect(self._sandbox_dsn)
        conn.autocommit = False
        pg_sql = self._pg_sql

        with conn.cursor() as cur:
            cur.execute(f"SET LOCAL statement_timeout = '{self._statement_timeout_ms}ms'")
            cur.execute(pg_sql.SQL("CREATE SCHEMA {}").format(pg_sql.Identifier(schema_name)))
            cur.execute(pg_sql.SQL("SET LOCAL search_path TO {}").format(pg_sql.Identifier(schema_name)))

            for tbl in tables:
                col_defs = []
                for col in tbl.columns:
                    col_type = col.data_type or "text"
                    # Replace serial/nextval defaults in synthetic fixtures safely.
                    parts = [pg_sql.Identifier(col.name), pg_sql.SQL(col_type)]
                    if col.is_primary_key:
                        parts.append(pg_sql.SQL("PRIMARY KEY"))
                    col_defs.append(pg_sql.SQL(" ").join(parts))
                if not col_defs:
                    continue
                create_stmt = pg_sql.SQL("CREATE TABLE {}.{} ({})").format(
                    pg_sql.Identifier(schema_name),
                    pg_sql.Identifier(tbl.name),
                    pg_sql.SQL(", ").join(col_defs),
                )
                cur.execute(create_stmt)
        conn.commit()
        return SandboxHandle(
            sandbox_id=sandbox_id,
            schema_name=schema_name,
            table_names=[t.name for t in tables],
            conn=conn,
        )

    def seed(self, handle: SandboxHandle, fixtures: list[FixtureTable]) -> None:
        pg_sql = self._pg_sql
        allowed_tables = {t.lower() for t in handle.table_names}
        with handle.conn.cursor() as cur:
            for fx in fixtures:
                if fx.table.lower() not in allowed_tables:
                    raise ValueError(f"Fixture table '{fx.table}' is not provisioned in sandbox.")
                for row in fx.rows:
                    if not row:
                        continue
                    cols = list(row.keys())
                    placeholders = [pg_sql.Placeholder()] * len(cols)
                    stmt = pg_sql.SQL("INSERT INTO {}.{} ({}) VALUES ({})").format(
                        pg_sql.Identifier(handle.schema_name),
                        pg_sql.Identifier(fx.table),
                        pg_sql.SQL(", ").join(pg_sql.Identifier(c) for c in cols),
                        pg_sql.SQL(", ").join(placeholders),
                    )
                    cur.execute(stmt, [row[c] for c in cols])
        handle.conn.commit()

    def _snapshot(self, cur: Any, schema_name: str, table_name: str) -> list[dict[str, Any]]:
        pg_sql = self._pg_sql
        cur.execute(
            pg_sql.SQL("SELECT * FROM {}.{}").format(
                pg_sql.Identifier(schema_name),
                pg_sql.Identifier(table_name),
            )
        )
        cols = [d[0] for d in (cur.description or [])]
        return _rows_to_dicts(cols, cur.fetchmany(500))

    def execute_case(
        self,
        handle: SandboxHandle,
        sql: str,
        test_case: TestCase,
        policy: OperationPolicy,
    ) -> CaseExecutionOutput:
        pg_sql = self._pg_sql
        started = time.perf_counter()
        snapshot_tables: list[str] = []
        if test_case.assertion.kind == "state_diff":
            if test_case.assertion.target_table:
                snapshot_tables.append(test_case.assertion.target_table)
            snapshot_tables.extend(test_case.assertion.unchanged_tables)

        try:
            with handle.conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = '{self._statement_timeout_ms}ms'")
                cur.execute(pg_sql.SQL("SET LOCAL search_path TO {}").format(pg_sql.Identifier(handle.schema_name)))

                before: dict[str, list[dict[str, Any]]] = {}
                for tbl in snapshot_tables:
                    before[tbl.lower()] = self._snapshot(cur, handle.schema_name, tbl)

                if test_case.assertion.kind != "state_diff":
                    cur.execute("SET LOCAL transaction_read_only = on")

                cur.execute(sql)
                if cur.description:
                    cols = [d[0] for d in cur.description]
                    fetched = cur.fetchmany(policy.max_rows)
                    rows = _rows_to_dicts(cols, fetched)
                    row_count = len(rows)
                else:
                    cols = []
                    rows = []
                    row_count = int(cur.rowcount) if cur.rowcount and cur.rowcount >= 0 else 0

                after: dict[str, list[dict[str, Any]]] = {}
                for tbl in snapshot_tables:
                    after[tbl.lower()] = self._snapshot(cur, handle.schema_name, tbl)

            handle.conn.rollback()
            return CaseExecutionOutput(
                columns=cols,
                rows=rows,
                row_count=row_count,
                table_snapshots_before=before,
                table_snapshots_after=after,
                duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            )
        except Exception as exc:
            handle.conn.rollback()
            return CaseExecutionOutput(
                error=sanitize_error(exc),
                duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            )

    def teardown(self, handle: SandboxHandle) -> None:
        pg_sql = self._pg_sql
        if handle.conn is None:
            return
        try:
            handle.conn.rollback()
            with handle.conn.cursor() as cur:
                cur.execute(
                    pg_sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                        pg_sql.Identifier(handle.schema_name)
                    )
                )
            handle.conn.commit()
        except Exception:
            pass
        finally:
            try:
                handle.conn.close()
            except Exception:
                pass


class SQLiteFallbackEngine:
    """Zero-Docker in-memory fallback using sqlglot postgres->sqlite transpilation."""

    parity_mode: Literal["postgres_native", "transpiled_fallback"] = "transpiled_fallback"
    engine_name = "sqlite_fallback"

    def __init__(self, *, statement_timeout_ms: int = 5000) -> None:
        self._timeout_ms = statement_timeout_ms
        self._bool_cols_by_table: dict[str, set[str]] = {}

    def provision(self, tables: list[TableInfo]) -> SandboxHandle:
        sandbox_id = secrets.token_hex(8)
        conn = sqlite3.connect(":memory:")
        self._bool_cols_by_table = {}
        cur = conn.cursor()
        for tbl in tables:
            cols_sql = []
            bools: set[str] = set()
            for col in tbl.columns:
                if "bool" in col.data_type.lower():
                    bools.add(col.name.lower())
                ctype = _sqlite_type(col.data_type)
                pk = " PRIMARY KEY" if col.is_primary_key else ""
                cols_sql.append(f"{_quote_ident(col.name)} {ctype}{pk}")
            self._bool_cols_by_table[tbl.name.lower()] = bools
            if cols_sql:
                cur.execute(f"CREATE TABLE {_quote_ident(tbl.name)} ({', '.join(cols_sql)})")
        conn.commit()
        return SandboxHandle(
            sandbox_id=sandbox_id,
            schema_name="main",
            table_names=[t.name for t in tables],
            conn=conn,
        )

    def seed(self, handle: SandboxHandle, fixtures: list[FixtureTable]) -> None:
        allowed_tables = {t.lower() for t in handle.table_names}
        cur = handle.conn.cursor()
        for fx in fixtures:
            if fx.table.lower() not in allowed_tables:
                raise ValueError(f"Fixture table '{fx.table}' is not provisioned in sandbox.")
            for row in fx.rows:
                if not row:
                    continue
                cols = list(row.keys())
                col_sql = ", ".join(_quote_ident(c) for c in cols)
                placeholders = ", ".join("?" for _ in cols)
                values = [_normalize_fixture_value_for_sqlite(row[c]) for c in cols]
                cur.execute(
                    f"INSERT INTO {_quote_ident(fx.table)} ({col_sql}) VALUES ({placeholders})",
                    values,
                )
        handle.conn.commit()

    def _snapshot(self, cur: sqlite3.Cursor, table_name: str) -> list[dict[str, Any]]:
        cur.execute(f"SELECT * FROM {_quote_ident(table_name)}")
        cols = [d[0] for d in (cur.description or [])]
        rows = _rows_to_dicts(cols, cur.fetchmany(500))
        return _restore_bool_columns(rows, self._bool_cols_by_table.get(table_name.lower(), set()))

    def execute_case(
        self,
        handle: SandboxHandle,
        sql: str,
        test_case: TestCase,
        policy: OperationPolicy,
    ) -> CaseExecutionOutput:
        started = time.perf_counter()
        snapshot_tables: list[str] = []
        if test_case.assertion.kind == "state_diff":
            if test_case.assertion.target_table:
                snapshot_tables.append(test_case.assertion.target_table)
            snapshot_tables.extend(test_case.assertion.unchanged_tables)

        try:
            transpiled = sqlglot.transpile(sql, read="postgres", write="sqlite")[0]
            deadline = time.monotonic() + (self._timeout_ms / 1000.0)
            handle.conn.set_progress_handler(
                lambda: 1 if time.monotonic() > deadline else 0, 1000
            )
            cur = handle.conn.cursor()

            before: dict[str, list[dict[str, Any]]] = {}
            for tbl in snapshot_tables:
                before[tbl.lower()] = self._snapshot(cur, tbl)

            cur.execute(transpiled)
            if cur.description:
                cols = [d[0] for d in cur.description]
                raw_rows = _rows_to_dicts(cols, cur.fetchmany(policy.max_rows))
                all_bools = set().union(*self._bool_cols_by_table.values()) if self._bool_cols_by_table else set()
                rows = _restore_bool_columns(raw_rows, all_bools)
                row_count = len(rows)
            else:
                cols = []
                rows = []
                row_count = int(cur.rowcount) if cur.rowcount and cur.rowcount >= 0 else 0

            after: dict[str, list[dict[str, Any]]] = {}
            for tbl in snapshot_tables:
                after[tbl.lower()] = self._snapshot(cur, tbl)

            handle.conn.rollback()
            return CaseExecutionOutput(
                columns=cols,
                rows=rows,
                row_count=row_count,
                table_snapshots_before=before,
                table_snapshots_after=after,
                duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            )
        except Exception as exc:
            try:
                handle.conn.rollback()
            except Exception:
                pass
            return CaseExecutionOutput(
                error=sanitize_error(exc),
                duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            )

    def teardown(self, handle: SandboxHandle) -> None:
        if handle.conn is not None:
            try:
                handle.conn.close()
            except Exception:
                pass


def build_sandbox_engine(settings: Settings) -> SandboxEngine:
    """Create primary PostgresSandboxEngine, or zero-Docker fallback when configured."""
    if settings.sandbox_database_url.strip():
        return PostgresSandboxEngine(
            settings.sandbox_database_url.strip(),
            statement_timeout_ms=settings.sandbox_statement_timeout_ms,
        )
    if not settings.sandbox_allow_fallback:
        raise RuntimeError(
            "SANDBOX_DATABASE_URL is not configured and SANDBOX_ALLOW_FALLBACK=false."
        )
    if settings.sandbox_preferred_fallback == "duckdb":
        try:
            import duckdb  # noqa: F401  # type: ignore[import-not-found]
            # Future DuckDB engine slot; use SQLite fallback until DuckDB adapter is enabled.
        except ImportError:
            pass
    return SQLiteFallbackEngine(statement_timeout_ms=settings.sandbox_statement_timeout_ms)
