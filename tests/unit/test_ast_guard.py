"""Comprehensive SQLi and guardrail bypass tests for ASTGuard."""

from __future__ import annotations

import pytest

from app.pipeline.ast_guard import ASTGuard
from app.policies.models import OperationPolicy
from app.schema.models import ColumnInfo, SchemaGraph, TableInfo


def _sample_schema() -> SchemaGraph:
    return SchemaGraph(
        dialect="postgres",
        tables=[
            TableInfo(
                name="customers",
                columns=[
                    ColumnInfo(name="id", data_type="integer", is_primary_key=True),
                    ColumnInfo(name="full_name", data_type="varchar(120)"),
                    ColumnInfo(name="email", data_type="varchar(160)"),
                    ColumnInfo(name="password_hash", data_type="text"),
                ],
            ),
            TableInfo(
                name="orders",
                columns=[
                    ColumnInfo(name="id", data_type="integer", is_primary_key=True),
                    ColumnInfo(name="customer_id", data_type="integer"),
                    ColumnInfo(name="status", data_type="varchar(24)"),
                    ColumnInfo(name="total_amount", data_type="numeric(12,2)"),
                ],
            ),
        ],
    )


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1; DROP TABLE customers",
        "DROP TABLE customers",
        "TRUNCATE TABLE orders",
        "ALTER TABLE orders ADD COLUMN x INT",
        "CREATE TABLE evil (id INT)",
        "GRANT ALL ON orders TO public",
        "COPY orders TO '/tmp/leak.csv'",
        "SET statement_timeout = 0",
        "SELECT * INTO stolen_copy FROM orders",
        "SELECT * FROM orders FOR UPDATE",
        "SELECT pg_sleep(10)",
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT set_config('search_path', 'public', false)",
        "SELECT * FROM pg_catalog.pg_tables",
        "EXPLAIN ANALYZE SELECT * FROM orders",
        r"\copy orders to '/tmp/x'",
        "INSERT INTO orders (id, customer_id) VALUES (1, 1)",
        "UPDATE orders SET status = 'paid' WHERE id = 1",
        "DELETE FROM orders WHERE id = 1",
        "WITH d AS (DELETE FROM orders WHERE id = 1 RETURNING *) SELECT * FROM d",
    ],
)
def test_read_only_blocks_dangerous_and_mutating_sql(sql: str):
    guard = ASTGuard()
    res = guard.validate(sql, OperationPolicy(mode="read_only"), _sample_schema())
    assert res.allowed is False
    assert res.operation == "BLOCKED"
    assert res.violations


def test_limit_injection_and_clamping():
    guard = ASTGuard()
    policy = OperationPolicy(mode="read_only", max_rows=50)

    r1 = guard.validate("SELECT id, status FROM orders", policy, _sample_schema())
    assert r1.allowed is True
    assert r1.injected_limit == 50
    assert "LIMIT 50" in r1.normalized_sql.upper()

    r2 = guard.validate("SELECT id FROM orders LIMIT 9999", policy, _sample_schema())
    assert r2.allowed is True
    assert "LIMIT 50" in r2.normalized_sql.upper()
    assert any("clamped" in w.lower() for w in r2.warnings)


def test_cte_alias_allowed_and_blocked_column_enforced():
    guard = ASTGuard()
    schema = _sample_schema()
    policy = OperationPolicy(
        mode="read_only",
        allowed_tables=["customers", "orders"],
        blocked_columns=["customers.password_hash"],
    )

    ok = guard.validate(
        "WITH paid AS (SELECT id, customer_id FROM orders WHERE status = 'paid') "
        "SELECT p.id, c.full_name FROM paid p JOIN customers c ON c.id = p.customer_id",
        policy,
        schema,
    )
    assert ok.allowed is True

    # Direct & aliased blocked column rejected
    bad_col = guard.validate("SELECT c.password_hash FROM customers c", policy, schema)
    assert bad_col.allowed is False

    # SELECT * on table owning blocked column rejected
    bad_star = guard.validate("SELECT * FROM customers", policy, schema)
    assert bad_star.allowed is False

    # SELECT * on orders (which does NOT own password_hash) allowed
    ok_star = guard.validate("SELECT * FROM orders", policy, schema)
    assert ok_star.allowed is True


@pytest.mark.parametrize(
    "bad_write",
    [
        "UPDATE orders SET status = 'cancelled'",
        "DELETE FROM orders",
        "UPDATE orders SET status = 'cancelled' WHERE 1 = 1",
        "DELETE FROM orders WHERE true",
        "DELETE FROM orders WHERE NOT false",
        "UPDATE orders SET status = 'cancelled' WHERE id = 5 OR 1 = 1",
        "DELETE FROM orders WHERE id = id",
    ],
)
def test_safe_write_rejects_missing_or_tautological_where(bad_write: str):
    guard = ASTGuard()
    res = guard.validate(bad_write, OperationPolicy(mode="safe_write"), _sample_schema())
    assert res.allowed is False
    assert res.violations


def test_safe_write_allows_scoped_mutation_and_hashes_canonical_sql():
    guard = ASTGuard()
    policy = OperationPolicy(mode="safe_write")
    r1 = guard.validate(
        "UPDATE orders SET status = 'cancelled' WHERE id = 42 AND status = 'pending'",
        policy,
        _sample_schema(),
    )
    r2 = guard.validate(
        "/* harmless comment */ update orders set status='cancelled' where id=42 and status='pending'",
        policy,
        _sample_schema(),
    )
    assert r1.allowed is True
    assert r1.is_write is True
    assert r1.operation == "UPDATE"
    assert r1.sql_hash == r2.sql_hash
