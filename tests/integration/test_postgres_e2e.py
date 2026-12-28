"""Live PostgreSQL integration tests (skipped unless TEST_DATABASE_URL is set)."""

from __future__ import annotations

import os

import pytest

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL", "").strip()
SANDBOX_DATABASE_URL = os.getenv("SANDBOX_DATABASE_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="Set TEST_DATABASE_URL to run live PostgreSQL integration tests.",
)


def test_live_postgres_introspection_and_read_only_tx():
    from app.adapters.base import DatabaseExecutionError
    from app.adapters.postgres import PostgresAdapter
    from app.policies.models import OperationPolicy
    from app.security.ssrf import SSRFGuard

    resolved = SSRFGuard().validate_and_resolve(
        TEST_DATABASE_URL, allow_private=True, default_sslmode="prefer"
    )
    adapter = PostgresAdapter(resolved)
    try:
        adapter.ping()
        schema = adapter.introspect_schema()
        assert len(schema.tables) > 0

        res = adapter.execute_read("SELECT 1 AS ok", OperationPolicy(mode="read_only"))
        assert res.columns == ["ok"]
        assert res.rows == [(1,)]

        with pytest.raises(DatabaseExecutionError):
            adapter.execute_read("CREATE TABLE _should_fail (id int)", OperationPolicy(mode="read_only"))
    finally:
        adapter.dispose()


@pytest.mark.skipif(
    not SANDBOX_DATABASE_URL,
    reason="Set SANDBOX_DATABASE_URL to test native isolated PostgreSQL sandbox.",
)
def test_live_postgres_sandbox_isolation_and_teardown():
    from app.policies.models import OperationPolicy
    from app.sandbox.engine import PostgresSandboxEngine
    from app.sandbox.models import FixtureTable, TestAssertion, TestCase, TestSuite
    from app.sandbox.verifier import SandboxVerifier
    from app.schema.models import ColumnInfo, SchemaGraph, TableInfo

    schema = SchemaGraph(
        dialect="postgres",
        tables=[
            TableInfo(
                name="items",
                columns=[
                    ColumnInfo(name="id", data_type="integer", is_primary_key=True),
                    ColumnInfo(name="label", data_type="text"),
                ],
            )
        ],
    )
    suite = TestSuite(
        operation_intent="read",
        tables_used=["items"],
        cases=[
            TestCase(
                id="pg_1",
                name="Native Postgres sandbox check",
                fixtures=[FixtureTable(table="items", rows=[{"id": 1, "label": "alpha"}])],
                assertion=TestAssertion(kind="rows_match", expected_rows=[{"id": 1, "label": "alpha"}]),
            )
        ],
    )
    verifier = SandboxVerifier(PostgresSandboxEngine(SANDBOX_DATABASE_URL))
    report = verifier.verify("SELECT id, label FROM items ORDER BY id", suite, schema, OperationPolicy())
    assert report.parity_mode == "postgres_native"
    assert report.all_passed is True
