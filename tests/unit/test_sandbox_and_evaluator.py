"""Unit tests for isolated sandbox execution, fixture SQLi safety, and assertions."""

from __future__ import annotations

from app.policies.models import OperationPolicy
from app.sandbox.engine import SQLiteFallbackEngine
from app.sandbox.models import FixtureTable, TestAssertion, TestCase, TestSuite
from app.sandbox.verifier import SandboxVerifier
from app.schema.models import ColumnInfo, SchemaGraph, TableInfo


def _schema() -> SchemaGraph:
    return SchemaGraph(
        dialect="postgres",
        tables=[
            TableInfo(
                name="customers",
                columns=[
                    ColumnInfo(name="id", data_type="integer", is_primary_key=True),
                    ColumnInfo(name="full_name", data_type="varchar(100)"),
                    ColumnInfo(name="is_active", data_type="boolean"),
                ],
            ),
            TableInfo(
                name="orders",
                columns=[
                    ColumnInfo(name="id", data_type="integer", is_primary_key=True),
                    ColumnInfo(name="customer_id", data_type="integer"),
                    ColumnInfo(name="status", data_type="varchar(24)"),
                    ColumnInfo(name="total_amount", data_type="numeric(10,2)"),
                ],
            ),
        ],
    )


def test_sandbox_read_cases_and_fixture_sqli_parameterization():
    verifier = SandboxVerifier(SQLiteFallbackEngine())
    suite = TestSuite(
        operation_intent="read",
        tables_used=["customers"],
        cases=[
            TestCase(
                id="c1",
                name="Active users including SQLi-like literal name",
                fixtures=[
                    FixtureTable(
                        table="customers",
                        rows=[
                            {"id": 1, "full_name": "Robert'); DROP TABLE customers; --", "is_active": True},
                            {"id": 2, "full_name": "Inactive", "is_active": False},
                        ],
                    )
                ],
                assertion=TestAssertion(
                    kind="rows_match",
                    expected_rows=[{"id": 1, "full_name": "Robert'); DROP TABLE customers; --"}],
                ),
            ),
            TestCase(
                id="c2",
                name="Empty when all inactive",
                case_type="edge_case",
                fixtures=[
                    FixtureTable(
                        table="customers",
                        rows=[{"id": 3, "full_name": "Nobody", "is_active": False}],
                    )
                ],
                assertion=TestAssertion(kind="rows_match", expected_rows=[]),
            ),
        ],
    )

    report = verifier.verify(
        "SELECT id, full_name FROM customers WHERE is_active = TRUE ORDER BY id",
        suite,
        _schema(),
        OperationPolicy(mode="read_only"),
    )
    assert report.parity_mode == "transpiled_fallback"
    assert report.all_passed is True
    assert report.passed_count == 2
    assert report.failed_count == 0


def test_sandbox_write_state_diff_and_table_isolation():
    verifier = SandboxVerifier(SQLiteFallbackEngine())
    suite = TestSuite(
        operation_intent="write",
        tables_used=["orders", "customers"],
        cases=[
            TestCase(
                id="w1",
                name="Cancels pending order without touching paid order or customers",
                case_type="negative_guard",
                fixtures=[
                    FixtureTable(
                        table="customers",
                        rows=[{"id": 1, "full_name": "Asha", "is_active": True}],
                    ),
                    FixtureTable(
                        table="orders",
                        rows=[
                            {"id": 10, "customer_id": 1, "status": "pending", "total_amount": 50.0},
                            {"id": 11, "customer_id": 1, "status": "paid", "total_amount": 100.0},
                        ],
                    ),
                ],
                assertion=TestAssertion(
                    kind="state_diff",
                    target_table="orders",
                    expected_table_rows=[
                        {"id": 10, "customer_id": 1, "status": "cancelled", "total_amount": 50.0},
                        {"id": 11, "customer_id": 1, "status": "paid", "total_amount": 100.0},
                    ],
                    unchanged_tables=["customers"],
                ),
            ),
        ],
    )

    # Bad SQL that accidentally updates paid order fails negative_guard
    bad = verifier.verify(
        "UPDATE orders SET status = 'cancelled' WHERE total_amount > 0",
        suite,
        _schema(),
        OperationPolicy(mode="safe_write"),
    )
    assert bad.all_passed is False
    assert bad.failed_count == 1

    # Properly scoped SQL passes
    good = verifier.verify(
        "UPDATE orders SET status = 'cancelled' WHERE status = 'pending'",
        suite,
        _schema(),
        OperationPolicy(mode="safe_write"),
    )
    assert good.all_passed is True
    assert good.passed_count == 1
