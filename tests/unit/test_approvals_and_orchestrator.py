"""Tests for 2-gate HITL orchestrator, bounded retries, approval tokens, and ToolRegistry."""

from __future__ import annotations

import pytest

from app.adapters.base import ExplainPlan, QueryResult, WritePreview
from app.audit.store import AuditStore
from app.config import Settings
from app.connections.manager import ConnectionContext
from app.llm.base import GeneratedSQL
from app.pipeline.orchestrator import NLToSQLOrchestrator, RunStateError
from app.policies.approvals import ApprovalError, ApprovalStore
from app.policies.models import OperationPolicy
from app.runs.store import RunStore
from app.sandbox.engine import SQLiteFallbackEngine
from app.sandbox.models import FixtureTable, TestAssertion, TestCase, TestSuite
from app.sandbox.verifier import SandboxVerifier
from app.schema.cache import SchemaCache
from app.schema.models import ColumnInfo, SchemaGraph, TableInfo
from app.tools.base import ToolPolicyError
from app.tools.builtins import build_default_tool_registry


def _schema() -> SchemaGraph:
    return SchemaGraph(
        dialect="postgres",
        tables=[
            TableInfo(
                name="orders",
                columns=[
                    ColumnInfo(name="id", data_type="integer", is_primary_key=True),
                    ColumnInfo(name="status", data_type="varchar(24)"),
                    ColumnInfo(name="total_amount", data_type="numeric(10,2)"),
                ],
            ),
        ],
    )


class FakeAdapter:
    dialect = "postgres"

    def __init__(self):
        self.executed_reads: list[str] = []
        self.executed_writes: list[str] = []

    def ping(self): pass
    def introspect_schema(self): return _schema()

    def explain(self, sql: str, policy: OperationPolicy) -> ExplainPlan:
        return ExplainPlan(raw_plan=[], total_cost=12.5, plan_rows=2, node_type="Seq Scan")

    def execute_read(self, sql: str, policy: OperationPolicy) -> QueryResult:
        self.executed_reads.append(sql)
        return QueryResult(columns=["id", "status", "total_amount"], rows=[(1, "paid", 100.0)], row_count=1, duration_ms=1.2)

    def preview_write(self, sql: str, policy: OperationPolicy) -> WritePreview:
        return WritePreview(explain_plan=self.explain(sql, policy), estimated_affected_rows=1, preview_mode="transactional_rollback")

    def execute_write(self, sql: str, policy: OperationPolicy) -> QueryResult:
        self.executed_writes.append(sql)
        return QueryResult(columns=[], rows=[], row_count=1, duration_ms=1.5, operation="WRITE")

    def dispose(self): pass


class ScriptedLLM:
    provider_name = "scripted"
    model_name = "test"

    def __init__(self, sql_responses: list[str], suite: TestSuite | None = None):
        self._sqls = list(sql_responses)
        self._calls = 0
        self._suite = suite or TestSuite(
            operation_intent="read",
            tables_used=["orders"],
            cases=[
                TestCase(
                    id="t1",
                    name="Paid orders only",
                    fixtures=[
                        FixtureTable(
                            table="orders",
                            rows=[
                                {"id": 1, "status": "paid", "total_amount": 100.0},
                                {"id": 2, "status": "cancelled", "total_amount": 50.0},
                            ],
                        )
                    ],
                    assertion=TestAssertion(
                        kind="rows_match",
                        expected_rows=[{"id": 1, "status": "paid", "total_amount": 100.0}],
                    ),
                )
            ],
        )

    def generate_structured(self, *, system_prompt: str, user_prompt: str, response_model):
        if response_model is TestSuite:
            return self._suite.model_copy(deep=True)
        sql = self._sqls[min(self._calls, len(self._sqls) - 1)]
        self._calls += 1
        return GeneratedSQL(sql=sql, operation="SELECT", explanation=f"Attempt {self._calls}")


def _make_ctx(adapter: FakeAdapter, policy: OperationPolicy | None = None) -> ConnectionContext:
    return ConnectionContext(
        connection_id="conn_1",
        session_id="sess_1",
        dialect="postgres",
        dsn_preview="postgresql://***:***@host/db",
        sslmode="require",
        adapter=adapter,
        policy=policy or OperationPolicy(),
    )


def test_self_correction_loop_and_gate2_single_use_and_policy_invalidation():
    adapter = FakeAdapter()
    # First attempt returns wrong filter (fails sandbox), second fixes SQL and passes!
    llm = ScriptedLLM(
        [
            "SELECT id, status, total_amount FROM orders WHERE status = 'cancelled'",
            "SELECT id, status, total_amount FROM orders WHERE status = 'paid' ORDER BY id",
        ]
    )
    settings = Settings(max_self_correction_retries=2)
    orch = NLToSQLOrchestrator(
        settings=settings,
        llm=llm,
        sandbox_verifier=SandboxVerifier(SQLiteFallbackEngine()),
        run_store=RunStore(),
        approval_store=ApprovalStore(default_ttl_seconds=300),
        audit_store=AuditStore(),
    )
    ctx = _make_ctx(adapter)
    schema = _schema()

    run = orch.propose_test_cases(ctx, schema, "Show paid orders")
    assert run.state == "draft_tests"

    # Cannot verify before Gate 1 approval
    with pytest.raises(RunStateError):
        orch.generate_and_verify(ctx, schema, run.run_id)

    run = orch.approve_test_cases(ctx, schema, run.run_id)
    assert run.state == "tests_approved"

    outcome = orch.generate_and_verify(ctx, schema, run.run_id)
    assert outcome.run.state == "awaiting_main_approval"
    assert outcome.run.attempts == 2
    assert outcome.approval_token is not None

    # Wrong token fails closed
    with pytest.raises(ApprovalError):
        orch.apply_to_main(ctx, schema, run.run_id, "wrong-token")

    # Valid token executes once on main DB
    applied = orch.apply_to_main(ctx, schema, run.run_id, outcome.approval_token)
    assert applied.state == "executed_on_main"
    assert applied.main_result is not None and applied.main_result.row_count == 1
    assert len(adapter.executed_reads) == 1

    # Replaying the same run / token fails
    with pytest.raises(RunStateError):
        orch.apply_to_main(ctx, schema, run.run_id, outcome.approval_token)


def test_policy_block_never_retries():
    adapter = FakeAdapter()
    llm = ScriptedLLM(["DROP TABLE orders", "SELECT 1"])
    orch = NLToSQLOrchestrator(
        settings=Settings(max_self_correction_retries=3),
        llm=llm,
        sandbox_verifier=SandboxVerifier(SQLiteFallbackEngine()),
        run_store=RunStore(),
        approval_store=ApprovalStore(),
        audit_store=AuditStore(),
    )
    ctx = _make_ctx(adapter)
    schema = _schema()
    run = orch.propose_test_cases(ctx, schema, "Drop orders")
    orch.approve_test_cases(ctx, schema, run.run_id)
    outcome = orch.generate_and_verify(ctx, schema, run.run_id)
    assert outcome.run.state == "blocked"
    assert outcome.run.attempts == 1
    assert outcome.approval_token is None


def test_tool_registry_enforces_schema_and_policy():
    cache = SchemaCache()
    cache.set("conn_1", _schema())
    audit = AuditStore()
    registry = build_default_tool_registry(cache, audit)
    ctx = _make_ctx(FakeAdapter())

    assert len(registry.export_llm_schemas(ctx.policy)) == 4
    res = registry.execute("validate_sql", {"sql": "DROP TABLE orders"}, ctx)
    assert res["allowed"] is False
    res_list = registry.execute("list_tables", {}, ctx)
    assert res_list["tables"][0]["name"] == "orders"

    # Register a mock write tool requiring approval and confirm fail-closed behavior
    class DummyWriteTool:
        from app.tools.base import ToolSpec
        from pydantic import BaseModel

        class _Args(BaseModel):
            note: str

        spec = ToolSpec(
            name="dummy_write",
            description="test",
            args_schema=_Args,
            risk_level="write_db",
            requires_approval=True,
        )

        def run(self, ctx, args):
            return {"ok": True}

    registry.register(DummyWriteTool())
    with pytest.raises(ToolPolicyError):
        registry.execute("dummy_write", {"note": "x"}, ctx)
