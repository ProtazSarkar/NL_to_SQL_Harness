"""End-to-end FastAPI TestClient tests covering sessions, HITL gates, and policy locks."""

from __future__ import annotations

import socket

from fastapi.testclient import TestClient

from app.adapters.base import ExplainPlan, QueryResult, TableBrowseResult, WritePreview
from app.api.deps import AppContainer
from app.config import Settings
from app.main import create_app
from app.policies.models import OperationPolicy
from app.schema.models import ColumnInfo, SchemaGraph, TableInfo
from app.security.ssrf import SSRFGuard


def _demo_schema() -> SchemaGraph:
    return SchemaGraph(
        dialect="postgres",
        tables=[
            TableInfo(
                name="orders",
                columns=[
                    ColumnInfo(name="id", data_type="integer", is_primary_key=True),
                    ColumnInfo(name="customer_id", data_type="integer"),
                    ColumnInfo(name="status", data_type="varchar(24)"),
                    ColumnInfo(name="total_amount", data_type="numeric(10,2)"),
                ],
            ),
            TableInfo(
                name="customers",
                columns=[
                    ColumnInfo(name="id", data_type="integer", is_primary_key=True),
                    ColumnInfo(name="full_name", data_type="varchar(120)"),
                    ColumnInfo(name="email", data_type="varchar(160)"),
                    ColumnInfo(name="password_hash", data_type="text"),
                    ColumnInfo(name="is_active", data_type="boolean"),
                ],
            ),
        ],
    )


class _StubAdapter:
    dialect = "postgres"

    def ping(self): pass
    def introspect_schema(self): return _demo_schema()
    def explain(self, sql: str, policy: OperationPolicy):
        return ExplainPlan(raw_plan=[], total_cost=10.0, plan_rows=1, node_type="Index Scan")
    def execute_read(self, sql: str, policy: OperationPolicy):
        return QueryResult(columns=["id", "customer_id", "status", "total_amount"], rows=[(1, 10, "paid", 100.0)], row_count=1, duration_ms=0.9)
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
    ):
        sample = {"id": 1, "full_name": "Asha", "email": "asha@example.com", "password_hash": "secret", "is_active": True}
        row = tuple(sample.get(c) for c in columns)
        return TableBrowseResult(columns=columns, rows=[row], total_count=1, duration_ms=1.1)
    def preview_write(self, sql: str, policy: OperationPolicy):
        return WritePreview(explain_plan=self.explain(sql, policy), estimated_affected_rows=1)
    def execute_write(self, sql: str, policy: OperationPolicy):
        return QueryResult(row_count=1, duration_ms=1.1, operation="WRITE")
    def dispose(self): pass


def _make_test_app():
    settings = Settings(llm_provider="mock", allow_private_db_hosts=True, sandbox_database_url="")
    ssrf = SSRFGuard(
        resolver=lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
    )
    container = AppContainer.create(
        settings,
        ssrf_guard=ssrf,
        adapter_factory=lambda resolved: _StubAdapter(),
    )
    return create_app(settings, container=container)


def test_full_api_hitl_flow_and_session_isolation():
    app = _make_test_app()
    client_a = TestClient(app)
    client_b = TestClient(app)

    # Serve UI root & health
    assert client_a.get("/").status_code == 200
    health = client_a.get("/api/health").json()
    assert health["status"] == "ok"
    assert health["sandbox_parity_mode"] == "transpiled_fallback"

    # Connect in session A (credentials never echoed back)
    conn = client_a.post(
        "/api/connections",
        json={"db_url": "postgresql://demo:supersecret@db.example.com:5432/shop_demo"},
    )
    assert conn.status_code == 201
    data = conn.json()
    assert "supersecret" not in conn.text
    conn_id = data["connection_id"]

    # Session B cannot access Session A's connection (401 without session, 404 with own session)
    assert client_b.get(f"/api/connections/{conn_id}/schema").status_code == 401
    conn_b = client_b.post(
        "/api/connections",
        json={"db_url": "postgresql://demo:pw@db.example.com:5432/other"},
    )
    assert conn_b.status_code == 201
    assert client_b.get(f"/api/connections/{conn_id}/schema").status_code == 404

    # Step 1: Propose draft tests
    run_resp = client_a.post(
        f"/api/connections/{conn_id}/runs",
        json={"prompt": "Show all paid orders"},
    )
    assert run_resp.status_code == 201
    run_id = run_resp.json()["run_id"]
    assert run_resp.json()["state"] == "draft_tests"

    # Step 2: Gate 1 approve test suite
    approve = client_a.post(f"/api/connections/{conn_id}/runs/{run_id}/tests/approve")
    assert approve.status_code == 200
    assert approve.json()["state"] == "tests_approved"

    # Step 3: Verify in isolated sandbox -> mints approval token
    verify = client_a.post(f"/api/connections/{conn_id}/runs/{run_id}/verify")
    assert verify.status_code == 200
    vbody = verify.json()
    assert vbody["state"] == "awaiting_main_approval"
    assert vbody["sandbox_report"]["all_passed"] is True
    token = vbody["approval_token"]

    # Step 4: Policy change invalidates old approval token (policy_version bump)
    patch = client_a.patch(f"/api/connections/{conn_id}/policy", json={"max_rows": 100})
    assert patch.status_code == 200
    stale_apply = client_a.post(
        f"/api/connections/{conn_id}/runs/{run_id}/apply",
        json={"approval_token": token},
    )
    assert stale_apply.status_code == 409

    # Re-verify and apply cleanly with fresh token bound to updated policy_version
    verify2 = client_a.post(f"/api/connections/{conn_id}/runs/{run_id}/verify")
    assert verify2.status_code == 200
    v2 = verify2.json()
    assert v2["state"] == "awaiting_main_approval"
    assert v2["policy_version_at_verify"] == 2
    applied = client_a.post(
        f"/api/connections/{conn_id}/runs/{run_id}/apply",
        json={"approval_token": v2["approval_token"]},
    )
    assert applied.status_code == 200
    assert applied.json()["state"] == "executed_on_main"
    assert applied.json()["main_result"]["row_count"] == 1

    # Quick read lane still works
    quick = client_a.post(f"/api/connections/{conn_id}/query", json={"prompt": "Show paid orders"})
    assert quick.status_code == 200
    assert quick.json()["status"] == "executed"

    # History contains audit entries without passwords
    hist = client_a.get(f"/api/connections/{conn_id}/history")
    assert hist.status_code == 200
    assert len(hist.json()["events"]) >= 3
    assert "supersecret" not in hist.text

    # Live DB table browser respects blocked_columns, masked_columns, and invalid order_by
    client_a.patch(
        f"/api/connections/{conn_id}/policy",
        json={"blocked_columns": ["customers.password_hash"], "masked_columns": ["email"]},
    )
    browse = client_a.get(f"/api/connections/{conn_id}/tables/customers/rows?limit=25&offset=0&order_by=id&order_dir=asc")
    assert browse.status_code == 200
    bdata = browse.json()
    assert "password_hash" not in bdata["columns"]
    assert "password_hash" in bdata["blocked_columns_omitted"]
    assert bdata["masked_columns"] == ["email"]
    email_idx = bdata["columns"].index("email")
    assert bdata["rows"][0][email_idx] == "***MASKED***"
    assert client_a.get(f"/api/connections/{conn_id}/tables/customers/rows?order_by=password_hash").status_code == 400
    assert client_a.get(f"/api/connections/{conn_id}/tables/does_not_exist/rows").status_code == 404

    # Tool invocation works
    t_res = client_a.post(f"/api/connections/{conn_id}/tools/list_tables", json={"args": {}})
    assert t_res.status_code == 200
    assert len(t_res.json()["result"]["tables"]) == 2

    # Disconnect wipes state
    assert client_a.delete(f"/api/connections/{conn_id}").status_code == 200
    assert client_a.get(f"/api/connections/{conn_id}/schema").status_code == 404
