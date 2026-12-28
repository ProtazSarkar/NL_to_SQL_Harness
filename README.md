# NL-to-SQL Harness

A security-first **NL-to-SQL Harness** built with **FastAPI**, **SQLAlchemy 2.x**, **`psycopg` v3** (with `psycopg2` fallback), **`sqlglot`**, and a **custom deterministic state-machine orchestrator + pluggable `ToolRegistry`** (no LangChain required).

## Key Features
- **Ephemeral User DB Connections:** Users submit a PostgreSQL URL; it is SSRF-checked (DNS resolved + `hostaddr` pinned for TLS SNI & DNS-rebinding defense), encrypted in memory (Fernet), bound to an `HttpOnly` session cookie, scrubbed from logs/errors, and wiped on disconnect or idle TTL.
- **Sandbox TDD + Two-Stage HITL Verification:**
  1. LLM reads schema metadata (never raw prod rows) and drafts **synthetic test cases** (`happy_path`, `edge_case`, `negative_guard`).
  2. **Gate 1:** Human edits/approves the test cases (`test_suite_hash` locked).
  3. LLM generates SQL → **`sqlglot` AST Guard** (fail-closed) → **isolated sandbox** (`sbx_<uuid>` schema on dedicated `SANDBOX_DATABASE_URL`, or zero-Docker SQLite fallback with explicit `transpiled_fallback` badge). Bounded self-correction loop (up to 3 retries on test/syntax failures; never retries policy blocks).
  4. **Gate 2:** Single-use expiring approval token bound to `sql_hash + suite_hash + policy_version` executes on the main DB after re-running AST checks against live policy.
- **7-Layer Guardrails & 4-Vector SQLi Defense:** Blocks stacked queries, DDL/DCL, `SELECT ... INTO`, data-modifying CTEs in `read_only`, `EXPLAIN ANALYZE`, dangerous Postgres functions (`pg_sleep`, `pg_read_file`, `dblink`, etc.), `UPDATE`/`DELETE` without non-tautological `WHERE`, blocked tables/columns (including `SELECT *` protection), and clamps `LIMIT`.
- **Pluggable `ToolRegistry`:** Add future tools (`BaseTool` + `ToolSpec` Pydantic schema) with risk levels, approval hooks, audit logs, and LLM JSON-schema export without modifying the orchestrator.

## Quick Start

```powershell
# 1. Copy environment config
Copy-Item .env.example .env

# 2. (Optional) Start isolated demo main_db (5433) + sandbox_db (5434)
docker compose -f docker/docker-compose.yml up -d

# 3. Install dependencies (if not already present)
pip install -e ".[dev]"

# 4. Run the server (serves REST API + Web UI on http://127.0.0.1:8000)
uvicorn app.main:app --reload
```

### Demo Connection URLs (with `docker/docker-compose.yml` & `ALLOW_PRIVATE_DB_HOSTS=true`)
- Read-only main DB: `postgresql://harness_ro:harness_ro_password@127.0.0.1:5433/shop_demo`
- Read/write main DB (for `safe_write` testing): `postgresql://harness_user:harness_dev_password@127.0.0.1:5433/shop_demo`
- Isolated sandbox DB (`SANDBOX_DATABASE_URL` in `.env`): `postgresql://sandbox_user:sandbox_dev_password@127.0.0.1:5434/nl2sql_sandbox`

### LLM Providers
Set `LLM_PROVIDER` in `.env`:
- `mock` (default, deterministic offline walkthrough & tests)
- `gemini` (`LLM_API_KEY`, optional `LLM_MODEL=gemini-2.5-flash`)
- `openai` (`LLM_API_KEY`, optional `LLM_MODEL=gpt-4.1-mini`, optional `LLM_BASE_URL`)
- `anthropic` (`LLM_API_KEY`, optional `LLM_MODEL=claude-sonnet-4-5`)
- `ollama` (optional `LLM_BASE_URL=http://127.0.0.1:11434`, `LLM_MODEL=llama3.1`)

## Running Tests

```powershell
pytest
```
