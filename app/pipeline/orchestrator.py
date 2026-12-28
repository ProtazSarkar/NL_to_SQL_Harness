"""Custom deterministic state-machine orchestrator (no LangChain/LangGraph needed)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.adapters.base import DatabaseExecutionError, ExplainPlan, WritePreview
from app.audit.store import AuditEvent, AuditStore
from app.config import Settings
from app.connections.manager import ConnectionContext
from app.logging_config import get_logger
from app.llm.base import GeneratedSQL, LLMProvider
from app.pipeline.ast_guard import ASTGuard
from app.pipeline.input_guard import InputGuard
from app.pipeline.output_guard import OutputGuard
from app.pipeline.prompts import SQL_GENERATOR_SYSTEM_PROMPT, build_sql_user_prompt
from app.policies.approvals import ApprovalError, ApprovalStore
from app.runs.models import (
    ExecutionOutputSummary,
    ExplainSummary,
    VerificationRun,
    WritePreviewSummary,
)
from app.runs.store import RunStore
from app.sandbox.generator import TestCaseGenerator
from app.sandbox.models import TestCase, TestSuite
from app.sandbox.verifier import SandboxVerifier
from app.schema.linker import SchemaLinker
from app.schema.models import SchemaGraph
from app.security.redact import sanitize_error


class RunStateError(ValueError):
    """Raised when an operation is invalid for the run's current state."""


@dataclass
class VerifyOutcome:
    """Pairs the updated VerificationRun with a one-time approval token (if passed)."""

    run: VerificationRun
    approval_token: str | None = None


@dataclass
class QuickQueryOutcome:
    """Result of the optional fast-lane read-only query endpoint."""

    status: str
    sql: str
    sql_hash: str
    operation: str
    explanation: str
    assumptions: list[str]
    warnings: list[str]
    violations: list[str]
    explain_plan: ExplainSummary | None = None
    result: ExecutionOutputSummary | None = None
    clarification_question: str | None = None


def _to_explain_summary(plan: ExplainPlan | None) -> ExplainSummary | None:
    if plan is None:
        return None
    return ExplainSummary(
        total_cost=plan.total_cost,
        plan_rows=plan.plan_rows,
        node_type=plan.node_type,
        has_seq_scan=plan.has_seq_scan,
        warnings=list(plan.warnings),
    )


def _to_write_preview_summary(preview: WritePreview, output_guard: OutputGuard) -> WritePreviewSummary:
    serialized = output_guard.serialize_rows(preview.preview_columns, preview.preview_rows)
    return WritePreviewSummary(
        preview_mode=preview.preview_mode,
        estimated_affected_rows=preview.estimated_affected_rows,
        preview_columns=serialized.columns,
        preview_rows=serialized.rows,
        caveats=list(preview.caveats),
    )


class NLToSQLOrchestrator:
    """Drives the 2-stage HITL sandbox verification state machine + fast read lane."""

    _logger = get_logger(__name__)

    def __init__(
        self,
        *,
        settings: Settings,
        llm: LLMProvider,
        sandbox_verifier: SandboxVerifier,
        run_store: RunStore,
        approval_store: ApprovalStore,
        audit_store: AuditStore,
        input_guard: InputGuard | None = None,
        schema_linker: SchemaLinker | None = None,
        ast_guard: ASTGuard | None = None,
        output_guard: OutputGuard | None = None,
    ) -> None:
        self._settings = settings
        self._llm = llm
        self._test_generator = TestCaseGenerator(llm)
        self._sandbox_verifier = sandbox_verifier
        self._run_store = run_store
        self._approval_store = approval_store
        self._audit_store = audit_store
        self._input_guard = input_guard or InputGuard(max_length=settings.max_prompt_length)
        self._schema_linker = schema_linker or SchemaLinker()
        self._ast_guard = ast_guard or ASTGuard()
        self._output_guard = output_guard or OutputGuard(max_bytes=settings.max_response_bytes)

    def _validate_suite_tables(self, suite: TestSuite, schema: SchemaGraph, ctx: ConnectionContext) -> None:
        blocked = {t.lower() for t in ctx.policy.blocked_tables}
        allowed = (
            {t.lower() for t in ctx.policy.allowed_tables}
            if ctx.policy.allowed_tables is not None
            else None
        )
        all_tables = set()
        for t in suite.tables_used:
            all_tables.add(t)
        for tc in suite.cases:
            for fx in tc.fixtures:
                all_tables.add(fx.table)
            if tc.assertion.target_table:
                all_tables.add(tc.assertion.target_table)
            all_tables.update(tc.assertion.unchanged_tables)

        for name in all_tables:
            info = schema.find_table(name)
            if info is None:
                raise RunStateError(f"Test suite references unknown table '{name}'.")
            tl = info.name.lower()
            ql = info.qualified_name.lower()
            if tl in blocked or ql in blocked:
                raise RunStateError(f"Table '{info.name}' is blocked by policy.")
            if allowed is not None and tl not in allowed and ql not in allowed:
                raise RunStateError(f"Table '{info.name}' is not in allowed_tables.")

    def propose_test_cases(
        self,
        ctx: ConnectionContext,
        schema: SchemaGraph,
        prompt: str,
    ) -> VerificationRun:
        check = self._input_guard.validate_prompt(prompt)
        tables = self._schema_linker.select_relevant_tables(
            check.cleaned_prompt,
            schema,
            allowed_tables=ctx.policy.allowed_tables,
            blocked_tables=ctx.policy.blocked_tables,
        )
        if not tables:
            self._logger.warning(
                "propose_test_cases failed conn=%s: 0 tables in schema (total=%d) match policy (allowed=%s, blocked=%s)",
                ctx.connection_id,
                len(schema.tables),
                ctx.policy.allowed_tables,
                ctx.policy.blocked_tables,
            )
            raise RunStateError(
                "No accessible tables match the active policy. "
                "If this is a new empty database, create/seed tables first (e.g., python scripts/seed_demo_db.py) "
                "or click Refresh in the Schema sidebar."
            )
        ddl = self._schema_linker.render_compact_ddl(
            schema, tables, blocked_columns=ctx.policy.blocked_columns
        )
        suite = self._test_generator.generate_test_cases(
            prompt=check.cleaned_prompt,
            ddl_subset=ddl,
            policy=ctx.policy,
        )
        # Keep only tables that actually exist in the schema (safety hygiene for LLM output).
        valid_tables = [t for t in suite.tables_used if schema.find_table(t) is not None]
        suite.tables_used = valid_tables or tables[:3]
        suite.status = "draft"

        run = VerificationRun(
            connection_id=ctx.connection_id,
            session_id=ctx.session_id,
            prompt=check.cleaned_prompt,
            state="draft_tests",
            relevant_tables=tables,
            input_warnings=check.warnings,
            test_suite=suite,
        )
        self._run_store.save(run)
        self._logger.info(
            "run=%s state=draft_tests conn=%s tables=%s cases=%d intent=%s",
            run.run_id,
            ctx.connection_id,
            tables,
            len(suite.cases),
            suite.operation_intent,
        )
        self._audit_store.record(
            AuditEvent(
                connection_id=ctx.connection_id,
                run_id=run.run_id,
                event_type="run:propose_tests",
                status="draft_tests",
                prompt=run.prompt,
                operation=suite.operation_intent.upper(),
                test_suite_hash=suite.compute_hash(),
            )
        )
        return run

    def update_test_cases(
        self,
        ctx: ConnectionContext,
        schema: SchemaGraph,
        run_id: str,
        *,
        cases: list[TestCase],
        operation_intent: str | None = None,
        tables_used: list[str] | None = None,
    ) -> VerificationRun:
        run = self._run_store.get(
            session_id=ctx.session_id, connection_id=ctx.connection_id, run_id=run_id
        )
        if run.state not in ("draft_tests", "tests_approved", "sandbox_failed"):
            raise RunStateError(f"Cannot edit test cases while run is in state '{run.state}'.")
        if not cases:
            raise RunStateError("At least one test case is required.")
        new_intent = operation_intent or run.test_suite.operation_intent
        if new_intent == "write" and not ctx.policy.allows_writes():
            raise RunStateError("Cannot mark test suite as 'write' while policy mode is 'read_only'.")

        updated_suite = run.test_suite.model_copy(
            update={
                "cases": cases,
                "operation_intent": "write" if new_intent == "write" else "read",
                "tables_used": tables_used if tables_used is not None else run.test_suite.tables_used,
                "status": "draft",
            }
        )
        self._validate_suite_tables(updated_suite, schema, ctx)

        # Reset verification state whenever human edits test cases.
        run.test_suite = updated_suite
        run.approved_suite_hash = None
        run.sandbox_report = None
        run.approval_id = None
        run.approval_expires_at = None
        run.state = "draft_tests"
        self._run_store.save(run)
        return run

    def approve_test_cases(
        self,
        ctx: ConnectionContext,
        schema: SchemaGraph,
        run_id: str,
    ) -> VerificationRun:
        """HITL Gate 1: validate and lock the test suite hash before SQL generation."""
        run = self._run_store.get(
            session_id=ctx.session_id, connection_id=ctx.connection_id, run_id=run_id
        )
        if run.state not in ("draft_tests", "sandbox_failed"):
            raise RunStateError(f"Cannot approve tests from state '{run.state}'.")
        if not run.test_suite.cases:
            raise RunStateError("Cannot approve an empty test suite.")
        self._validate_suite_tables(run.test_suite, schema, ctx)

        run.test_suite.status = "approved"
        run.approved_suite_hash = run.test_suite.compute_hash()
        run.state = "tests_approved"
        run.guardrail_violations = []
        self._run_store.save(run)
        self._audit_store.record(
            AuditEvent(
                connection_id=ctx.connection_id,
                run_id=run.run_id,
                event_type="run:gate1_approve_tests",
                status="tests_approved",
                prompt=run.prompt,
                test_suite_hash=run.approved_suite_hash,
            )
        )
        return run

    def generate_and_verify(
        self,
        ctx: ConnectionContext,
        schema: SchemaGraph,
        run_id: str,
    ) -> VerifyOutcome:
        """Generate SQL, AST-guard, verify in isolated sandbox (bounded retries), and prep Gate 2."""
        run = self._run_store.get(
            session_id=ctx.session_id, connection_id=ctx.connection_id, run_id=run_id
        )
        if run.state not in ("tests_approved", "sandbox_failed", "awaiting_main_approval", "expired"):
            raise RunStateError(
                f"Test cases must be approved first (current state='{run.state}')."
            )
        current_suite_hash = run.test_suite.compute_hash()
        if not run.approved_suite_hash or run.approved_suite_hash != current_suite_hash:
            raise RunStateError("Approved test suite hash mismatch. Re-approve test cases.")

        ddl = self._schema_linker.render_compact_ddl(
            schema, run.relevant_tables, blocked_columns=ctx.policy.blocked_columns
        )
        max_attempts = self._settings.max_self_correction_retries + 1
        previous_sql: str | None = None
        last_report = None
        last_error: str | None = None
        run.attempt_log = []
        run.guardrail_violations = []
        run.guardrail_warnings = []
        run.clarification_question = None
        run.approval_id = None
        run.approval_expires_at = None
        run.explain_plan = None
        run.write_preview = None

        for attempt in range(1, max_attempts + 1):
            run.attempts = attempt
            run.state = "generating_sql"
            self._run_store.save(run)

            user_prompt = build_sql_user_prompt(
                prompt=run.prompt,
                ddl_subset=ddl,
                policy=ctx.policy,
                approved_suite=run.test_suite,
                previous_sql=previous_sql,
                failure_report=last_report,
                extra_error=last_error,
            )
            generated = self._llm.generate_structured(
                system_prompt=SQL_GENERATOR_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                response_model=GeneratedSQL,
            )

            if generated.needs_clarification:
                run.state = "tests_approved"
                run.clarification_question = generated.clarification_question or generated.explanation
                self._run_store.save(run)
                return VerifyOutcome(run=run, approval_token=None)

            previous_sql = generated.sql
            guard = self._ast_guard.validate(generated.sql, ctx.policy, schema)
            run.candidate_sql = guard.normalized_sql or generated.sql
            run.canonical_sql_hash = guard.sql_hash
            run.operation = guard.operation
            run.is_write = guard.is_write
            run.explanation = generated.explanation
            run.assumptions = generated.assumptions
            run.guardrail_warnings = list(guard.warnings)

            if not guard.allowed:
                run.guardrail_violations = list(guard.violations)
                run.attempt_log.append(
                    {"attempt": attempt, "stage": "ast_guard", "passed": False, "details": guard.violations}
                )
                if not guard.recoverable_syntax:
                    # Security/policy violations NEVER retry.
                    self._logger.warning(
                        "run=%s attempt=%d AST BLOCKED conn=%s violations=%s",
                        run.run_id,
                        attempt,
                        ctx.connection_id,
                        guard.violations,
                    )
                    run.state = "blocked"
                    self._run_store.save(run)
                    self._audit_store.record(
                        AuditEvent(
                            connection_id=ctx.connection_id,
                            run_id=run.run_id,
                            event_type="run:ast_blocked",
                            status="blocked",
                            prompt=run.prompt,
                            sql=run.candidate_sql,
                            operation="BLOCKED",
                            sql_hash=run.canonical_sql_hash,
                            test_suite_hash=run.approved_suite_hash,
                            error="; ".join(guard.violations),
                        )
                    )
                    return VerifyOutcome(run=run, approval_token=None)
                last_error = "; ".join(guard.violations)
                last_report = None
                continue

            # Run every approved test case in isolated sandbox schemas.
            run.state = "sandbox_running"
            self._run_store.save(run)
            report = self._sandbox_verifier.verify(
                guard.normalized_sql, run.test_suite, schema, ctx.policy
            )
            run.sandbox_report = report
            last_report = report
            last_error = None
            run.attempt_log.append(
                {
                    "attempt": attempt,
                    "stage": "sandbox",
                    "passed": report.all_passed,
                    "passed_count": report.passed_count,
                    "failed_count": report.failed_count,
                }
            )

            if not report.all_passed:
                self._logger.info(
                    "run=%s attempt=%d sandbox failed passed=%d failed=%d engine=%s",
                    run.run_id,
                    attempt,
                    report.passed_count,
                    report.failed_count,
                    report.engine_name,
                )
                continue

            # 100% sandbox tests passed -> run main-DB EXPLAIN / write preview (never commits).
            try:
                if guard.is_write:
                    preview = ctx.adapter.preview_write(guard.normalized_sql, ctx.policy)
                    run.explain_plan = _to_explain_summary(preview.explain_plan)
                    run.write_preview = _to_write_preview_summary(preview, self._output_guard)
                elif ctx.policy.auto_explain:
                    plan = ctx.adapter.explain(guard.normalized_sql, ctx.policy)
                    run.explain_plan = _to_explain_summary(plan)
            except DatabaseExecutionError as exc:
                last_error = f"Main DB plan validation error: {exc}"
                run.attempt_log.append(
                    {"attempt": attempt, "stage": "main_explain", "passed": False, "details": [str(exc)]}
                )
                if not exc.recoverable:
                    run.state = "sandbox_failed"
                    run.guardrail_violations = [str(exc)]
                    self._run_store.save(run)
                    return VerifyOutcome(run=run, approval_token=None)
                continue

            record, raw_token = self._approval_store.mint(
                session_id=ctx.session_id,
                connection_id=ctx.connection_id,
                run_id=run.run_id,
                sql_hash=guard.sql_hash,
                suite_hash=run.approved_suite_hash,
                policy_version=ctx.policy.version,
                ttl_seconds=self._settings.approval_ttl_seconds,
            )
            run.policy_version_at_verify = ctx.policy.version
            run.approval_id = record.approval_id
            run.approval_expires_at = record.expires_at
            run.state = "awaiting_main_approval"
            self._run_store.save(run)
            self._logger.info(
                "run=%s state=awaiting_main_approval attempt=%d op=%s sql_hash=%s passed=%d",
                run.run_id,
                attempt,
                run.operation,
                guard.sql_hash[:12],
                report.passed_count,
            )
            self._audit_store.record(
                AuditEvent(
                    connection_id=ctx.connection_id,
                    run_id=run.run_id,
                    event_type="run:sandbox_passed",
                    status="awaiting_main_approval",
                    prompt=run.prompt,
                    sql=run.candidate_sql,
                    operation=run.operation,
                    sql_hash=guard.sql_hash,
                    test_suite_hash=run.approved_suite_hash,
                )
            )
            return VerifyOutcome(run=run, approval_token=raw_token)

        run.state = "sandbox_failed"
        self._run_store.save(run)
        self._logger.warning(
            "run=%s state=sandbox_failed after %d attempt(s): %s",
            run.run_id,
            run.attempts,
            last_error or "test assertions failed",
        )
        self._audit_store.record(
            AuditEvent(
                connection_id=ctx.connection_id,
                run_id=run.run_id,
                event_type="run:sandbox_failed",
                status="sandbox_failed",
                prompt=run.prompt,
                sql=run.candidate_sql,
                operation=run.operation,
                sql_hash=run.canonical_sql_hash,
                test_suite_hash=run.approved_suite_hash,
                error=last_error or "One or more sandbox test cases failed after retries.",
            )
        )
        return VerifyOutcome(run=run, approval_token=None)

    def apply_to_main(
        self,
        ctx: ConnectionContext,
        schema: SchemaGraph,
        run_id: str,
        approval_token: str,
    ) -> VerificationRun:
        """HITL Gate 2: re-validate live policy, verify tamper locks, consume token, execute."""
        run = self._run_store.get(
            session_id=ctx.session_id, connection_id=ctx.connection_id, run_id=run_id
        )
        if run.state != "awaiting_main_approval":
            raise RunStateError(f"Run is not awaiting approval (state='{run.state}').")
        if run.sandbox_report is None or not run.sandbox_report.all_passed:
            raise RunStateError("Refusing to execute SQL that has not passed all sandbox tests.")

        live_suite_hash = run.test_suite.compute_hash()
        if not run.approved_suite_hash or live_suite_hash != run.approved_suite_hash:
            raise RunStateError("Approved test suite was altered after verification.")

        # Re-run ASTGuard against LIVE policy right before execution.
        guard = self._ast_guard.validate(run.candidate_sql, ctx.policy, schema)
        if not guard.allowed:
            run.state = "blocked"
            run.guardrail_violations = list(guard.violations)
            self._run_store.save(run)
            raise RunStateError(f"Blocked by live policy: {'; '.join(guard.violations)}")

        try:
            self._approval_store.verify_and_consume(
                session_id=ctx.session_id,
                connection_id=ctx.connection_id,
                run_id=run.run_id,
                raw_token=approval_token,
                sql_hash=guard.sql_hash,
                suite_hash=live_suite_hash,
                policy_version=ctx.policy.version,
            )
        except ApprovalError as exc:
            msg = str(exc).lower()
            if "expired" in msg:
                run.state = "expired"
                self._run_store.save(run)
            elif "policy changed" in msg:
                run.state = "tests_approved"
                run.approval_id = None
                run.approval_expires_at = None
                self._run_store.save(run)
            raise

        try:
            if guard.is_write:
                qres = ctx.adapter.execute_write(guard.normalized_sql, ctx.policy)
            else:
                qres = ctx.adapter.execute_read(guard.normalized_sql, ctx.policy)
        except Exception as exc:
            err = sanitize_error(exc)
            self._audit_store.record(
                AuditEvent(
                    connection_id=ctx.connection_id,
                    run_id=run.run_id,
                    event_type="run:main_exec_failed",
                    status="failed",
                    prompt=run.prompt,
                    sql=guard.normalized_sql,
                    operation=guard.operation,
                    sql_hash=guard.sql_hash,
                    test_suite_hash=live_suite_hash,
                    error=err,
                )
            )
            raise

        serialized = self._output_guard.serialize_rows(
            qres.columns,
            qres.rows,
            truncated=qres.truncated,
            masked_columns=ctx.policy.masked_columns,
        )
        run.main_result = ExecutionOutputSummary(
            columns=serialized.columns,
            rows=serialized.rows,
            row_count=qres.row_count if not serialized.columns else serialized.row_count,
            truncated=serialized.truncated,
            masked_columns=serialized.masked_columns,
            duration_ms=qres.duration_ms,
            operation=qres.operation,
        )
        run.state = "executed_on_main"
        self._run_store.save(run)
        self._audit_store.record(
            AuditEvent(
                connection_id=ctx.connection_id,
                run_id=run.run_id,
                event_type="run:gate2_executed",
                status="executed",
                prompt=run.prompt,
                sql=guard.normalized_sql,
                operation=guard.operation,
                sql_hash=guard.sql_hash,
                test_suite_hash=live_suite_hash,
                row_count=run.main_result.row_count,
                duration_ms=qres.duration_ms,
            )
        )
        return run

    def reject_run(self, ctx: ConnectionContext, run_id: str) -> VerificationRun:
        run = self._run_store.get(
            session_id=ctx.session_id, connection_id=ctx.connection_id, run_id=run_id
        )
        self._approval_store.reject(session_id=ctx.session_id, run_id=run_id)
        run.state = "rejected"
        self._run_store.save(run)
        self._audit_store.record(
            AuditEvent(
                connection_id=ctx.connection_id,
                run_id=run.run_id,
                event_type="run:rejected",
                status="rejected",
                prompt=run.prompt,
                sql=run.candidate_sql,
                operation=run.operation,
                sql_hash=run.canonical_sql_hash,
            )
        )
        return run

    def quick_read_query(
        self,
        ctx: ConnectionContext,
        schema: SchemaGraph,
        prompt: str,
        *,
        dry_run: bool = False,
    ) -> QuickQueryOutcome:
        """Optional fast-lane read-only shortcut (never allows writes without sandbox)."""
        if not ctx.policy.allow_quick_read_without_sandbox:
            raise RunStateError("Quick read shortcut is disabled by connection policy. Use sandbox runs.")

        check = self._input_guard.validate_prompt(prompt)
        tables = self._schema_linker.select_relevant_tables(
            check.cleaned_prompt,
            schema,
            allowed_tables=ctx.policy.allowed_tables,
            blocked_tables=ctx.policy.blocked_tables,
        )
        ddl = self._schema_linker.render_compact_ddl(
            schema, tables, blocked_columns=ctx.policy.blocked_columns
        )
        # Always enforce read-only policy on the quick lane.
        read_policy = ctx.policy.model_copy(update={"mode": "read_only"})
        user_prompt = build_sql_user_prompt(prompt=check.cleaned_prompt, ddl_subset=ddl, policy=read_policy)
        generated = self._llm.generate_structured(
            system_prompt=SQL_GENERATOR_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            response_model=GeneratedSQL,
        )
        if generated.needs_clarification:
            return QuickQueryOutcome(
                status="needs_clarification",
                sql="",
                sql_hash="",
                operation="UNKNOWN",
                explanation=generated.explanation,
                assumptions=generated.assumptions,
                warnings=check.warnings,
                violations=[],
                clarification_question=generated.clarification_question or generated.explanation,
            )

        guard = self._ast_guard.validate(generated.sql, read_policy, schema)
        warnings = list(check.warnings) + list(guard.warnings)
        if not guard.allowed:
            self._audit_store.record(
                AuditEvent(
                    connection_id=ctx.connection_id,
                    event_type="quick_read:blocked",
                    status="blocked",
                    prompt=check.cleaned_prompt,
                    sql=generated.sql,
                    operation="BLOCKED",
                    error="; ".join(guard.violations),
                )
            )
            return QuickQueryOutcome(
                status="blocked",
                sql=guard.normalized_sql or generated.sql,
                sql_hash=guard.sql_hash,
                operation="BLOCKED",
                explanation=generated.explanation,
                assumptions=generated.assumptions,
                warnings=warnings,
                violations=guard.violations,
            )

        explain_summary = (
            _to_explain_summary(ctx.adapter.explain(guard.normalized_sql, read_policy))
            if read_policy.auto_explain
            else None
        )
        if dry_run:
            return QuickQueryOutcome(
                status="dry_run",
                sql=guard.normalized_sql,
                sql_hash=guard.sql_hash,
                operation=guard.operation,
                explanation=generated.explanation,
                assumptions=generated.assumptions,
                warnings=warnings,
                violations=[],
                explain_plan=explain_summary,
            )

        qres = ctx.adapter.execute_read(guard.normalized_sql, read_policy)
        serialized = self._output_guard.serialize_rows(
            qres.columns,
            qres.rows,
            truncated=qres.truncated,
            masked_columns=ctx.policy.masked_columns,
        )
        self._audit_store.record(
            AuditEvent(
                connection_id=ctx.connection_id,
                event_type="quick_read:executed",
                status="executed",
                prompt=check.cleaned_prompt,
                sql=guard.normalized_sql,
                operation=guard.operation,
                sql_hash=guard.sql_hash,
                row_count=serialized.row_count,
                duration_ms=qres.duration_ms,
            )
        )
        return QuickQueryOutcome(
            status="executed",
            sql=guard.normalized_sql,
            sql_hash=guard.sql_hash,
            operation=guard.operation,
            explanation=generated.explanation,
            assumptions=generated.assumptions,
            warnings=warnings,
            violations=[],
            explain_plan=explain_summary,
            result=ExecutionOutputSummary(
                columns=serialized.columns,
                rows=serialized.rows,
                row_count=serialized.row_count,
                truncated=serialized.truncated,
                masked_columns=serialized.masked_columns,
                duration_ms=qres.duration_ms,
                operation=qres.operation,
            ),
        )
