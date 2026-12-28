"""Runs every human-approved test case in its own isolated sandbox schema."""

from __future__ import annotations

from app.pipeline.ast_guard import ASTGuard
from app.policies.models import OperationPolicy
from app.sandbox.engine import SandboxEngine
from app.sandbox.evaluator import AssertionEvaluator
from app.sandbox.models import SandboxRunReport, TestCaseResult, TestSuite
from app.schema.models import SchemaGraph


class SandboxVerifier:
    """Verifies AST-validated SQL against all approved synthetic test cases."""

    def __init__(
        self,
        engine: SandboxEngine,
        ast_guard: ASTGuard | None = None,
        evaluator: AssertionEvaluator | None = None,
    ) -> None:
        self._engine = engine
        self._ast_guard = ast_guard or ASTGuard()
        self._evaluator = evaluator or AssertionEvaluator()

    @property
    def parity_mode(self) -> str:
        return self._engine.parity_mode

    @property
    def engine_name(self) -> str:
        return self._engine.engine_name

    def verify(
        self,
        sql: str,
        suite: TestSuite,
        schema: SchemaGraph,
        policy: OperationPolicy,
    ) -> SandboxRunReport:
        guard = self._ast_guard.validate(sql, policy, schema)
        suite_hash = suite.compute_hash()
        warnings = list(guard.warnings)
        if self._engine.parity_mode == "transpiled_fallback":
            warnings.append(
                f"Sandbox ran in '{self._engine.engine_name}' transpiled fallback mode. "
                "Set SANDBOX_DATABASE_URL for 100% native PostgreSQL parity."
            )

        if not guard.allowed:
            return SandboxRunReport(
                parity_mode=self._engine.parity_mode,
                engine_name=self._engine.engine_name,
                all_passed=False,
                passed_count=0,
                failed_count=len(suite.cases),
                sql_hash=guard.sql_hash,
                test_suite_hash=suite_hash,
                warnings=warnings,
                case_results=[
                    TestCaseResult(
                        case_id=tc.id,
                        name=tc.name,
                        case_type=tc.case_type,
                        passed=False,
                        error="; ".join(guard.violations),
                        diff_summary=guard.violations,
                    )
                    for tc in suite.cases
                ],
            )

        # Provision all tables referenced by suite or SQL (plus unchanged tables for write assertions).
        needed_names = set(t.lower() for t in suite.tables_used)
        needed_names.update(t.lower() for t in guard.referenced_tables)
        for tc in suite.cases:
            for fx in tc.fixtures:
                needed_names.add(fx.table.lower())
            if tc.assertion.target_table:
                needed_names.add(tc.assertion.target_table.lower())
            for ut in tc.assertion.unchanged_tables:
                needed_names.add(ut.lower())

        table_specs = [
            t for t in schema.tables if t.name.lower() in needed_names or t.qualified_name.lower() in needed_names
        ]

        results: list[TestCaseResult] = []
        for test_case in suite.cases:
            handle = self._engine.provision(table_specs)
            try:
                self._engine.seed(handle, test_case.fixtures)
                output = self._engine.execute_case(handle, guard.normalized_sql, test_case, policy)
                verdict = self._evaluator.evaluate(test_case, output)
                results.append(verdict)
            except Exception as exc:
                results.append(
                    TestCaseResult(
                        case_id=test_case.id,
                        name=test_case.name,
                        case_type=test_case.case_type,
                        passed=False,
                        error=str(exc),
                        diff_summary=[f"Sandbox setup error: {exc}"],
                    )
                )
            finally:
                self._engine.teardown(handle)

        passed_count = sum(1 for r in results if r.passed)
        failed_count = len(results) - passed_count
        return SandboxRunReport(
            parity_mode=self._engine.parity_mode,
            engine_name=self._engine.engine_name,
            all_passed=(len(results) > 0 and failed_count == 0),
            passed_count=passed_count,
            failed_count=failed_count,
            sql_hash=guard.sql_hash,
            test_suite_hash=suite_hash,
            warnings=warnings,
            case_results=results,
        )
