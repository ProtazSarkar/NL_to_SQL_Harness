"""Deterministic assertion evaluator for sandbox test cases."""

from __future__ import annotations

import datetime as dt
import decimal
import math
from typing import Any

from app.sandbox.models import CaseExecutionOutput, TestAssertion, TestCase, TestCaseResult


def _normalize_scalar(val: Any) -> Any:
    if isinstance(val, bool):
        return val
    if isinstance(val, decimal.Decimal):
        return float(val)
    if isinstance(val, (dt.datetime, dt.date, dt.time)):
        return val.isoformat()
    if isinstance(val, str):
        # Trim trailing Z/+00:00 normalization differences for simple ISO timestamps.
        return val.strip()
    return val


def _values_equal(actual: Any, expected: Any, tolerance: float) -> bool:
    a = _normalize_scalar(actual)
    e = _normalize_scalar(expected)
    if a is None or e is None:
        return a is None and e is None
    if isinstance(a, bool) or isinstance(e, bool):
        return isinstance(a, bool) and isinstance(e, bool) and a == e
    if isinstance(a, (int, float)) and isinstance(e, (int, float)):
        return math.isclose(float(a), float(e), rel_tol=tolerance, abs_tol=tolerance)
    # Match SQLite integer booleans (0/1) against expected Python bool cleanly? No, bool handled above.
    return str(a) == str(e)


def _row_matches(
    actual_row: dict[str, Any],
    expected_row: dict[str, Any],
    tolerance: float,
) -> bool:
    # Case-insensitive column match; checks every expected key (allows extra columns unless exact keys needed).
    actual_lower = {k.lower(): v for k, v in actual_row.items()}
    for exp_key, exp_val in expected_row.items():
        ak = exp_key.lower()
        if ak not in actual_lower:
            return False
        if not _values_equal(actual_lower[ak], exp_val, tolerance):
            return False
    return True


def _compare_rows(
    actual: list[dict[str, Any]],
    expected: list[dict[str, Any]],
    *,
    ordered: bool,
    tolerance: float,
) -> tuple[bool, list[str]]:
    diffs: list[str] = []
    if len(actual) != len(expected):
        diffs.append(f"Row count mismatch: expected {len(expected)}, got {len(actual)}.")
        return False, diffs

    if ordered:
        for idx, (a_row, e_row) in enumerate(zip(actual, expected)):
            if not _row_matches(a_row, e_row, tolerance):
                diffs.append(f"Row {idx} mismatch: expected {e_row}, got {a_row}.")
        return len(diffs) == 0, diffs

    used = [False] * len(actual)
    unmatched_expected: list[dict[str, Any]] = []
    for e_row in expected:
        found = False
        for i, a_row in enumerate(actual):
            if not used[i] and _row_matches(a_row, e_row, tolerance):
                used[i] = True
                found = True
                break
        if not found:
            unmatched_expected.append(e_row)
    unmatched_actual = [a_row for i, a_row in enumerate(actual) if not used[i]]

    if unmatched_expected:
        diffs.append(f"Missing expected row(s): {unmatched_expected[:5]}")
    if unmatched_actual:
        diffs.append(f"Unexpected actual row(s): {unmatched_actual[:5]}")
    return len(diffs) == 0, diffs


class AssertionEvaluator:
    """Evaluates read results and write state diffs against approved test assertions."""

    def evaluate(self, test_case: TestCase, output: CaseExecutionOutput) -> TestCaseResult:
        if output.error:
            return TestCaseResult(
                case_id=test_case.id,
                name=test_case.name,
                case_type=test_case.case_type,
                passed=False,
                error=output.error,
                row_count=output.row_count,
                actual_rows=output.rows[:20],
                expected_rows=test_case.assertion.expected_rows or test_case.assertion.expected_table_rows,
                diff_summary=[f"Sandbox execution error: {output.error}"],
                duration_ms=output.duration_ms,
            )

        assertion = test_case.assertion
        if assertion.kind == "state_diff":
            return self.evaluate_write(test_case, output, assertion)
        return self.evaluate_read(test_case, output, assertion)

    def evaluate_read(
        self,
        test_case: TestCase,
        output: CaseExecutionOutput,
        assertion: TestAssertion,
    ) -> TestCaseResult:
        if assertion.kind == "row_count":
            expected_count = assertion.expected_count or 0
            passed = output.row_count == expected_count
            diffs = [] if passed else [f"Row count mismatch: expected {expected_count}, got {output.row_count}."]
            return TestCaseResult(
                case_id=test_case.id,
                name=test_case.name,
                case_type=test_case.case_type,
                passed=passed,
                row_count=output.row_count,
                actual_rows=output.rows[:20],
                diff_summary=diffs,
                duration_ms=output.duration_ms,
            )

        expected = assertion.expected_rows or []
        passed, diffs = _compare_rows(
            output.rows,
            expected,
            ordered=assertion.ordered,
            tolerance=assertion.numeric_tolerance,
        )
        return TestCaseResult(
            case_id=test_case.id,
            name=test_case.name,
            case_type=test_case.case_type,
            passed=passed,
            row_count=output.row_count,
            actual_rows=output.rows[:20],
            expected_rows=expected[:20],
            diff_summary=diffs,
            duration_ms=output.duration_ms,
        )

    def evaluate_write(
        self,
        test_case: TestCase,
        output: CaseExecutionOutput,
        assertion: TestAssertion,
    ) -> TestCaseResult:
        diffs: list[str] = []
        actual_target_rows: list[dict[str, Any]] = []
        expected_target = assertion.expected_table_rows

        if assertion.target_table:
            target_l = assertion.target_table.lower()
            actual_target_rows = output.table_snapshots_after.get(target_l, [])
            if expected_target is not None:
                ok, target_diffs = _compare_rows(
                    actual_target_rows,
                    expected_target,
                    ordered=assertion.ordered,
                    tolerance=assertion.numeric_tolerance,
                )
                if not ok:
                    diffs.extend([f"[{assertion.target_table}] {d}" for d in target_diffs])
            elif assertion.expected_count is not None and output.row_count != assertion.expected_count:
                diffs.append(
                    f"Affected row count mismatch: expected {assertion.expected_count}, got {output.row_count}."
                )
        elif assertion.expected_count is not None and output.row_count != assertion.expected_count:
            diffs.append(
                f"Affected row count mismatch: expected {assertion.expected_count}, got {output.row_count}."
            )

        for tbl in assertion.unchanged_tables:
            tl = tbl.lower()
            before = output.table_snapshots_before.get(tl, [])
            after = output.table_snapshots_after.get(tl, [])
            ok, _ = _compare_rows(before, after, ordered=False, tolerance=assertion.numeric_tolerance)
            if not ok:
                diffs.append(f"Protected table '{tbl}' was unexpectedly modified!")

        return TestCaseResult(
            case_id=test_case.id,
            name=test_case.name,
            case_type=test_case.case_type,
            passed=len(diffs) == 0,
            row_count=output.row_count,
            actual_rows=actual_target_rows[:20],
            expected_rows=expected_target[:20] if expected_target is not None else None,
            diff_summary=diffs,
            duration_ms=output.duration_ms,
        )
