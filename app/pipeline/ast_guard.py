"""Layer 3 deterministic SQL AST validator and canonicalizer powered by sqlglot."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Literal

import sqlglot
from sqlglot import errors as sqlglot_errors
from sqlglot import expressions as exp

from app.policies.models import OperationPolicy
from app.schema.models import SchemaGraph

BLOCKED_SCHEMAS = frozenset({"pg_catalog", "information_schema", "pg_toast"})

BLOCKED_FUNCTIONS = frozenset(
    {
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_stat_file",
        "pg_sleep",
        "pg_sleep_for",
        "pg_sleep_until",
        "lo_import",
        "lo_export",
        "lo_get",
        "lo_put",
        "lo_from_bytea",
        "dblink",
        "dblink_exec",
        "dblink_connect",
        "dblink_connect_u",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "set_config",
        "pg_advisory_lock",
        "pg_advisory_xact_lock",
        "pg_advisory_lock_shared",
        "query_to_xml",
        "table_to_xml",
        "schema_to_xml",
        "database_to_xml",
        "copy_to",
        "inet_server_addr",
        "inet_server_port",
    }
)

_FORBIDDEN_NODE_NAMES = (
    "Command",
    "Create",
    "Alter",
    "Drop",
    "TruncateTable",
    "Grant",
    "Revoke",
    "Copy",
    "Set",
    "Describe",
    "Into",
    "Transaction",
    "Commit",
    "Rollback",
    "Use",
    "Pragma",
    "Attach",
    "Detach",
)
_FORBIDDEN_NODE_TYPES = tuple(
    getattr(exp, name) for name in _FORBIDDEN_NODE_NAMES if hasattr(exp, name)
)

_READ_ROOT_TYPES = (exp.Select, exp.Union, exp.Intersect, exp.Except, exp.Subquery)
_WRITE_TYPES = (exp.Insert, exp.Update, exp.Delete)
_EXPLAIN_PREFIX_RE = re.compile(r"(?is)^\s*explain\b(?:\s*\([^)]*\))?\s*")
_EXPLAIN_ANALYZE_RE = re.compile(r"(?is)^\s*explain\b(?:\s*\([^)]*\banalyze\b[^)]*\)|\s+analyze\b)")


@dataclass
class GuardrailResult:
    """Result of deterministic AST validation for a candidate SQL statement."""

    allowed: bool
    operation: Literal["SELECT", "INSERT", "UPDATE", "DELETE", "EXPLAIN", "BLOCKED"] = "BLOCKED"
    is_write: bool = False
    normalized_sql: str = ""
    sql_hash: str = ""
    referenced_tables: list[str] = field(default_factory=list)
    referenced_columns: list[str] = field(default_factory=list)
    violations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    injected_limit: int | None = None
    recoverable_syntax: bool = False


class ASTGuard:
    """Fail-closed PostgreSQL AST validator enforcing policy and SQLi defenses."""

    dialect = "postgres"

    def canonicalize_and_hash(self, sql: str) -> str:
        """Render canonical SQL (without comments) and return its SHA-256 hex digest."""
        parsed = sqlglot.parse_one(sql, read=self.dialect)
        canonical = parsed.sql(dialect=self.dialect, comments=False).strip()
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def validate(
        self,
        sql: str,
        policy: OperationPolicy,
        schema: SchemaGraph | None = None,
        *,
        apply_limit: bool = True,
    ) -> GuardrailResult:
        raw = (sql or "").strip()
        if not raw:
            return GuardrailResult(
                allowed=False,
                violations=["Generated SQL is empty."],
                recoverable_syntax=True,
            )
        if "\x00" in raw:
            return GuardrailResult(
                allowed=False,
                violations=["SQL contains forbidden null byte."],
            )
        # Reject psql meta-commands (e.g., \copy, \!).
        if re.match(r"^\s*\\", raw):
            return GuardrailResult(
                allowed=False,
                violations=["Client meta-commands are not permitted."],
            )

        # Handle EXPLAIN explicitly so sqlglot validates the inner statement strictly.
        is_explain = False
        parse_target = raw
        if re.match(r"(?is)^\s*explain\b", raw):
            if _EXPLAIN_ANALYZE_RE.match(raw):
                return GuardrailResult(
                    allowed=False,
                    violations=["EXPLAIN ANALYZE executes the query and is blocked by policy."],
                )
            is_explain = True
            parse_target = _EXPLAIN_PREFIX_RE.sub("", raw, count=1).strip()
            if not parse_target:
                return GuardrailResult(
                    allowed=False,
                    violations=["EXPLAIN statement is missing an inner query."],
                    recoverable_syntax=True,
                )

        try:
            parsed_list = sqlglot.parse(parse_target, read=self.dialect)
        except sqlglot_errors.ParseError as exc:
            return GuardrailResult(
                allowed=False,
                violations=[f"SQL syntax parse error: {exc}"],
                recoverable_syntax=True,
            )

        statements = [s for s in parsed_list if s is not None]
        if len(statements) == 0:
            return GuardrailResult(
                allowed=False,
                violations=["SQL statement is empty."],
                recoverable_syntax=True,
            )
        if len(statements) > 1:
            return GuardrailResult(
                allowed=False,
                violations=[
                    f"Stacked multi-statement SQL is blocked ({len(statements)} statements detected)."
                ],
            )

        stmt = statements[0]
        violations: list[str] = []
        warnings: list[str] = []

        op_label, is_write = self._classify_operation(stmt, policy, violations)
        self._walk_forbidden_constructs(stmt, policy, violations)

        if is_write and policy.require_where_on_mutation:
            self._check_mutation_where(stmt, violations)

        ref_tables, ref_cols = self._check_tables_and_columns(stmt, policy, schema, violations)

        injected_limit: int | None = None
        if apply_limit and not is_write and not is_explain and isinstance(stmt, _READ_ROOT_TYPES):
            stmt, injected_limit = self._inject_or_clamp_limit(stmt, policy.max_rows, warnings)

        normalized_sql = stmt.sql(dialect=self.dialect, comments=False).strip()
        if is_explain:
            normalized_sql = f"EXPLAIN {normalized_sql}"
            op_label = "EXPLAIN"

        sql_hash = hashlib.sha256(normalized_sql.encode("utf-8")).hexdigest()
        allowed = len(violations) == 0
        return GuardrailResult(
            allowed=allowed,
            operation="BLOCKED" if not allowed else op_label,  # type: ignore[arg-type]
            is_write=is_write,
            normalized_sql=normalized_sql,
            sql_hash=sql_hash,
            referenced_tables=ref_tables,
            referenced_columns=ref_cols,
            violations=violations,
            warnings=warnings,
            injected_limit=injected_limit,
            recoverable_syntax=False,
        )

    def _classify_operation(
        self,
        stmt: exp.Expression,
        policy: OperationPolicy,
        violations: list[str],
    ) -> tuple[str, bool]:
        if isinstance(stmt, _FORBIDDEN_NODE_TYPES):
            violations.append(
                f"Statement type '{type(stmt).__name__}' is blocked by security policy."
            )
            return "BLOCKED", False

        nested_writes = [node for node in stmt.walk() if isinstance(node, _WRITE_TYPES)]
        if isinstance(stmt, exp.Insert):
            op, is_write = "INSERT", True
        elif isinstance(stmt, exp.Update):
            op, is_write = "UPDATE", True
        elif isinstance(stmt, exp.Delete):
            op, is_write = "DELETE", True
        elif isinstance(stmt, _READ_ROOT_TYPES):
            if nested_writes:
                # Data-modifying CTE (e.g., WITH d AS (DELETE ...) SELECT * FROM d)
                first = nested_writes[0]
                op = type(first).__name__.upper()
                is_write = True
            else:
                op, is_write = "SELECT", False
        else:
            violations.append(
                f"Unsupported statement type '{type(stmt).__name__}'."
            )
            return "BLOCKED", False

        if is_write and not policy.allows_writes():
            violations.append(
                f"Write operation '{op}' is blocked while connection policy mode is 'read_only'."
            )
        return op, is_write

    def _walk_forbidden_constructs(
        self,
        stmt: exp.Expression,
        policy: OperationPolicy,
        violations: list[str],
    ) -> None:
        for node in stmt.walk():
            if isinstance(node, _FORBIDDEN_NODE_TYPES):
                violations.append(
                    f"Forbidden SQL construct '{type(node).__name__}' detected."
                )
            if isinstance(node, exp.Lock) and not policy.allows_writes():
                violations.append("Row-locking clauses (FOR UPDATE / FOR SHARE) are blocked in read_only mode.")
            if isinstance(node, exp.Anonymous):
                fn_name = (node.name or "").strip().lower()
                if fn_name in BLOCKED_FUNCTIONS:
                    violations.append(f"Blocked PostgreSQL function '{fn_name}()'.")
            elif isinstance(node, exp.Func):
                fn_sql_name = ""
                try:
                    fn_sql_name = (node.sql_name() or "").strip().lower()
                except Exception:
                    pass
                fn_alt = (getattr(node, "name", "") or "").strip().lower()
                for candidate in (fn_sql_name, fn_alt):
                    if candidate and candidate in BLOCKED_FUNCTIONS:
                        violations.append(f"Blocked PostgreSQL function '{candidate}()'.")
                        break

    def _check_mutation_where(self, stmt: exp.Expression, violations: list[str]) -> None:
        for node in stmt.walk():
            if not isinstance(node, (exp.Update, exp.Delete)):
                continue
            where_node = node.args.get("where")
            op_name = type(node).__name__.upper()
            if where_node is None or where_node.this is None:
                violations.append(
                    f"{op_name} statement must include a WHERE clause under safe_write policy."
                )
                continue
            if self._is_tautology(where_node.this):
                violations.append(
                    f"{op_name} WHERE clause appears to be always-true (tautology) and is blocked."
                )

    def _is_tautology(self, expr: exp.Expression) -> bool:
        while isinstance(expr, exp.Paren):
            expr = expr.this
        if isinstance(expr, exp.Boolean):
            return bool(expr.this) is True
        if isinstance(expr, exp.Not):
            inner = expr.this
            while isinstance(inner, exp.Paren):
                inner = inner.this
            if isinstance(inner, exp.Boolean) and bool(inner.this) is False:
                return True
            return False
        if isinstance(expr, exp.Or):
            return self._is_tautology(expr.this) or self._is_tautology(expr.expression)
        if isinstance(expr, exp.And):
            return self._is_tautology(expr.this) and self._is_tautology(expr.expression)
        if isinstance(expr, exp.EQ):
            left = expr.this
            right = expr.expression
            if left is not None and right is not None:
                if left.sql(dialect=self.dialect).strip().lower() == right.sql(dialect=self.dialect).strip().lower():
                    return True
        if isinstance(expr, exp.NEQ):
            left = expr.this
            right = expr.expression
            if isinstance(left, exp.Literal) and isinstance(right, exp.Literal):
                if left.this != right.this:
                    return True
        return False

    def _check_tables_and_columns(
        self,
        stmt: exp.Expression,
        policy: OperationPolicy,
        schema: SchemaGraph | None,
        violations: list[str],
    ) -> tuple[list[str], list[str]]:
        cte_names = {
            cte.alias_or_name.lower()
            for cte in stmt.find_all(exp.CTE)
            if cte.alias_or_name
        }
        blocked_tables = {t.strip().lower() for t in policy.blocked_tables if t.strip()}
        allowed_tables = (
            {t.strip().lower() for t in policy.allowed_tables if t.strip()}
            if policy.allowed_tables is not None
            else None
        )

        referenced_tables: list[str] = []
        alias_to_table: dict[str, str] = {}

        for table in stmt.find_all(exp.Table):
            tname = (table.name or "").strip()
            tschema = (table.db or "").strip().lower()
            if not tname:
                continue
            tname_l = tname.lower()
            # Ignore CTE references when unqualified.
            if not tschema and tname_l in cte_names:
                continue
            if tschema in BLOCKED_SCHEMAS:
                violations.append(f"Access to system schema '{tschema}' is blocked.")
                continue
            qualified_l = f"{tschema}.{tname_l}" if tschema else tname_l
            if tname_l not in referenced_tables:
                referenced_tables.append(tname_l)
            alias = (table.alias or "").strip().lower()
            if alias:
                alias_to_table[alias] = tname_l
            alias_to_table[tname_l] = tname_l

            if tname_l in blocked_tables or qualified_l in blocked_tables:
                violations.append(f"Access to table '{tname}' is blocked by policy.")
            elif allowed_tables is not None and tname_l not in allowed_tables and qualified_l not in allowed_tables:
                violations.append(f"Table '{tname}' is not in policy allowed_tables.")

        blocked_unqualified: set[str] = set()
        blocked_qualified: set[tuple[str, str]] = set()
        for rule in policy.blocked_columns:
            r = rule.strip().lower()
            if not r:
                continue
            if "." in r:
                parts = r.split(".")
                blocked_qualified.add((parts[-2], parts[-1]))
            else:
                blocked_unqualified.add(r)

        referenced_columns: list[str] = []
        if blocked_unqualified or blocked_qualified:
            # Check explicit column references.
            for col in stmt.find_all(exp.Column):
                cname_l = (col.name or "").strip().lower()
                qualifier_l = (col.table or "").strip().lower()
                resolved_table = alias_to_table.get(qualifier_l, qualifier_l)
                if cname_l:
                    referenced_columns.append(f"{resolved_table}.{cname_l}" if resolved_table else cname_l)
                if cname_l in blocked_unqualified:
                    violations.append(f"Column '{col.name}' is blocked by policy.")
                elif resolved_table and (resolved_table, cname_l) in blocked_qualified:
                    violations.append(
                        f"Column '{resolved_table}.{col.name}' is blocked by policy."
                    )

            # Reject SELECT * / RETURNING * when a referenced table has blocked columns.
            has_star = any(isinstance(node, exp.Star) for node in stmt.find_all(exp.Star))
            if has_star:
                star_risk = bool(blocked_unqualified)
                if not star_risk and blocked_qualified:
                    for tname_l in referenced_tables:
                        if any(bt == tname_l for bt, _ in blocked_qualified):
                            star_risk = True
                            break
                if star_risk and schema is not None:
                    # Only block if at least one referenced table actually owns a blocked column.
                    owned = False
                    for tname_l in referenced_tables:
                        tinfo = schema.find_table(tname_l)
                        if tinfo is None:
                            owned = True
                            break
                        for cinfo in tinfo.columns:
                            cl = cinfo.name.lower()
                            if cl in blocked_unqualified or (tname_l, cl) in blocked_qualified:
                                owned = True
                                break
                    star_risk = owned
                if star_risk:
                    violations.append(
                        "Wildcard '*' is blocked when referenced tables contain policy-blocked columns; list allowed columns explicitly."
                    )
        else:
            for col in stmt.find_all(exp.Column):
                cname_l = (col.name or "").strip().lower()
                if cname_l and cname_l not in referenced_columns:
                    referenced_columns.append(cname_l)

        return referenced_tables, referenced_columns

    def _inject_or_clamp_limit(
        self,
        stmt: exp.Expression,
        max_rows: int,
        warnings: list[str],
    ) -> tuple[exp.Expression, int | None]:
        limit_node = stmt.args.get("limit")
        if limit_node is None:
            updated = stmt.limit(max_rows, copy=True)
            return updated, max_rows

        limit_expr = limit_node.expression
        if isinstance(limit_expr, exp.Literal) and limit_expr.is_int:
            existing = int(limit_expr.this)
            if existing > max_rows:
                warnings.append(f"Requested LIMIT {existing} was clamped to policy max_rows={max_rows}.")
                updated = stmt.copy()
                updated.set("limit", exp.Limit(expression=exp.Literal.number(max_rows)))
                return updated, max_rows
        return stmt, None
