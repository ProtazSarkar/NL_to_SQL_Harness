"""Prompt-to-schema table linker with 1-hop FK expansion and compact DDL rendering."""

from __future__ import annotations

import re

from app.schema.models import SchemaGraph, TableInfo

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_STOP_WORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "all",
        "get",
        "show",
        "find",
        "list",
        "where",
        "what",
        "which",
        "how",
        "many",
        "count",
        "total",
        "sum",
        "avg",
        "average",
        "max",
        "min",
        "top",
        "by",
        "in",
        "on",
        "of",
        "to",
        "a",
        "an",
        "is",
        "are",
        "per",
        "who",
        "have",
        "has",
        "more",
        "than",
        "less",
        "update",
        "delete",
        "insert",
        "add",
        "remove",
        "set",
        "change",
        "mark",
        "last",
        "rows",
        "records",
        "table",
        "tables",
        "data",
    }
)


def _tokenize(text: str) -> set[str]:
    tokens = {t for t in _TOKEN_RE.findall(text.lower()) if len(t) > 1 and t not in _STOP_WORDS}
    # Add simple singularized forms (e.g. orders -> order, categories -> category).
    expanded = set(tokens)
    for tok in tokens:
        if tok.endswith("ies") and len(tok) > 4:
            expanded.add(tok[:-3] + "y")
        elif tok.endswith("s") and len(tok) > 3:
            expanded.add(tok[:-1])
    return expanded


def _is_column_blocked(table: TableInfo, col_name: str, blocked_columns: list[str]) -> bool:
    col_l = col_name.lower()
    table_l = table.name.lower()
    qual_l = table.qualified_name.lower()
    for rule in blocked_columns:
        r = rule.strip().lower()
        if not r:
            continue
        if r == col_l or r == f"{table_l}.{col_l}" or r == f"{qual_l}.{col_l}":
            return True
    return False


class SchemaLinker:
    """Selects relevant tables (plus 1-hop FK neighbors) and renders safe DDL."""

    def select_relevant_tables(
        self,
        prompt: str,
        graph: SchemaGraph,
        *,
        allowed_tables: list[str] | None = None,
        blocked_tables: list[str] | None = None,
        max_tables: int = 12,
    ) -> list[str]:
        """Return table names relevant to the prompt, respecting policy rules."""
        blocked = {t.strip().lower() for t in (blocked_tables or []) if t.strip()}
        allowed = (
            {t.strip().lower() for t in allowed_tables if t.strip()}
            if allowed_tables is not None
            else None
        )

        eligible: list[TableInfo] = []
        for table in graph.tables:
            tl = table.name.lower()
            ql = table.qualified_name.lower()
            if tl in blocked or ql in blocked:
                continue
            if allowed is not None and tl not in allowed and ql not in allowed:
                continue
            eligible.append(table)

        if not eligible:
            return []

        # Small schemas fit in full without risk of missing join tables.
        if len(eligible) <= max_tables:
            return [t.name for t in eligible]

        prompt_tokens = _tokenize(prompt)
        scored: list[tuple[int, TableInfo]] = []
        for table in eligible:
            table_tokens = _tokenize(table.name) | _tokenize(table.comment or "")
            col_tokens: set[str] = set()
            for col in table.columns:
                col_tokens |= _tokenize(col.name)
                col_tokens |= _tokenize(col.comment or "")
                for ev in col.enum_values:
                    col_tokens |= _tokenize(ev)
            score = len(prompt_tokens & table_tokens) * 5 + len(prompt_tokens & col_tokens) * 2
            scored.append((score, table))

        scored.sort(key=lambda item: (-item[0], item[1].name))
        picked_names: list[str] = []
        picked_set: set[str] = set()

        for score, table in scored:
            if score == 0 and picked_names:
                break
            if len(picked_names) >= max_tables:
                break
            picked_names.append(table.name)
            picked_set.add(table.name.lower())

        # If nothing scored positively, take top tables alphabetically up to limit.
        if not picked_names:
            for _, table in scored[:max_tables]:
                picked_names.append(table.name)
                picked_set.add(table.name.lower())
            return picked_names

        # 1-hop FK expansion (both outgoing and incoming) within max_tables budget.
        eligible_by_name = {t.name.lower(): t for t in eligible}
        neighbors: list[str] = []
        for tname in list(picked_names):
            table = eligible_by_name.get(tname.lower())
            if not table:
                continue
            for fk in table.foreign_keys:
                target = fk.target_table.lower()
                if target in eligible_by_name and target not in picked_set:
                    neighbors.append(eligible_by_name[target].name)
        for table in eligible:
            if table.name.lower() in picked_set:
                continue
            if any(fk.target_table.lower() in picked_set for fk in table.foreign_keys):
                neighbors.append(table.name)

        for nb in neighbors:
            if len(picked_names) >= max_tables:
                break
            if nb.lower() not in picked_set:
                picked_names.append(nb)
                picked_set.add(nb.lower())

        return picked_names

    def render_compact_ddl(
        self,
        graph: SchemaGraph,
        table_names: list[str],
        *,
        blocked_columns: list[str] | None = None,
    ) -> str:
        """Render clean DDL omitting policy-blocked columns and annotating FKs/enums."""
        blocked_cols = blocked_columns or []
        tables = graph.subset(table_names)
        blocks: list[str] = []

        for table in tables:
            col_lines: list[str] = []
            for col in table.columns:
                if _is_column_blocked(table, col.name, blocked_cols):
                    continue
                parts = [f"  {col.name}", col.data_type.upper()]
                if col.is_primary_key:
                    parts.append("PRIMARY KEY")
                if not col.is_nullable:
                    parts.append("NOT NULL")
                if col.default:
                    parts.append(f"DEFAULT {col.default}")
                notes: list[str] = []
                if col.enum_values:
                    vals = ", ".join(repr(v) for v in col.enum_values[:12])
                    notes.append(f"enum: [{vals}]")
                if col.comment:
                    clean_comment = col.comment.replace("\n", " ")[:120]
                    notes.append(clean_comment)
                line = " ".join(parts)
                if notes:
                    line += f" -- {'; '.join(notes)}"
                col_lines.append(line)

            for fk in table.foreign_keys:
                if _is_column_blocked(table, fk.column, blocked_cols):
                    continue
                col_lines.append(
                    f"  FOREIGN KEY ({fk.column}) REFERENCES {fk.target_table}({fk.target_column})"
                )

            header = f"-- {table.table_type}"
            if table.comment:
                clean_tcomment = table.comment.replace("\n", " ")[:160]
                header += f": {clean_tcomment}"
            if table.approx_row_count is not None:
                header += f" (approx_rows={table.approx_row_count})"

            body = ",\n".join(col_lines)
            blocks.append(f"{header}\nCREATE TABLE {table.name} (\n{body}\n);")

        return "\n\n".join(blocks)
