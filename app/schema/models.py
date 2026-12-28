"""Typed schema graph models for introspected databases."""

from __future__ import annotations

import time
from typing import Literal

from pydantic import BaseModel, Field


class ColumnInfo(BaseModel):
    """Metadata describing a single table or view column."""

    name: str
    data_type: str
    udt_name: str = ""
    is_nullable: bool = True
    is_primary_key: bool = False
    default: str | None = None
    comment: str | None = None
    enum_values: list[str] = Field(default_factory=list)


class ForeignKeyInfo(BaseModel):
    """Directed foreign-key relationship from one column to a target column."""

    column: str
    target_schema: str = "public"
    target_table: str
    target_column: str


class TableInfo(BaseModel):
    """Metadata describing a single table or view."""

    schema_name: str = "public"
    name: str
    table_type: Literal["BASE TABLE", "VIEW"] = "BASE TABLE"
    columns: list[ColumnInfo] = Field(default_factory=list)
    foreign_keys: list[ForeignKeyInfo] = Field(default_factory=list)
    comment: str | None = None
    approx_row_count: int | None = None

    @property
    def qualified_name(self) -> str:
        return f"{self.schema_name}.{self.name}"

    def column_names(self) -> list[str]:
        return [c.name for c in self.columns]

    def has_column(self, col_name: str) -> bool:
        target = col_name.lower()
        return any(c.name.lower() == target for c in self.columns)


class SchemaGraph(BaseModel):
    """Introspected database schema snapshot."""

    dialect: str = "postgres"
    tables: list[TableInfo] = Field(default_factory=list)
    captured_at: float = Field(default_factory=time.time)

    def find_table(self, name: str, schema_name: str | None = None) -> TableInfo | None:
        raw = name.strip().lower()
        if "." in raw and schema_name is None:
            schema_part, table_part = raw.split(".", 1)
            for table in self.tables:
                if table.schema_name.lower() == schema_part and table.name.lower() == table_part:
                    return table
            return None
        target_schema = schema_name.lower() if schema_name else None
        matches = [
            t
            for t in self.tables
            if t.name.lower() == raw and (target_schema is None or t.schema_name.lower() == target_schema)
        ]
        if not matches:
            return None
        # Prefer `public` schema if unqualified match is ambiguous.
        for t in matches:
            if t.schema_name.lower() == "public":
                return t
        return matches[0]

    def table_names(self, qualified: bool = False) -> list[str]:
        return [t.qualified_name if qualified else t.name for t in self.tables]

    def subset(self, names: list[str]) -> list[TableInfo]:
        wanted = {n.strip().lower() for n in names}
        result: list[TableInfo] = []
        for table in self.tables:
            if table.name.lower() in wanted or table.qualified_name.lower() in wanted:
                result.append(table)
        return result
