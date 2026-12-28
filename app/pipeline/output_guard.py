"""Layer 7 output guardrails: safe JSON serialization, masking, and payload caps."""

from __future__ import annotations

import base64
import datetime as dt
import decimal
import json
import uuid
from dataclasses import dataclass
from typing import Any


@dataclass
class SerializedResult:
    """JSON-safe tabular output respecting byte caps and masking rules."""

    columns: list[str]
    rows: list[list[Any]]
    row_count: int
    truncated: bool
    masked_columns: list[str]


def make_json_safe(value: Any) -> Any:
    """Convert database-native Python values into predictable JSON values."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return str(value)
        return value
    if isinstance(value, decimal.Decimal):
        return float(value) if value.is_finite() else str(value)
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, dt.timedelta):
        return value.total_seconds()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) > 256:
            return f"<bytes len={len(raw)}>"
        return base64.b64encode(raw).decode("ascii")
    if isinstance(value, list):
        return [make_json_safe(v) for v in value]
    if isinstance(value, tuple):
        return [make_json_safe(v) for v in value]
    if isinstance(value, dict):
        return {str(k): make_json_safe(v) for k, v in value.items()}
    return str(value)


class OutputGuard:
    """Formats query results safely, masks configured columns, and bounds payload size."""

    def __init__(self, max_bytes: int = 2_097_152) -> None:
        self._max_bytes = max_bytes

    def mask_columns(
        self,
        columns: list[str],
        rows: list[list[Any]],
        masked_rules: list[str],
    ) -> tuple[list[list[Any]], list[str]]:
        if not masked_rules or not columns:
            return rows, []
        normalized_rules = {r.strip().lower().split(".")[-1] for r in masked_rules if r.strip()}
        mask_indices = [
            idx for idx, col in enumerate(columns) if col.lower() in normalized_rules
        ]
        if not mask_indices:
            return rows, []
        masked_names = [columns[idx] for idx in mask_indices]
        new_rows: list[list[Any]] = []
        for row in rows:
            copied = list(row)
            for idx in mask_indices:
                if copied[idx] is not None:
                    copied[idx] = "***MASKED***"
            new_rows.append(copied)
        return new_rows, masked_names

    def serialize_rows(
        self,
        columns: list[str],
        rows: list[tuple[Any, ...]] | list[list[Any]],
        *,
        truncated: bool = False,
        masked_columns: list[str] | None = None,
    ) -> SerializedResult:
        safe_rows = [[make_json_safe(cell) for cell in row] for row in rows]
        safe_rows, applied_masks = self.mask_columns(columns, safe_rows, masked_columns or [])

        # Enforce maximum serialized payload size row-by-row.
        total_bytes = len(json.dumps(columns))
        kept_rows: list[list[Any]] = []
        size_truncated = truncated
        for row in safe_rows:
            encoded_len = len(json.dumps(row, separators=(",", ":"))) + 1
            if total_bytes + encoded_len > self._max_bytes:
                size_truncated = True
                break
            total_bytes += encoded_len
            kept_rows.append(row)

        return SerializedResult(
            columns=columns,
            rows=kept_rows,
            row_count=len(kept_rows),
            truncated=size_truncated,
            masked_columns=applied_masks,
        )
