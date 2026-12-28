"""Layer 2 input guardrails: length limits, control chars, and risk scanning."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_SECRET_HINTS = (
    (re.compile(r"(?i)\bpostgres(?:ql)?://[^\s/@]+@"), "Prompt appears to contain a database URL with credentials."),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"), "Prompt appears to contain an API key."),
    (re.compile(r"(?i)\bpassword\s*[:=]\s*\S+"), "Prompt appears to contain a password."),
)
_INJECTION_HINTS = re.compile(
    r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|system\s+prompt|drop\s+table|truncate\s+table|;\s*delete\b|pg_read_file|pg_sleep)"
)


class InputValidationError(ValueError):
    """Raised when a user prompt fails input validation."""


@dataclass
class InputCheckResult:
    """Validated prompt and non-blocking risk advisories."""

    cleaned_prompt: str
    warnings: list[str] = field(default_factory=list)
    suspicious_patterns: list[str] = field(default_factory=list)


class InputGuard:
    """Validates natural-language prompts before sending them to an LLM."""

    def __init__(self, max_length: int = 2000) -> None:
        self._max_length = max_length

    def validate_prompt(self, prompt: str) -> InputCheckResult:
        if prompt is None:
            raise InputValidationError("Prompt cannot be empty.")
        cleaned = prompt.replace("\x00", "").strip()
        if not cleaned:
            raise InputValidationError("Prompt cannot be empty.")
        if len(cleaned) > self._max_length:
            raise InputValidationError(
                f"Prompt exceeds maximum length of {self._max_length} characters."
            )
        warnings = self.scan_prompt_risks(cleaned)
        suspicious = ["prompt_injection_pattern"] if _INJECTION_HINTS.search(cleaned) else []
        if suspicious:
            warnings.append(
                "Prompt contains SQL/override keywords; deterministic AST guardrails remain strictly enforced."
            )
        return InputCheckResult(
            cleaned_prompt=cleaned,
            warnings=warnings,
            suspicious_patterns=suspicious,
        )

    def scan_prompt_risks(self, prompt: str) -> list[str]:
        warnings: list[str] = []
        for pattern, message in _SECRET_HINTS:
            if pattern.search(prompt):
                warnings.append(message)
        return warnings
