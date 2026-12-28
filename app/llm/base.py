"""LLMProvider protocol and structured SQL generation schema."""

from __future__ import annotations

from typing import Literal, Protocol, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T", bound=BaseModel)


class GeneratedSQL(BaseModel):
    """Structured SQL generation payload returned by any LLM provider."""

    sql: str = ""
    operation: Literal["SELECT", "INSERT", "UPDATE", "DELETE", "UNKNOWN"] = "SELECT"
    tables_used: list[str] = Field(default_factory=list)
    explanation: str = ""
    assumptions: list[str] = Field(default_factory=list)
    needs_clarification: bool = False
    clarification_question: str | None = None
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)


class LLMProviderError(RuntimeError):
    """Raised when an LLM provider request fails or returns invalid structured output."""


class LLMProvider(Protocol):
    """Minimal provider-agnostic interface (no LangChain dependency)."""

    provider_name: str
    model_name: str

    def generate_structured(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
    ) -> T: ...
