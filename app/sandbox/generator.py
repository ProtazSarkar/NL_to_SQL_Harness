"""Generates intent-driven synthetic test suites via the configured LLMProvider."""

from __future__ import annotations

from app.llm.base import LLMProvider
from app.pipeline.prompts import TEST_CASE_SYSTEM_PROMPT, build_test_case_user_prompt
from app.policies.models import OperationPolicy
from app.sandbox.models import TestSuite


class TestCaseGenerator:
    """Produces draft synthetic test suites for HITL Gate 1 validation."""

    def __init__(self, llm: LLMProvider) -> None:
        self._llm = llm

    def generate_test_cases(
        self,
        *,
        prompt: str,
        ddl_subset: str,
        policy: OperationPolicy,
    ) -> TestSuite:
        user_prompt = build_test_case_user_prompt(
            prompt=prompt,
            ddl_subset=ddl_subset,
            policy=policy,
        )
        suite = self._llm.generate_structured(
            system_prompt=TEST_CASE_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            response_model=TestSuite,
        )
        # Always start as draft so HITL Gate 1 cannot be bypassed by LLM output.
        suite.status = "draft"
        if not policy.allows_writes():
            suite.operation_intent = "read"
        return suite
