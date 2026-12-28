"""Policy-aware ToolRegistry so new tools plug in without changing the orchestrator."""

from __future__ import annotations

from typing import Any, Literal, Protocol

from pydantic import BaseModel

from app.audit.store import AuditEvent, AuditStore
from app.connections.manager import ConnectionContext
from app.policies.models import OperationPolicy

RiskLevel = Literal["safe", "read_db", "write_db", "external"]


class ToolPolicyError(PermissionError):
    """Raised when a tool invocation violates the active connection policy."""


class ToolSpec(BaseModel):
    """Declarative metadata exported to both the API and LLM function-calling schemas."""

    name: str
    description: str
    args_schema: type[BaseModel]
    risk_level: RiskLevel = "safe"
    requires_approval: bool = False

    model_config = {"arbitrary_types_allowed": True}


class BaseTool(Protocol):
    """Contract implemented by every pluggable harness tool."""

    spec: ToolSpec

    def run(self, ctx: ConnectionContext, args: BaseModel) -> dict[str, Any]: ...


class ToolRegistry:
    """Validates, policy-checks, audits, and dispatches registered harness tools."""

    def __init__(self, audit_store: AuditStore | None = None) -> None:
        self._tools: dict[str, BaseTool] = {}
        self._audit = audit_store

    def register(self, tool: BaseTool) -> None:
        self._tools[tool.spec.name] = tool

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": t.spec.name,
                "description": t.spec.description,
                "risk_level": t.spec.risk_level,
                "requires_approval": t.spec.requires_approval,
                "parameters": t.spec.args_schema.model_json_schema(),
            }
            for t in self._tools.values()
        ]

    def export_llm_schemas(self, policy: OperationPolicy) -> list[dict[str, Any]]:
        """Return OpenAI/Gemini-compatible JSON-schema tool definitions allowed by policy."""
        exported: list[dict[str, Any]] = []
        for tool in self._tools.values():
            if tool.spec.risk_level == "write_db" and not policy.allows_writes():
                continue
            exported.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool.spec.name,
                        "description": tool.spec.description,
                        "parameters": tool.spec.args_schema.model_json_schema(),
                    },
                }
            )
        return exported

    def execute(
        self,
        name: str,
        raw_args: dict[str, Any],
        ctx: ConnectionContext,
        *,
        approved: bool = False,
    ) -> dict[str, Any]:
        tool = self._tools.get(name)
        if tool is None:
            raise KeyError(f"Unknown tool '{name}'.")

        if tool.spec.risk_level == "write_db" and not ctx.policy.allows_writes():
            raise ToolPolicyError(
                f"Tool '{name}' requires safe_write mode (current mode: {ctx.policy.mode})."
            )
        if tool.spec.requires_approval and not approved:
            raise ToolPolicyError(
                f"Tool '{name}' requires explicit human approval before execution."
            )

        validated = tool.spec.args_schema.model_validate(raw_args)
        result = tool.run(ctx, validated)
        if self._audit is not None:
            self._audit.record(
                AuditEvent(
                    connection_id=ctx.connection_id,
                    event_type=f"tool:{name}",
                    status="tool_called",
                    operation=tool.spec.risk_level.upper(),
                )
            )
        return result
