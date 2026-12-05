"""Tool allowlist and denylist policy evaluator."""

from __future__ import annotations

from collections.abc import Sequence
from fnmatch import fnmatchcase

from mcp_gate.errors import ERR_POLICY_VIOLATION
from mcp_gate.policies.schema import ToolsPolicy
from mcp_gate.types import JsonObject, PolicyVerdict


class ToolAccessPolicy:
    """Enforces tool allowlist/denylist rules with deny-first precedence."""

    def __init__(self, policy: ToolsPolicy) -> None:
        self._policy = policy

    @property
    def policy(self) -> ToolsPolicy:
        return self._policy

    def is_allowed(self, tool_name: str) -> PolicyVerdict:
        """Evaluate whether a tool invocation is permitted by policy."""
        if not tool_name or not tool_name.strip():
            return PolicyVerdict(
                allowed=False,
                decision="BLOCKED",
                category="tool_access",
                rule_id="invalid_tool_name",
                reason="Tool name must be a non-empty string.",
                error_code=ERR_POLICY_VIOLATION,
            )

        norm_name = tool_name.lower()

        for pattern in self._policy.denylist:
            if fnmatchcase(norm_name, pattern.lower()):
                return PolicyVerdict(
                    allowed=False,
                    decision="BLOCKED",
                    category="tool_access",
                    rule_id=f"denylist:{pattern}",
                    reason=f"Tool '{tool_name}' is denied by pattern '{pattern}'.",
                    error_code=ERR_POLICY_VIOLATION,
                )

        if self._policy.allowlist is not None:
            for pattern in self._policy.allowlist:
                if fnmatchcase(norm_name, pattern.lower()):
                    return PolicyVerdict(
                        allowed=True,
                        decision="ALLOWED",
                        category="tool_access",
                        rule_id=f"allowlist:{pattern}",
                    )
            return PolicyVerdict(
                allowed=False,
                decision="BLOCKED",
                category="tool_access",
                rule_id="allowlist_miss",
                reason=f"Tool '{tool_name}' is not permitted by allowlist.",
                error_code=ERR_POLICY_VIOLATION,
            )

        return PolicyVerdict(
            allowed=True,
            decision="ALLOWED",
            category="tool_access",
        )

    def filter_tools(self, tools: Sequence[JsonObject]) -> list[JsonObject]:
        """Filter policy-denied tools from a tools/list response when configured."""
        if not self._policy.hide_denied_tools:
            return list(tools)

        visible: list[JsonObject] = []
        for tool in tools:
            raw_name = tool.get("name")
            if not isinstance(raw_name, str):
                continue
            if self.is_allowed(raw_name).allowed:
                visible.append(tool)
        return visible
