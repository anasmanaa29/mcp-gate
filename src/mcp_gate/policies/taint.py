"""Session taint latch defending against indirect prompt-injection chains."""

from __future__ import annotations

from fnmatch import fnmatchcase

from mcp_gate.errors import ERR_POLICY_VIOLATION
from mcp_gate.policies.schema import TaintPolicy
from mcp_gate.types import PolicyVerdict


class SessionTaintTracker:
    """Tracks untrusted data ingestion and blocks subsequent sensitive sink calls."""

    def __init__(self, policy: TaintPolicy) -> None:
        self._policy = policy
        self._tainted = False
        self._source_tool: str | None = None
        self._source_pattern: str | None = None

    @property
    def is_tainted(self) -> bool:
        return self._tainted

    @property
    def tainted_by_tool(self) -> str | None:
        return self._source_tool

    def _match_sink(self, tool_name: str) -> str | None:
        norm = tool_name.lower()
        for pattern in self._policy.sensitive_sinks:
            if fnmatchcase(norm, pattern.lower()):
                return pattern
        return None

    def _match_source(self, tool_name: str) -> str | None:
        norm = tool_name.lower()
        for pattern in self._policy.untrusted_sources:
            if fnmatchcase(norm, pattern.lower()):
                return pattern
        return None

    def _match_resource_uri(self, uri: str) -> str | None:
        norm = uri.lower()
        for pattern in self._policy.untrusted_resource_uris:
            if fnmatchcase(norm, pattern.lower()):
                return pattern
        return None

    def check_before_call(self, tool_name: str) -> PolicyVerdict:
        """Fail closed if the session is already data-tainted and tool_name is a sink."""
        if not self._policy.enabled or not self._tainted:
            return PolicyVerdict(
                allowed=True, decision="ALLOWED", category="taint_violation"
            )

        sink_pattern = self._match_sink(tool_name)
        if sink_pattern is None:
            return PolicyVerdict(
                allowed=True, decision="ALLOWED", category="taint_violation"
            )

        src = self._source_tool or "<unknown>"
        return PolicyVerdict(
            allowed=False,
            decision="BLOCKED",
            category="taint_violation",
            rule_id=f"sensitive_sink:{sink_pattern}",
            reason=(
                f"Session is data-tainted after calling untrusted source '{src}'; "
                f"subsequent call to sensitive sink '{tool_name}' blocked."
            ),
            error_code=ERR_POLICY_VIOLATION,
            findings=(
                f"source:{src}",
                f"sink:{tool_name}",
            ),
        )

    def record_permitted_call(self, tool_name: str) -> bool:
        """Latch session taint if a permitted tool call matches untrusted_sources."""
        if not self._policy.enabled or self._tainted:
            return False

        src_pattern = self._match_source(tool_name)
        if src_pattern is None:
            return False

        self._tainted = True
        self._source_tool = tool_name
        self._source_pattern = src_pattern
        return True

    def record_permitted_resource_read(self, uri: str) -> bool:
        """Latch session taint if `resources/read` is configured as untrusted."""
        if not self._policy.enabled or self._tainted:
            return False

        if self._policy.taint_on_resources_read:
            self._tainted = True
            self._source_tool = f"resources/read:{uri}"
            self._source_pattern = "*"
            return True

        matched_pattern = self._match_resource_uri(uri)
        if matched_pattern is None:
            return False

        self._tainted = True
        self._source_tool = f"resources/read:{uri}"
        self._source_pattern = matched_pattern
        return True
