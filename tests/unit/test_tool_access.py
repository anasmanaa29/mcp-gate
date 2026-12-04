"""Unit tests for tool allowlist/denylist evaluation and tools/list filtering."""

from __future__ import annotations

from mcp_gate.errors import ERR_POLICY_VIOLATION
from mcp_gate.policies.schema import ToolsPolicy
from mcp_gate.policies.tool_access import ToolAccessPolicy
from mcp_gate.types import JsonObject


def test_denylist_overrides_allowlist() -> None:
    policy = ToolAccessPolicy(
        ToolsPolicy(
            allowlist=("read_*", "exec_*"),
            denylist=("exec_shell",),
        )
    )
    assert policy.is_allowed("read_file").allowed is True
    assert policy.is_allowed("exec_safe").allowed is True

    verdict = policy.is_allowed("exec_shell")
    assert verdict.allowed is False
    assert verdict.decision == "BLOCKED"
    assert verdict.error_code == ERR_POLICY_VIOLATION
    assert verdict.rule_id == "denylist:exec_shell"


def test_empty_allowlist_denies_all_fail_closed() -> None:
    policy = ToolAccessPolicy(ToolsPolicy(allowlist=()))
    verdict = policy.is_allowed("read_file")
    assert verdict.allowed is False
    assert verdict.rule_id == "allowlist_miss"


def test_no_allowlist_permits_non_denied_tools() -> None:
    policy = ToolAccessPolicy(ToolsPolicy(allowlist=None, denylist=("delete_*",)))
    assert policy.is_allowed("read_file").allowed is True
    assert policy.is_allowed("delete_repo").allowed is False


def test_blank_tool_name_rejected() -> None:
    policy = ToolAccessPolicy(ToolsPolicy())
    verdict = policy.is_allowed("   ")
    assert verdict.allowed is False
    assert verdict.rule_id == "invalid_tool_name"


def test_filter_tools_hides_denied_by_default() -> None:
    tools: list[JsonObject] = [
        {"name": "read_file", "description": "Read file"},
        {"name": "exec_bash", "description": "Run bash"},
        {"name": "list_dir", "description": "List files"},
    ]
    policy = ToolAccessPolicy(
        ToolsPolicy(
            allowlist=("read_file", "exec_*"),
            denylist=("exec_bash",),
            hide_denied_tools=True,
        )
    )
    visible = policy.filter_tools(tools)
    assert [t["name"] for t in visible] == ["read_file"]


def test_filter_tools_preserves_catalog_when_hide_disabled() -> None:
    tools: list[JsonObject] = [
        {"name": "read_file"},
        {"name": "exec_bash"},
    ]
    policy = ToolAccessPolicy(
        ToolsPolicy(denylist=("exec_*",), hide_denied_tools=False)
    )
    visible = policy.filter_tools(tools)
    assert [t["name"] for t in visible] == ["read_file", "exec_bash"]
