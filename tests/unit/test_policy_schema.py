"""Unit tests for core types, error helpers, and strict policy YAML loading."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_gate.errors import (
    ERR_POLICY_VIOLATION,
    PolicyConfigError,
    build_error_response,
    build_gate_error_data,
)
from mcp_gate.policies.schema import (
    default_policy,
    load_policy,
    parse_policy_dict,
)
from mcp_gate.types import is_json_object, is_valid_rpc_id


def test_is_valid_rpc_id_rejects_bool_and_accepts_str_int() -> None:
    assert is_valid_rpc_id(1)
    assert is_valid_rpc_id(0)
    assert is_valid_rpc_id("req-42")
    assert not is_valid_rpc_id(True)
    assert not is_valid_rpc_id(False)
    assert not is_valid_rpc_id(None)
    assert not is_valid_rpc_id(1.5)


def test_is_json_object() -> None:
    assert is_json_object({"a": 1})
    assert not is_json_object([1, 2])
    assert not is_json_object({1: "a"})


def test_build_error_response_and_gate_data() -> None:
    data = build_gate_error_data(
        "path_boundary",
        tool="read_file",
        rule_id="traversal_sequence",
        reason="escapes workspace",
        argument="path",
        findings=["traversal_sequence"],
    )
    resp = build_error_response(7, ERR_POLICY_VIOLATION, "Blocked", data)
    assert resp["jsonrpc"] == "2.0"
    assert resp["id"] == 7
    err = resp["error"]
    assert isinstance(err, dict)
    assert err["code"] == ERR_POLICY_VIOLATION
    assert err["message"] == "Blocked"
    err_data = err["data"]
    assert isinstance(err_data, dict)
    assert err_data["gate"] == "mcp-gate"
    assert err_data["tool"] == "read_file"
    assert err_data["argument"] == "path"


def test_default_policy_is_fail_closed(tmp_path: Path) -> None:
    cfg = default_policy(workspace_root=tmp_path)
    assert cfg.version == "1"
    assert cfg.tools.hide_denied_tools is True
    assert cfg.paths.enabled is True
    assert cfg.paths.allowed_roots == (tmp_path.resolve(),)
    assert cfg.secrets.enabled is True
    assert cfg.secrets.action == "block"
    assert cfg.integrity.block_on_poisoning is True
    assert cfg.integrity.pin_session_tools is True
    assert cfg.integrity.allow_unpinned_tools is False


def test_load_example_policy_file(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    example_path = repo_root / "examples" / "policy.example.yaml"
    cfg = load_policy(example_path, base_dir=tmp_path)
    assert cfg.version == "1"
    assert cfg.secrets.action == "redact"
    assert cfg.tools.allowlist == ("read_file", "list_directory", "dump_config")
    assert "exec_*" in cfg.tools.denylist
    assert cfg.paths.workspace_root == tmp_path.resolve()
    assert cfg.resources.allowed_schemes == ("file",)


def test_load_policy_resolves_relative_roots_to_policy_parent_not_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy_dir = tmp_path / "configs"
    project_dir = tmp_path / "project"
    unrelated_cwd = tmp_path / "unrelated_cwd"
    policy_dir.mkdir()
    project_dir.mkdir()
    unrelated_cwd.mkdir()

    policy_file = policy_dir / "policy.yaml"
    policy_file.write_text(
        'version: "1"\npaths:\n  workspace_root: "../project"\n  allowed_roots:\n    - "../project"\n',
        encoding="utf-8",
    )

    monkeypatch.chdir(unrelated_cwd)
    cfg = load_policy(policy_file)
    assert cfg.paths.workspace_root == project_dir.resolve()
    assert cfg.paths.allowed_roots == (project_dir.resolve(),)


def test_broad_filesystem_and_home_roots_fail_closed_unless_explicitly_allowed(
    tmp_path: Path,
) -> None:
    fs_root = str(Path(tmp_path.resolve().anchor).resolve())
    home_root = str(Path.home().resolve())

    for broad_path in (fs_root, "/", "~", home_root):
        with pytest.raises(PolicyConfigError, match="allow_broad_roots"):
            parse_policy_dict(
                {"version": "1", "paths": {"workspace_root": broad_path}},
                base_dir=tmp_path,
            )
        with pytest.raises(PolicyConfigError, match="allow_broad_roots"):
            parse_policy_dict(
                {
                    "version": "1",
                    "paths": {
                        "workspace_root": str(tmp_path),
                        "allowed_roots": [broad_path],
                    },
                },
                base_dir=tmp_path,
            )

    # Explicit opt-in permits broad roots when intentionally configured
    opted_in = parse_policy_dict(
        {
            "version": "1",
            "paths": {
                "workspace_root": home_root,
                "allowed_roots": [home_root],
                "allow_broad_roots": True,
            },
        },
        base_dir=tmp_path,
    )
    assert opted_in.paths.allow_broad_roots is True
    assert opted_in.paths.workspace_root == Path.home().resolve()

    # default_policy() also fails closed on filesystem root or home directory
    with pytest.raises(PolicyConfigError, match="allow_broad_roots"):
        default_policy(workspace_root=Path.home().resolve())


def test_load_policy_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(PolicyConfigError, match="Unable to read"):
        load_policy(tmp_path / "does_not_exist.yaml")


def test_load_policy_invalid_yaml_raises(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("tools:\n  allowlist: [unterminated\n", encoding="utf-8")
    with pytest.raises(PolicyConfigError, match="Invalid YAML"):
        load_policy(bad_file)


@pytest.mark.parametrize(
    ("raw_policy", "expected_match"),
    [
        (None, "cannot be empty"),
        ({"version": "2"}, "Unsupported policy version"),
        ({"version": "1", "unknown_root": {}}, "Unknown key"),
        ({"version": "1", "tools": {"unknown_key": True}}, "Unknown key"),
        ({"version": "1", "tools": {"allowlist": "read_file"}}, "must be a list"),
        ({"version": "1", "paths": {"enabled": "yes"}}, "must be a boolean"),
        (
            {"version": "1", "paths": {"enabled": True, "allowed_roots": []}},
            "cannot be empty",
        ),
        ({"version": "1", "secrets": {"action": "warn"}}, "must be 'block' or 'redact'"),
        (
            {"version": "1", "secrets": {"builtins": ["nonexistent_rule"]}},
            "Unknown builtin",
        ),
        (
            {
                "version": "1",
                "secrets": {
                    "custom_patterns": [
                        {"id": "bad_re", "pattern": "[unclosed("}
                    ]
                },
            },
            "Invalid regex",
        ),
        (
            {
                "version": "1",
                "secrets": {
                    "custom_patterns": [
                        {"id": "github_token", "pattern": "abc"}
                    ]
                },
            },
            "Duplicate or conflicting",
        ),
    ],
)
def test_parse_policy_rejects_invalid_configs(
    raw_policy: object, expected_match: str, tmp_path: Path
) -> None:
    with pytest.raises(PolicyConfigError, match=expected_match):
        parse_policy_dict(raw_policy, base_dir=tmp_path)
