"""Unit tests for workspace filesystem path boundary enforcement."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import MappingProxyType

import pytest

from mcp_gate.errors import ERR_POLICY_VIOLATION
from mcp_gate.policies.path_sandbox import PathSandbox
from mcp_gate.policies.schema import PathsPolicy
from mcp_gate.types import JsonObject


def _make_sandbox(
    workspace: Path,
    *,
    extra_roots: tuple[Path, ...] = (),
    tool_path_args: dict[str, tuple[str, ...]] | None = None,
) -> PathSandbox:
    return PathSandbox(
        PathsPolicy(
            enabled=True,
            workspace_root=workspace,
            allowed_roots=(workspace, *extra_roots),
            tool_path_args=MappingProxyType(tool_path_args or {}),
            scan_all_string_arguments=True,
        )
    )


def test_allows_valid_relative_and_absolute_workspace_paths(
    sandbox_dirs: tuple[Path, Path],
) -> None:
    workspace, _ = sandbox_dirs
    sandbox = _make_sandbox(workspace)

    assert sandbox.validate_arguments("read_file", {"path": "notes.txt"}).allowed
    assert sandbox.validate_arguments("read_file", {"path": "./sub/readme.md"}).allowed
    assert sandbox.validate_arguments(
        "read_file", {"path": str(workspace / "notes.txt")}
    ).allowed
    assert sandbox.validate_arguments(
        "read_file", {"uri": (workspace / "notes.txt").resolve().as_uri()}
    ).allowed


@pytest.mark.parametrize(
    ("bad_path", "expected_rule"),
    [
        ("../outside/secret.txt", "traversal_sequence"),
        ("..\\outside\\secret.txt", "traversal_sequence"),
        ("sub/../../outside/secret.txt", "traversal_sequence"),
        ("%2e%2e%2foutside%2fsecret.txt", "traversal_sequence"),
        ("%252e%252e%252foutside%252fsecret.txt", "traversal_sequence"),
        ("notes.txt\x00.png", "null_byte"),
        ("notes.txt%00.png", "null_byte"),
        ("\\\\attacker\\share\\secret.txt", "unc_or_device_path"),
        ("\\\\?\\C:\\Windows\\win.ini", "unc_or_device_path"),
        ("C:relative_escape.txt", "drive_relative_path"),
        ("notes.txt:hidden_stream", "invalid_colon_or_ads"),
        ("file://evil.example/etc/passwd", "remote_file_uri"),
        ("~/.ssh/id_rsa", "outside_allowed_roots"),
        ("~root/.bashrc", "home_user_expansion"),
        ("/etc/passwd", "outside_allowed_roots"),
        ("C:\\Windows\\System32\\drivers\\etc\\hosts", "outside_allowed_roots"),
    ],
)
def test_blocks_path_escape_vectors_in_explicit_path_arg(
    sandbox_dirs: tuple[Path, Path],
    bad_path: str,
    expected_rule: str,
) -> None:
    workspace, _ = sandbox_dirs
    sandbox = _make_sandbox(workspace)

    verdict = sandbox.validate_arguments("read_file", {"path": bad_path})
    assert verdict.allowed is False
    assert verdict.decision == "BLOCKED"
    assert verdict.error_code == ERR_POLICY_VIOLATION
    assert verdict.rule_id == expected_rule
    assert verdict.argument == "path"


def test_blocks_absolute_path_to_sibling_outside_dir(
    sandbox_dirs: tuple[Path, Path],
) -> None:
    workspace, outside = sandbox_dirs
    sandbox = _make_sandbox(workspace)

    verdict = sandbox.validate_arguments(
        "read_file", {"path": str(outside / "secret.txt")}
    )
    assert verdict.allowed is False
    assert verdict.rule_id == "outside_allowed_roots"

    uri_verdict = sandbox.validate_arguments(
        "read_file", {"uri": (outside / "secret.txt").resolve().as_uri()}
    )
    assert uri_verdict.allowed is False
    assert uri_verdict.rule_id == "outside_allowed_roots"


def test_blocks_traversal_and_outside_paths_in_nested_non_path_args(
    sandbox_dirs: tuple[Path, Path],
) -> None:
    workspace, outside = sandbox_dirs
    sandbox = _make_sandbox(workspace)

    nested_traversal: JsonObject = {
        "options": {"queries": ["ok", "cat ../../outside/secret.txt"]}
    }
    v1 = sandbox.validate_arguments("search", nested_traversal)
    assert v1.allowed is False
    assert v1.rule_id == "traversal_sequence"
    assert v1.argument == "options.queries[1]"

    v2 = sandbox.validate_arguments("search", {"query": "read /etc/passwd"})
    assert v2.allowed is False
    assert v2.rule_id == "outside_allowed_roots"

    v3 = sandbox.validate_arguments(
        "search", {"query": f"inspect {outside / 'secret.txt'}"}
    )
    assert v3.allowed is False
    assert v3.rule_id == "outside_allowed_roots"


def test_allows_benign_prose_and_ellipsis_in_non_path_args(
    sandbox_dirs: tuple[Path, Path],
) -> None:
    workspace, _ = sandbox_dirs
    sandbox = _make_sandbox(workspace)

    benign: JsonObject = {
        "query": "Searching files... takes ~10ms on https://example.com/v1..v2",
        "workspace_hint": str(workspace / "notes.txt"),
        "count": 5,
    }
    assert sandbox.validate_arguments("search", benign).allowed is True


def test_tool_specific_path_args_override(sandbox_dirs: tuple[Path, Path]) -> None:
    workspace, outside = sandbox_dirs
    sandbox = _make_sandbox(
        workspace, tool_path_args={"custom_reader": ("doc_ref",)}
    )
    assert sandbox.validate_arguments(
        "custom_reader", {"doc_ref": "notes.txt"}
    ).allowed is True

    verdict = sandbox.validate_arguments(
        "custom_reader", {"doc_ref": str(outside / "secret.txt")}
    )
    assert verdict.allowed is False
    assert verdict.argument == "doc_ref"


def test_blocks_symlink_or_junction_escape_out_of_workspace(
    sandbox_dirs: tuple[Path, Path],
) -> None:
    workspace, outside = sandbox_dirs
    sandbox = _make_sandbox(workspace)

    link_path = workspace / "escaped_link"
    created = False
    try:
        link_path.symlink_to(outside, target_is_directory=True)
        created = True
    except OSError:
        if os.name == "nt":
            # Windows directory junctions do not require elevated privileges
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(outside)],
                capture_output=True,
                check=False,
            )
            created = proc.returncode == 0

    if not created:
        pytest.skip("OS environment does not permit creating symlinks or junctions.")

    verdict = sandbox.validate_arguments(
        "read_file", {"path": "escaped_link/secret.txt"}
    )
    assert verdict.allowed is False
    assert verdict.rule_id == "outside_allowed_roots"


@pytest.mark.parametrize(
    "generic_escape",
    [
        "/./etc/passwd",
        "///etc//./passwd",
        "/ETC/passwd",
        "/srv/app/.env",
        "/run/secrets/kubernetes.io/serviceaccount/token",
        "--input=/./etc/shadow",
        "open(/SRV/keys/master.key)",
    ],
)
def test_universal_generic_string_scanning_normalizes_and_blocks_system_paths(
    sandbox_dirs: tuple[Path, Path],
    generic_escape: str,
) -> None:
    workspace, _ = sandbox_dirs
    sandbox = _make_sandbox(workspace)

    verdict = sandbox.validate_arguments(
        "custom_tool", {"arbitrary_non_path_key": generic_escape}
    )
    assert verdict.allowed is False, f"Generic string escaped sandbox: {generic_escape!r}"
    assert verdict.error_code == ERR_POLICY_VIOLATION
    assert verdict.rule_id == "outside_allowed_roots"
