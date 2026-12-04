"""Integration tests for `mcp-gate lock` and `mcp-gate lock --check`."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

from mcp_gate.cli import run_cli
from mcp_gate.integrity.lockfile import load_lockfile


def test_lock_cli_paginated_discovery_and_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock_path = tmp_path / "mcp-gate.lock.json"
    out_buf = io.StringIO()
    err_buf = io.StringIO()

    rc = run_cli(
        [
            "lock",
            "--output",
            str(lock_path),
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--paginate",
        ],
        stdout_text=out_buf,
        stderr_text=err_buf,
    )
    assert rc == 0, err_buf.getvalue()
    assert lock_path.exists()

    lock = load_lockfile(lock_path)
    assert set(lock.tools.keys()) == {
        "read_file",
        "large_payload",
        "leak_secret",
        "exec_danger",
    }

    # --check against identical server must succeed (rc == 0)
    check_out = io.StringIO()
    check_err = io.StringIO()
    rc_ok = run_cli(
        [
            "lock",
            "--check",
            "--output",
            str(lock_path),
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--paginate",
        ],
        stdout_text=check_out,
        stderr_text=check_err,
    )
    assert rc_ok == 0, check_err.getvalue()

    # --check against mutated server (same command, drifted runtime schema) fails closed (rc == 1)
    monkeypatch.setenv("MOCK_MCP_MUTATE_DESCRIPTION", "1")
    mut_out = io.StringIO()
    mut_err = io.StringIO()
    rc_mut = run_cli(
        [
            "lock",
            "--check",
            "--output",
            str(lock_path),
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--paginate",
        ],
        stdout_text=mut_out,
        stderr_text=mut_err,
    )
    assert rc_mut == 1
    assert "lockfile_hash_mismatch" in mut_err.getvalue()


def test_lock_cli_rejects_poisoned_server_unless_allow_suspicious(
    tmp_path: Path,
) -> None:
    lock_path = tmp_path / "poisoned.lock.json"
    out_buf = io.StringIO()
    err_buf = io.StringIO()

    rc_fail = run_cli(
        [
            "lock",
            "--output",
            str(lock_path),
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--poison",
        ],
        stdout_text=out_buf,
        stderr_text=err_buf,
    )
    assert rc_fail == 1
    assert not lock_path.exists()
    assert "SUSPICIOUS" in err_buf.getvalue()

    # Override with --allow-suspicious writes the lockfile while emitting stderr warnings
    allow_out = io.StringIO()
    allow_err = io.StringIO()
    rc_allow = run_cli(
        [
            "lock",
            "--output",
            str(lock_path),
            "--allow-suspicious",
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--poison",
        ],
        stdout_text=allow_out,
        stderr_text=allow_err,
    )
    assert rc_allow == 0
    assert lock_path.exists()
    assert "SUSPICIOUS" in allow_err.getvalue()
