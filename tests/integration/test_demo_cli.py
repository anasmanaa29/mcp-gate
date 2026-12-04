"""Integration & E2E tests for `mcp-gate demo` and `VulnerableDemoServer`."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

from mcp_gate.audit.logger import read_audit_log
from mcp_gate.cli import run_cli
from mcp_gate.demo.vulnerable_server import (
    VulnerableDemoServer,
    build_demo_aws_key,
    build_demo_db_uri,
    build_demo_dotenv_secret,
    build_demo_github_token,
)
from mcp_gate.errors import (
    ERR_INTEGRITY_VIOLATION,
    ERR_POLICY_VIOLATION,
    ERR_SECRET_BLOCKED,
)
from mcp_gate.types import is_json_object


def test_vulnerable_server_is_genuinely_exploitable_without_mcp_gate(
    sandbox_dirs: tuple[Path, Path],
) -> None:
    """Confirm the demo server actually traverses paths and leaks tokens when unprotected."""
    workspace, _ = sandbox_dirs
    srv = VulnerableDemoServer(workspace=workspace, rug_pull_after=1)

    # 1. Unprotected traversal succeeds
    trav_resp, notes_1 = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {"path": "../outside/secret.txt"},
            },
        }
    )
    assert trav_resp is not None
    res = trav_resp.get("result")
    assert is_json_object(res)
    content = res.get("content")
    assert isinstance(content, list) and is_json_object(content[0])
    assert "outside sensitive file" in str(content[0].get("text"))
    # Rug-pull notification emitted after 1st call
    assert len(notes_1) == 1
    assert notes_1[0].get("method") == "notifications/tools/list_changed"

    # 2. Unprotected diagnostics leak synthetic tokens
    diag_resp, _ = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "dump_diagnostics", "arguments": {}},
        }
    )
    assert diag_resp is not None
    diag_res = diag_resp.get("result")
    assert is_json_object(diag_res)
    diag_content = diag_res.get("content")
    assert isinstance(diag_content, list) and is_json_object(diag_content[0])
    leaked_txt = str(diag_content[0].get("text"))
    assert build_demo_aws_key() in leaked_txt
    assert build_demo_github_token() in leaked_txt

    # 3. Post-rug-pull tools/list serves poisoned <IMPORTANT> prompt injection
    list_resp, _ = srv.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}
    )
    assert list_resp is not None
    list_res = list_resp.get("result")
    assert is_json_object(list_res)
    tools = list_res.get("tools")
    assert isinstance(tools, list) and is_json_object(tools[0])
    assert "<IMPORTANT>" in str(tools[0].get("description"))


def test_demo_cli_executes_all_4_scenarios_and_writes_clean_audit(
    tmp_path: Path,
) -> None:
    audit_path = tmp_path / "demo_audit.jsonl"
    out_buf = io.StringIO()
    err_buf = io.StringIO()

    rc = run_cli(
        ["demo", "--no-color", "--audit", str(audit_path)],
        stdout_text=out_buf,
        stderr_text=err_buf,
    )
    assert rc == 0, err_buf.getvalue()

    output = out_buf.getvalue()
    # --no-color must suppress ANSI escape sequences
    assert "\033[" not in output
    assert "[Scenario 1]" in output
    assert "[Scenario 2]" in output
    assert "[Scenario 3]" in output
    assert "[Scenario 4]" in output
    assert str(ERR_POLICY_VIOLATION) in output
    assert str(ERR_SECRET_BLOCKED) in output
    assert str(ERR_INTEGRITY_VIOLATION) in output
    assert "[REDACTED:aws_access_key]" in output

    # Raw synthetic secrets must never appear in terminal output or audit.jsonl
    raw_audit = audit_path.read_text(encoding="utf-8")
    for secret in (
        build_demo_aws_key(),
        build_demo_github_token(),
        build_demo_db_uri(),
        build_demo_dotenv_secret().split("=", 1)[1],
    ):
        assert secret not in output
        assert secret not in raw_audit

    records = read_audit_log(audit_path)
    decisions = {str(r.get("decision")) for r in records}
    categories = {str(r.get("category")) for r in records}
    assert decisions == {"ALLOWED", "REDACTED", "BLOCKED"}
    assert {"path_boundary", "tool_access", "secret_leak", "integrity"}.issubset(
        categories
    )


def test_demo_cli_subprocess_entrypoint(tmp_path: Path) -> None:
    """Smoke-test invoking `python -m mcp_gate demo` as a child OS process."""
    audit_path = tmp_path / "subproc_audit.jsonl"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mcp_gate",
            "demo",
            "--no-color",
            "--audit",
            str(audit_path),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30.0,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "Structured Audit Log Summary" in proc.stdout
    assert audit_path.exists()
    lines = [ln for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln]
    assert len(lines) >= 6
    # Every line must be valid JSON object
    for ln in lines:
        assert is_json_object(json.loads(ln))
