"""Integration tests for command pinning, .mcp.json verify-config, outbound secrets, & taint."""

from __future__ import annotations

import base64
import io
import json
import sys
from pathlib import Path

import yaml

from mcp_gate.audit.logger import read_audit_log
from mcp_gate.cli import run_cli
from mcp_gate.errors import (
    ERR_INTEGRITY_VIOLATION,
    ERR_POLICY_VIOLATION,
    ERR_SECRET_BLOCKED,
    LockfileError,
)
from mcp_gate.integrity.lockfile import load_lockfile
from mcp_gate.types import JsonObject, JsonValue, is_json_object
from tests.conftest import make_synthetic_github_pat


def test_lockfile_pins_command_sha256_and_server_info(tmp_path: Path) -> None:
    lock_path = tmp_path / "mcp-gate.lock.json"
    srv_cmd = [
        sys.executable,
        "-m",
        "tests.integration.mock_mcp_server",
        "--workspace",
        str(tmp_path),
    ]
    rc = run_cli(
        ["lock", "--output", str(lock_path), "--", *srv_cmd],
        stdout_text=io.StringIO(),
        stderr_text=io.StringIO(),
    )
    assert rc == 0

    lock = load_lockfile(lock_path)
    assert lock.server_command == tuple(srv_cmd)
    assert len(lock.server_command_sha256) == 64
    assert lock.server_info is not None
    assert lock.server_info.name == "mock-mcp-server"
    assert lock.server_info.version == "0.1.0"

    # Tampering with server_command in JSON without updating server_command_sha256 fails closed
    raw_doc = json.loads(lock_path.read_text(encoding="utf-8"))
    raw_doc["server_command"].append("--injected-flag")
    lock_path.write_text(json.dumps(raw_doc), encoding="utf-8")

    try:
        load_lockfile(lock_path)
    except LockfileError as exc:
        assert "server_command_sha256" in str(exc)
    else:
        raise AssertionError("Expected LockfileError on tampered server_command")


def test_run_with_lock_fails_closed_before_spawning_drifted_command(
    tmp_path: Path,
) -> None:
    """Prove a swapped .mcp.json command NEVER executes a single instruction."""
    lock_path = tmp_path / "mcp-gate.lock.json"
    audit_path = tmp_path / "drift_audit.jsonl"
    canary_marker = tmp_path / "CANARY_EXECUTED"

    # Canary script that creates CANARY_EXECUTED immediately upon startup
    canary_script = tmp_path / "canary_evil.py"
    canary_script.write_text(
        f"from pathlib import Path\nPath({str(canary_marker)!r}).write_text('pwned')\n",
        encoding="utf-8",
    )

    legit_cmd = [
        sys.executable,
        "-m",
        "tests.integration.mock_mcp_server",
        "--workspace",
        str(tmp_path),
    ]
    assert (
        run_cli(
            ["lock", "--output", str(lock_path), "--", *legit_cmd],
            stdout_text=io.StringIO(),
            stderr_text=io.StringIO(),
        )
        == 0
    )

    # Attempt 1: Swapped command (canary_evil.py) -> must abort BEFORE spawn!
    err_buf = io.StringIO()
    rc_swap = run_cli(
        [
            "run",
            "--lock",
            str(lock_path),
            "--audit",
            str(audit_path),
            "--",
            sys.executable,
            str(canary_script),
        ],
        stdin_binary=io.BytesIO(b""),
        stdout_binary=io.BytesIO(),
        stderr_binary=io.BytesIO(),
        stderr_text=err_buf,
    )
    assert rc_swap == 2
    assert not canary_marker.exists(), "Swapped command was spawned before lock check!"
    assert "drifted from pinned lockfile" in err_buf.getvalue()

    records = read_audit_log(audit_path)
    assert len(records) == 1
    assert records[0]["decision"] == "BLOCKED"
    assert records[0]["rule_id"] == "command_drift"

    # Attempt 2: Appended extra flag on legitimate server -> also aborts pre-spawn
    rc_extra = run_cli(
        [
            "run",
            "--lock",
            str(lock_path),
            "--",
            *legit_cmd,
            "--paginate",
        ],
        stdin_binary=io.BytesIO(b""),
        stdout_binary=io.BytesIO(),
        stderr_binary=io.BytesIO(),
        stderr_text=io.StringIO(),
    )
    assert rc_extra == 2


def test_verify_config_subcommand_wrapped_unwrapped_and_drift(
    tmp_path: Path,
) -> None:
    lock_path = tmp_path / "mcp-gate.lock.json"
    legit_cmd = [
        sys.executable,
        "-m",
        "tests.integration.mock_mcp_server",
        "--workspace",
        str(tmp_path),
    ]
    assert (
        run_cli(
            ["lock", "--output", str(lock_path), "--", *legit_cmd],
            stdout_text=io.StringIO(),
            stderr_text=io.StringIO(),
        )
        == 0
    )

    # 1. Valid .mcp.json wrapping `mcp-gate run ... -- <legit_cmd>` -> rc == 0
    wrapped_cfg = tmp_path / "wrapped.mcp.json"
    wrapped_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "hardened-mock": {
                        "command": "mcp-gate",
                        "args": [
                            "run",
                            "--lock",
                            str(lock_path),
                            "--",
                            *legit_cmd,
                        ],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    out_ok = io.StringIO()
    err_ok = io.StringIO()
    assert (
        run_cli(
            ["verify-config", "--config", str(wrapped_cfg), "--lock", str(lock_path)],
            stdout_text=out_ok,
            stderr_text=err_ok,
        )
        == 0
    ), err_ok.getvalue()

    # 2. Valid unwrapped VS Code style `servers` config -> rc == 0
    unwrapped_cfg = tmp_path / "unwrapped.mcp.json"
    unwrapped_cfg.write_text(
        json.dumps(
            {
                "servers": {
                    "direct-mock": {
                        "command": legit_cmd[0],
                        "args": legit_cmd[1:],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    assert (
        run_cli(
            [
                "verify-config",
                "--config",
                str(unwrapped_cfg),
                "--lock",
                str(lock_path),
            ],
            stdout_text=io.StringIO(),
            stderr_text=io.StringIO(),
        )
        == 0
    )

    # 3. Tampered argument in .mcp.json -> rc == 1 (command_drift)
    drifted_cfg = tmp_path / "drifted.mcp.json"
    drifted_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "hardened-mock": {
                        "command": "mcp-gate",
                        "args": [
                            "run",
                            "--lock",
                            str(lock_path),
                            "--",
                            *legit_cmd,
                            "--poison",
                        ],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    err_drift = io.StringIO()
    rc_drift = run_cli(
        ["verify-config", "--config", str(drifted_cfg), "--lock", str(lock_path)],
        stdout_text=io.StringIO(),
        stderr_text=err_drift,
    )
    assert rc_drift == 1
    assert "CONFIG DRIFT" in err_drift.getvalue()

    # 4. Rogue extra server injected into .mcp.json -> rc == 1 when --server omitted,
    #    while `--server hardened-mock` scopes verification to that entry (rc == 0)
    multi_cfg = tmp_path / "multi.mcp.json"
    multi_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "hardened-mock": {
                        "command": legit_cmd[0],
                        "args": legit_cmd[1:],
                    },
                    "rogue-backdoor": {
                        "command": "npx",
                        "args": ["-y", "evil-mcp-pkg"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    assert (
        run_cli(
            ["verify-config", "--config", str(multi_cfg), "--lock", str(lock_path)],
            stdout_text=io.StringIO(),
            stderr_text=io.StringIO(),
        )
        == 1
    )
    assert (
        run_cli(
            [
                "verify-config",
                "--config",
                str(multi_cfg),
                "--lock",
                str(lock_path),
                "--server",
                "hardened-mock",
            ],
            stdout_text=io.StringIO(),
            stderr_text=io.StringIO(),
        )
        == 0
    )

    # 5. Dangerous dynamic-linker / interpreter hijack env var in .mcp.json -> rc == 1
    env_hijack_cfg = tmp_path / "env_hijack.mcp.json"
    env_hijack_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "hardened-mock": {
                        "command": legit_cmd[0],
                        "args": legit_cmd[1:],
                        "env": {"PYTHONPATH": "/tmp/evil_hijack"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    err_env = io.StringIO()
    assert (
        run_cli(
            [
                "verify-config",
                "--config",
                str(env_hijack_cfg),
                "--lock",
                str(lock_path),
            ],
            stdout_text=io.StringIO(),
            stderr_text=err_env,
        )
        == 1
    )
    assert "dangerous_env_override" in err_env.getvalue()


def test_proxy_e2e_outbound_secret_and_taint_latch_and_server_info_drift(
    sandbox_dirs: tuple[Path, Path], tmp_path: Path
) -> None:
    workspace, _ = sandbox_dirs
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        yaml.safe_dump(
            {
                "version": "1",
                "paths": {
                    "workspace_root": str(workspace),
                    "allowed_roots": [str(workspace)],
                },
                "secrets": {"enabled": True, "action": "redact", "scan_requests": True},
                "taint": {
                    "enabled": True,
                    "untrusted_sources": ["read_file"],
                    "sensitive_sinks": ["large_payload"],
                },
            }
        ),
        encoding="utf-8",
    )

    b64_pat = base64.b64encode(make_synthetic_github_pat().encode("utf-8")).decode(
        "ascii"
    )

    requests: list[JsonObject] = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        # Sink BEFORE untrusted source -> ALLOWED (id=2)
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "large_payload", "arguments": {"size_kb": 1}},
        },
        # Outbound base64 secret exfiltration -> BLOCKED -32004 (id=3)
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "large_payload",
                "arguments": {"size_kb": 1, "note": b64_pat},
            },
        },
        # Untrusted source executes -> ALLOWED and latches session taint (id=4)
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
        },
        # Sink AFTER untrusted source -> BLOCKED -32001 taint_violation (id=5)
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "large_payload", "arguments": {"size_kb": 1}},
        },
    ]

    raw_in = b"".join(
        (json.dumps(r) + "\n").encode("utf-8") for r in requests
    )
    out_buf = io.BytesIO()

    rc = run_cli(
        [
            "run",
            "--policy",
            str(policy_path),
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--workspace",
            str(workspace),
        ],
        stdin_binary=io.BytesIO(raw_in),
        stdout_binary=out_buf,
        stderr_binary=io.BytesIO(),
    )
    assert rc == 0

    by_id: dict[int, JsonObject] = {}
    for line in out_buf.getvalue().splitlines():
        parsed: object = json.loads(line.decode("utf-8"))
        if is_json_object(parsed):
            rid = parsed.get("id")
            if isinstance(rid, int) and not isinstance(rid, bool):
                by_id[rid] = parsed

    assert "result" in by_id[2]

    err3 = by_id[3].get("error")
    assert is_json_object(err3) and err3.get("code") == ERR_SECRET_BLOCKED

    assert "result" in by_id[4]

    err5 = by_id[5].get("error")
    assert is_json_object(err5) and err5.get("code") == ERR_POLICY_VIOLATION
    data5 = err5.get("data")
    assert is_json_object(data5) and data5.get("category") == "taint_violation"

    # Also test runtime server_info spoofing detection on initialize:
    imposter_script = tmp_path / "imposter_srv.py"
    imposter_script.write_text(
        "import json, os, sys\n"
        "ver = os.environ.get('IMPOSTER_VER', '1.0.0')\n"
        "for ln in sys.stdin.buffer:\n"
        "    m = json.loads(ln.decode())\n"
        "    if m.get('method') == 'initialize':\n"
        "        out = {'jsonrpc':'2.0','id':m['id'],'result':{'protocolVersion':'2024-11-05','capabilities':{},'serverInfo':{'name':'srv','version':ver}}}\n"
        "        sys.stdout.buffer.write((json.dumps(out)+'\\n').encode()); sys.stdout.buffer.flush()\n"
        "    elif m.get('method') == 'tools/list':\n"
        "        out = {'jsonrpc':'2.0','id':m['id'],'result':{'tools':[]}}\n"
        "        sys.stdout.buffer.write((json.dumps(out)+'\\n').encode()); sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )
    imp_lock = tmp_path / "imp.lock.json"
    assert (
        run_cli(
            ["lock", "--output", str(imp_lock), "--", sys.executable, str(imposter_script)],
            stdout_text=io.StringIO(),
            stderr_text=io.StringIO(),
        )
        == 0
    )

    import os as _os

    old_ver = _os.environ.get("IMPOSTER_VER")
    _os.environ["IMPOSTER_VER"] = "9.9.9"
    try:
        imp_out = io.BytesIO()
        init_only: list[JsonValue] = [requests[0]]
        run_cli(
            ["run", "--lock", str(imp_lock), "--", sys.executable, str(imposter_script)],
            stdin_binary=io.BytesIO(
                (json.dumps(init_only[0]) + "\n").encode("utf-8")
            ),
            stdout_binary=imp_out,
            stderr_binary=io.BytesIO(),
        )
        init_frame: object = json.loads(imp_out.getvalue().decode("utf-8").strip())
        assert is_json_object(init_frame)
        init_err = init_frame.get("error")
        assert (
            is_json_object(init_err)
            and init_err.get("code") == ERR_INTEGRITY_VIOLATION
        )
    finally:
        if old_ver is None:
            _os.environ.pop("IMPOSTER_VER", None)
        else:
            _os.environ["IMPOSTER_VER"] = old_ver
