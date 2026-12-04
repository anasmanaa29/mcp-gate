"""End-to-end integration tests for `mcp-gate run` over real child processes & pipes."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml

from mcp_gate.audit.logger import read_audit_log
from mcp_gate.cli import run_cli
from mcp_gate.errors import (
    ERR_FRAME_TOO_LARGE,
    ERR_INTEGRITY_VIOLATION,
    ERR_INVALID_REQUEST,
    ERR_POLICY_VIOLATION,
    ERR_SECRET_BLOCKED,
)
from mcp_gate.types import JsonObject, JsonValue, is_json_object


def _write_policy(
    path: Path,
    workspace: Path,
    *,
    secret_action: str = "block",
) -> Path:
    policy_doc = {
        "version": "1",
        "tools": {
            "allowlist": ["read_file", "large_payload", "leak_secret"],
            "denylist": ["exec_*"],
            "hide_denied_tools": True,
        },
        "paths": {
            "enabled": True,
            "workspace_root": str(workspace),
            "allowed_roots": [str(workspace)],
        },
        "secrets": {
            "enabled": True,
            "action": secret_action,
        },
        "integrity": {
            "block_on_poisoning": True,
            "pin_session_tools": True,
            "allow_unpinned_tools": False,
        },
    }
    path.write_text(yaml.safe_dump(policy_doc), encoding="utf-8")
    return path


def _encode_frames(messages: list[JsonObject | list[JsonValue]]) -> bytes:
    chunks = [
        json.dumps(m, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
        for m in messages
    ]
    return b"".join(chunks)


def _decode_frames(raw_stdout: bytes) -> list[JsonObject | list[JsonValue]]:
    results: list[JsonObject | list[JsonValue]] = []
    for line in raw_stdout.splitlines():
        assert line.strip(), "mcp-gate emitted an empty blank line on stdout"
        parsed: object = json.loads(line.decode("utf-8"))
        assert isinstance(parsed, (dict, list))
        if isinstance(parsed, dict):
            assert is_json_object(parsed)
            results.append(parsed)
        else:
            results.append(parsed)
    return results


def _create_lockfile(lock_path: Path, workspace: Path, *, paginate: bool = True) -> None:
    cmd = [
        "lock",
        "--output",
        str(lock_path),
        "--",
        sys.executable,
        "-m",
        "tests.integration.mock_mcp_server",
        "--workspace",
        str(workspace),
    ]
    if paginate:
        cmd.append("--paginate")
    rc = run_cli(cmd, stdout_text=io.StringIO(), stderr_text=io.StringIO())
    assert rc == 0


def test_proxy_large_payload_over_64kb_and_tools_list_filtering(
    sandbox_dirs: tuple[Path, Path], tmp_path: Path
) -> None:
    workspace, _ = sandbox_dirs
    policy_path = _write_policy(tmp_path / "policy.yaml", workspace)
    lock_path = tmp_path / "mcp-gate.lock.json"
    audit_path = tmp_path / "audit.jsonl"
    _create_lockfile(lock_path, workspace, paginate=False)

    requests: list[JsonObject | list[JsonValue]] = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "large_payload", "arguments": {"size_kb": 192}},
        },
    ]

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mcp_gate",
            "run",
            "--policy",
            str(policy_path),
            "--lock",
            str(lock_path),
            "--audit",
            str(audit_path),
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--workspace",
            str(workspace),
        ],
        input=_encode_frames(requests),
        capture_output=True,
        timeout=20.0,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")

    responses = _decode_frames(proc.stdout)
    assert len(responses) == 3

    # Response 2: tools/list must hide `exec_danger` while keeping allowed tools
    list_resp = responses[1]
    assert isinstance(list_resp, dict)
    list_res = list_resp["result"]
    assert isinstance(list_res, dict)
    tools = list_res["tools"]
    assert isinstance(tools, list)
    names = [t["name"] for t in tools if isinstance(t, dict)]
    assert "exec_danger" not in names
    assert names == ["read_file", "large_payload", "leak_secret"]

    # Response 3: 192 KiB (>64 KiB) payload round-trips intact
    large_resp = responses[2]
    assert isinstance(large_resp, dict)
    large_res = large_resp["result"]
    assert isinstance(large_res, dict)
    content = large_res["content"]
    assert isinstance(content, list)
    first_item = content[0]
    assert isinstance(first_item, dict)
    text_val = first_item["text"]
    assert isinstance(text_val, str)
    assert len(text_val) == 192 * 1024


def test_proxy_preflight_paginated_probe_when_client_skips_tools_list(
    sandbox_dirs: tuple[Path, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, _ = sandbox_dirs
    policy_path = _write_policy(tmp_path / "policy.yaml", workspace)
    lock_path = tmp_path / "mcp-gate.lock.json"
    audit_path = tmp_path / "audit.jsonl"
    _create_lockfile(lock_path, workspace, paginate=True)

    # Client sends initialize -> tools/call directly WITHOUT calling tools/list!
    requests: list[JsonObject | list[JsonValue]] = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": "__mcpgate_preflight_1",
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
        },
    ]

    in_buf = io.BytesIO(_encode_frames(requests))
    out_buf = io.BytesIO()
    err_buf = io.BytesIO()

    rc = run_cli(
        [
            "run",
            "--policy",
            str(policy_path),
            "--lock",
            str(lock_path),
            "--audit",
            str(audit_path),
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--workspace",
            str(workspace),
            "--paginate",
        ],
        stdin_binary=in_buf,
        stdout_binary=out_buf,
        stderr_binary=err_buf,
    )
    assert rc == 0

    responses = _decode_frames(out_buf.getvalue())
    # Only 3 client responses: init (id=1), spoofed id error (id=None), read_file (id=2).
    # None of the 3 internal preflight responses may leak to client stdout!
    assert len(responses) == 3

    spoof_matches = [
        f for f in responses if isinstance(f, dict) and f.get("id") is None
    ]
    assert len(spoof_matches) == 1
    spoof_resp = spoof_matches[0]
    spoof_err = spoof_resp["error"]
    assert isinstance(spoof_err, dict)
    assert spoof_err["code"] == ERR_INVALID_REQUEST

    call_matches = [
        f for f in responses if isinstance(f, dict) and f.get("id") == 2
    ]
    assert len(call_matches) == 1
    call_resp = call_matches[0]
    assert "result" in call_resp

    # Audit log must show all 3 paginated internal pre-flight probes
    audit_entries = read_audit_log(audit_path)
    internal_probes = [
        e for e in audit_entries if e["direction"] == "internal" and e["method"] == "tools/list"
    ]
    assert [e["rpc_id"] for e in internal_probes] == [
        "__mcpgate_preflight_1",
        "__mcpgate_preflight_2",
        "__mcpgate_preflight_3",
    ]

    # Now test against a mutated server (same pinned command, drifted description)
    # when client skips tools/list -> preflight probe must catch drift and block id=2!
    monkeypatch.setenv("MOCK_MCP_MUTATE_DESCRIPTION", "1")
    mut_in = io.BytesIO(
        _encode_frames(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
                },
            ]
        )
    )
    mut_out = io.BytesIO()
    run_cli(
        [
            "run",
            "--policy",
            str(policy_path),
            "--lock",
            str(lock_path),
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--workspace",
            str(workspace),
            "--paginate",
        ],
        stdin_binary=mut_in,
        stdout_binary=mut_out,
        stderr_binary=io.BytesIO(),
    )
    mut_responses = _decode_frames(mut_out.getvalue())
    assert len(mut_responses) == 2
    blocked_call = mut_responses[1]
    assert isinstance(blocked_call, dict)
    err_obj = blocked_call["error"]
    assert isinstance(err_obj, dict)
    assert err_obj["code"] == ERR_INTEGRITY_VIOLATION


def test_proxy_jsonrpc_batch_mixed_allowed_and_blocked(
    sandbox_dirs: tuple[Path, Path], tmp_path: Path
) -> None:
    workspace, _ = sandbox_dirs
    policy_path = _write_policy(tmp_path / "policy.yaml", workspace)

    batch_request: list[JsonValue] = [
        {
            "jsonrpc": "2.0",
            "id": "b1",
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
        },
        {
            "jsonrpc": "2.0",
            "id": "b2",
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "../outside/secret.txt"}},
        },
        {
            "jsonrpc": "2.0",
            "id": "b3",
            "method": "tools/call",
            "params": {"name": "exec_danger", "arguments": {"cmd": "whoami"}},
        },
    ]

    in_buf = io.BytesIO(
        _encode_frames(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
                },
                [],
                batch_request,
            ]
        )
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
        stdin_binary=in_buf,
        stdout_binary=out_buf,
        stderr_binary=io.BytesIO(),
    )
    assert rc == 0

    responses = _decode_frames(out_buf.getvalue())
    assert len(responses) == 3

    # Empty batch -> single Invalid Request error (id=None)
    null_id_errors = [
        f for f in responses if isinstance(f, dict) and f.get("id") is None
    ]
    assert len(null_id_errors) == 1
    empty_err = null_id_errors[0]
    assert isinstance(empty_err["error"], dict)
    assert empty_err["error"]["code"] == ERR_INVALID_REQUEST

    # Mixed batch -> single JSON array preserving all 3 responses in order
    batch_lists = [f for f in responses if isinstance(f, list)]
    assert len(batch_lists) == 1
    batch_resp = batch_lists[0]
    assert len(batch_resp) == 3
    r1, r2, r3 = batch_resp
    assert isinstance(r1, dict) and r1["id"] == "b1" and "result" in r1
    assert isinstance(r2, dict) and r2["id"] == "b2"
    assert isinstance(r2["error"], dict) and r2["error"]["code"] == ERR_POLICY_VIOLATION
    assert isinstance(r3, dict) and r3["id"] == "b3"
    assert isinstance(r3["error"], dict) and r3["error"]["code"] == ERR_POLICY_VIOLATION


def test_proxy_secret_block_vs_redact_and_live_rug_pull(
    sandbox_dirs: tuple[Path, Path], tmp_path: Path
) -> None:
    workspace, _ = sandbox_dirs
    block_policy = _write_policy(
        tmp_path / "block.yaml", workspace, secret_action="block"
    )
    redact_policy = _write_policy(
        tmp_path / "redact.yaml", workspace, secret_action="redact"
    )
    audit_path = tmp_path / "rugpull_audit.jsonl"

    # 1. Interactive session over real subprocess stdio pipes:
    #    secret blocking (-32004) + live rug-pull after first call
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "mcp_gate",
            "run",
            "--policy",
            str(block_policy),
            "--audit",
            str(audit_path),
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--workspace",
            str(workspace),
            "--rug-pull-after-call",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None

    def _send(msg: JsonObject) -> None:
        assert proc.stdin is not None
        proc.stdin.write(_encode_frames([msg]))
        proc.stdin.flush()

    def _recv() -> JsonObject:
        assert proc.stdout is not None
        raw = proc.stdout.readline()
        assert raw, "Unexpected EOF from mcp-gate stdout"
        parsed: object = json.loads(raw.decode("utf-8"))
        assert is_json_object(parsed)
        return parsed

    try:
        _send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
            }
        )
        assert _recv()["id"] == 1

        _send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert _recv()["id"] == 2

        _send(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "leak_secret", "arguments": {}},
            }
        )
        resp_3 = _recv()
        assert resp_3["id"] == 3
        err_3 = resp_3["error"]
        assert isinstance(err_3, dict)
        assert err_3["code"] == ERR_SECRET_BLOCKED

        # Server emits notifications/tools/list_changed right after handling id=3
        note = _recv()
        assert note.get("method") == "notifications/tools/list_changed"

        # Client now calls read_file without re-listing -> preflight probe catches
        # the mid-session rug-pull & poisoning and blocks id=4 with -32002!
        _send(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
            }
        )
        resp_4 = _recv()
        assert resp_4["id"] == 4
        err_4 = resp_4["error"]
        assert isinstance(err_4, dict)
        assert err_4["code"] == ERR_INTEGRITY_VIOLATION
    finally:
        proc.stdin.close()
        proc.wait(timeout=10.0)
        proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()

    # 2. Secret redaction mode + frame size limit enforcement
    in_redact = io.BytesIO(
        _encode_frames(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "leak_secret", "arguments": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "x" * 2048}},
                },
            ]
        )
    )
    out_redact = io.BytesIO()
    run_cli(
        [
            "run",
            "--policy",
            str(redact_policy),
            "--max-frame-bytes",
            "1024",
            "--",
            sys.executable,
            "-m",
            "tests.integration.mock_mcp_server",
            "--workspace",
            str(workspace),
        ],
        stdin_binary=in_redact,
        stdout_binary=out_redact,
        stderr_binary=io.BytesIO(),
    )
    r_frames = _decode_frames(out_redact.getvalue())
    assert len(r_frames) == 3

    redacted_matches = [
        f for f in r_frames if isinstance(f, dict) and f.get("id") == 2
    ]
    assert len(redacted_matches) == 1
    redacted_resp = redacted_matches[0]
    res_obj = redacted_resp["result"]
    assert isinstance(res_obj, dict)
    content_list = res_obj["content"]
    assert isinstance(content_list, list)
    first_c = content_list[0]
    assert isinstance(first_c, dict)
    txt = str(first_c["text"])
    assert "[REDACTED:aws_access_key]" in txt
    assert "[REDACTED:github_token]" in txt
    assert "[REDACTED:dotenv_secret]" in txt

    oversized_matches = [
        f for f in r_frames if isinstance(f, dict) and f.get("id") is None
    ]
    assert len(oversized_matches) == 1
    oversized_resp = oversized_matches[0]
    over_err = oversized_resp["error"]
    assert isinstance(over_err, dict)
    assert over_err["code"] == ERR_FRAME_TOO_LARGE


def test_clean_teardown_when_child_hangs_on_eof(
    sandbox_dirs: tuple[Path, Path], tmp_path: Path
) -> None:
    workspace, _ = sandbox_dirs
    policy_path = _write_policy(tmp_path / "policy.yaml", workspace)

    in_buf = io.BytesIO(
        _encode_frames(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
                }
            ]
        )
    )
    out_buf = io.BytesIO()

    t0 = time.monotonic()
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
            "--hang-on-eof",
        ],
        stdin_binary=in_buf,
        stdout_binary=out_buf,
        stderr_binary=io.BytesIO(),
    )
    elapsed = time.monotonic() - t0
    # Server sleeps 30s on EOF; deterministic aclose() must terminate it well under 10s
    assert elapsed < 12.0
    assert isinstance(rc, int)
    responses = _decode_frames(out_buf.getvalue())
    assert len(responses) == 1
