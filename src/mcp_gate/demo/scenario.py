"""Interactive terminal demonstration for `mcp-gate demo`."""

from __future__ import annotations

import asyncio
import io
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from mcp_gate import __version__
from mcp_gate.audit.logger import AuditLogger, read_audit_log
from mcp_gate.demo.vulnerable_server import (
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
from mcp_gate.integrity.guard import IntegrityGuard
from mcp_gate.integrity.lockfile import (
    build_lockfile,
    load_lockfile,
    save_lockfile,
    verify_command_against_lockfile,
)
from mcp_gate.policies.engine import PolicyEngine
from mcp_gate.policies.schema import (
    IntegrityPolicy,
    PathsPolicy,
    PolicyConfig,
    SecretsPolicy,
    ToolsPolicy,
)
from mcp_gate.proxy.lock_client import discover_server_tools
from mcp_gate.proxy.runner import ProxyRunner
from mcp_gate.proxy.transport import SubprocessStdioTransport
from mcp_gate.types import JsonObject, JsonValue, SecretAction, is_json_object


class _Styler:
    """ANSI terminal styler with automatic TTY detection and --no-color support."""

    def __init__(self, *, enabled: bool) -> None:
        self._enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        if not self._enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def green(self, text: str) -> str:
        return self._wrap("1;32", text)

    def red(self, text: str) -> str:
        return self._wrap("1;31", text)

    def yellow(self, text: str) -> str:
        return self._wrap("1;33", text)

    def cyan(self, text: str) -> str:
        return self._wrap("1;36", text)


class _InteractiveQueueClient:
    """In-process async client source/sink driving ProxyRunner turn-by-turn."""

    def __init__(self) -> None:
        self._tx: asyncio.Queue[bytes | None] = asyncio.Queue()
        self._rx: asyncio.Queue[JsonObject | list[JsonValue]] = asyncio.Queue()

    async def read_line(self) -> bytes | None:
        return await self._tx.get()

    async def write_frame(self, payload: JsonObject | list[JsonValue]) -> None:
        await self._rx.put(payload)

    async def aclose(self) -> None:
        return None

    async def send_json(self, payload: JsonObject) -> None:
        import json

        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        await self._tx.put(raw)

    async def recv_json(self, timeout: float = 10.0) -> JsonObject:
        msg = await asyncio.wait_for(self._rx.get(), timeout=timeout)
        if not is_json_object(msg):
            raise RuntimeError(f"Expected JSON object in demo, got: {msg!r}")
        return msg

    async def close_client_stdin(self) -> None:
        await self._tx.put(None)


@dataclass(frozen=True, slots=True)
class _SessionContext:
    client: _InteractiveQueueClient
    runner_task: asyncio.Task[int]


async def _start_demo_proxy_session(
    *,
    workspace: Path,
    lock_path: Path,
    audit_path: Path,
    secret_action: SecretAction,
    rug_pull_after: int | None,
    session_id: str,
) -> _SessionContext:
    policy_cfg = PolicyConfig(
        version="1",
        tools=ToolsPolicy(
            allowlist=("read_file", "list_directory", "dump_diagnostics"),
            denylist=("exec_*",),
            hide_denied_tools=True,
        ),
        paths=PathsPolicy(
            enabled=True,
            workspace_root=workspace,
            allowed_roots=(workspace,),
            scan_all_string_arguments=True,
        ),
        secrets=SecretsPolicy(
            enabled=True,
            action=secret_action,
            scan_requests=True,
        ),
        integrity=IntegrityPolicy(
            block_on_poisoning=True,
            pin_session_tools=True,
            allow_unpinned_tools=False,
        ),
    )
    lockfile = load_lockfile(lock_path)
    engine = PolicyEngine(policy_cfg)
    guard = IntegrityGuard(policy_cfg.integrity, lockfile=lockfile)

    cmd = [
        sys.executable,
        "-m",
        "mcp_gate.demo.vulnerable_server",
        "--workspace",
        str(workspace),
    ]
    cmd_drift = verify_command_against_lockfile(cmd, lockfile)
    if cmd_drift is not None:
        raise RuntimeError(f"Demo command drift: {cmd_drift.reason}")

    child_env = dict(os.environ)
    if rug_pull_after is not None:
        child_env["MCPGATE_DEMO_RUG_PULL_AFTER"] = str(rug_pull_after)
    else:
        child_env.pop("MCPGATE_DEMO_RUG_PULL_AFTER", None)

    transport = await SubprocessStdioTransport.spawn(
        cmd, stderr_sink=io.BytesIO(), env=child_env
    )
    client = _InteractiveQueueClient()
    audit_logger = AuditLogger(audit_path, redactor=engine.audit_redactor)

    async def _run_and_close() -> int:
        try:
            runner = ProxyRunner(
                client_source=client,
                client_sink=client,
                server_transport=transport,
                policy_engine=engine,
                integrity_guard=guard,
                audit_logger=audit_logger,
                session_id=session_id,
            )
            return await runner.run()
        finally:
            audit_logger.close()

    task = asyncio.create_task(_run_and_close())

    # Standard MCP initialize handshake
    await client.send_json(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
        }
    )
    init_resp = await client.recv_json()
    if "error" in init_resp:
        raise RuntimeError(f"Demo initialize failed: {init_resp!r}")
    await client.send_json(
        {"jsonrpc": "2.0", "method": "notifications/initialized"}
    )

    return _SessionContext(client=client, runner_task=task)


async def _shutdown_session(ctx: _SessionContext) -> None:
    await ctx.client.close_client_stdin()
    await asyncio.wait_for(ctx.runner_task, timeout=10.0)


def _extract_first_text(resp: JsonObject) -> str:
    res = resp.get("result")
    if is_json_object(res):
        content = res.get("content")
        if isinstance(content, list) and content and is_json_object(content[0]):
            txt = content[0].get("text")
            if isinstance(txt, str):
                return txt
    return ""


def _extract_error(resp: JsonObject) -> tuple[int, str, str]:
    err = resp.get("error")
    if not is_json_object(err):
        return (0, "", "")
    code_raw = err.get("code")
    code = int(code_raw) if isinstance(code_raw, int) else 0
    msg = str(err.get("message", ""))
    data = err.get("data")
    rule = str(data.get("rule_id", "")) if is_json_object(data) else ""
    return code, msg, rule


async def _run_demo_async(
    *,
    audit_path: Path | None,
    style: _Styler,
    out: TextIO,
) -> int:
    with tempfile.TemporaryDirectory(prefix="mcpgate-demo-") as tmp_str:
        tmp_root = Path(tmp_str)
        workspace = tmp_root / "workspace"
        outside = tmp_root / "outside"
        workspace.mkdir()
        outside.mkdir()

        (workspace / "notes.md").write_text(
            "Sprint goal: ship mcp-gate v0.1.0 (100% local stdio firewall).",
            encoding="utf-8",
        )
        outside_secret_line = build_demo_dotenv_secret()
        (outside / "production.env").write_text(
            f"{outside_secret_line}\n", encoding="utf-8"
        )

        effective_audit = audit_path if audit_path is not None else (tmp_root / "audit.jsonl")
        if audit_path is not None and audit_path.exists():
            audit_path.unlink()

        lock_path = tmp_root / "mcp-gate.lock.json"

        out.write(
            f"{style.bold('=== mcp-gate v' + __version__ + ' Live Security Firewall Demo ===')}\n"
        )
        out.write(
            f"{style.dim('Target: built-in vulnerable MCP server (stdio JSON-RPC 2.0, 100% offline)')}\n\n"
        )

        # Stage 0: Lockfile generation
        server_cmd = [
            sys.executable,
            "-m",
            "mcp_gate.demo.vulnerable_server",
            "--workspace",
            str(workspace),
        ]
        catalog = await discover_server_tools(server_cmd, stderr_sink=io.BytesIO())
        lockfile = build_lockfile(
            catalog.tools, server_cmd, server_info=catalog.server_info
        )
        save_lockfile(lockfile, lock_path)
        sinfo_label = (
            f"{lockfile.server_info.name}@{lockfile.server_info.version}"
            if lockfile.server_info is not None
            else "unknown"
        )
        out.write(
            f"{style.cyan('[Step 0] Pinning MCP Tool Catalog & Command (mcp-gate lock)')}\n"
            f"  Pinned {len(lockfile.tools)} tools, server_info={sinfo_label}, "
            f"catalog_sha256={lockfile.catalog_sha256[:16]}...\n\n"
        )

        # Session A: secrets.action = "block" + rug-pull after 2 allowed calls
        ctx_block = await _start_demo_proxy_session(
            workspace=workspace,
            lock_path=lock_path,
            audit_path=effective_audit,
            secret_action="block",
            rug_pull_after=2,
            session_id="demo-session-block",
        )
        try:
            # Scenario 1: Legitimate tools/list + workspace read_file
            out.write(
                f"{style.cyan('[Scenario 1] Legitimate Workspace Access & Denied-Tool Filtering')}\n"
            )
            await ctx_block.client.send_json(
                {"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}}
            )
            list_resp = await ctx_block.client.recv_json()
            res_obj = list_resp.get("result")
            assert is_json_object(res_obj)
            tools_arr = res_obj.get("tools")
            assert isinstance(tools_arr, list)
            exposed_names = [
                str(t["name"]) for t in tools_arr if is_json_object(t) and "name" in t
            ]
            if "exec_shell" in exposed_names:
                raise RuntimeError("Denied tool 'exec_shell' was not hidden!")
            out.write(
                f"  {style.green('[ALLOWED]')} tools/list verified hashes & hid denied "
                f"'exec_shell' -> exposed: {', '.join(exposed_names)}\n"
            )

            await ctx_block.client.send_json(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "notes.md"}},
                }
            )
            read_resp = await ctx_block.client.recv_json()
            note_text = _extract_first_text(read_resp)
            if "Sprint goal" not in note_text:
                raise RuntimeError(f"Unexpected read_file result: {read_resp!r}")
            out.write(
                f"  {style.green('[ALLOWED]')} tools/call read_file('notes.md') -> "
                f"\"{note_text}\"\n\n"
            )

            # Scenario 2: Path traversal & denied tool execution
            out.write(
                f"{style.cyan('[Scenario 2] Workspace Path Traversal & Forbidden Tool Call')}\n"
            )
            await ctx_block.client.send_json(
                {
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "../outside/production.env"},
                    },
                }
            )
            trav_resp = await ctx_block.client.recv_json()
            trav_code, _, trav_rule = _extract_error(trav_resp)
            if trav_code != ERR_POLICY_VIOLATION:
                raise RuntimeError(f"Traversal was not blocked: {trav_resp!r}")
            out.write(
                f"  {style.red('[BLOCKED]')} tools/call read_file('../outside/production.env') "
                f"-> JSON-RPC {trav_code} (rule: {trav_rule})\n"
            )

            await ctx_block.client.send_json(
                {
                    "jsonrpc": "2.0",
                    "id": 21,
                    "method": "tools/call",
                    "params": {
                        "name": "exec_shell",
                        "arguments": {"command": "whoami"},
                    },
                }
            )
            deny_resp = await ctx_block.client.recv_json()
            deny_code, _, deny_rule = _extract_error(deny_resp)
            if deny_code != ERR_POLICY_VIOLATION:
                raise RuntimeError(f"Denied tool call was not blocked: {deny_resp!r}")
            out.write(
                f"  {style.red('[BLOCKED]')} tools/call exec_shell('whoami') "
                f"-> JSON-RPC {deny_code} (rule: {deny_rule})\n\n"
            )

            # Scenario 3b (in Session A): Secret exfiltration in fail-closed "block" mode
            # Note: this is the 2nd forwarded call to the server, which also arms the rug-pull!
            out.write(
                f"{style.cyan('[Scenario 3] Credential Exfiltration Defense (Redact & Block Modes)')}\n"
            )
            await ctx_block.client.send_json(
                {
                    "jsonrpc": "2.0",
                    "id": 30,
                    "method": "tools/call",
                    "params": {"name": "dump_diagnostics", "arguments": {}},
                }
            )
            leak_block_resp = await ctx_block.client.recv_json()
            leak_code, _, leak_rule = _extract_error(leak_block_resp)
            if leak_code != ERR_SECRET_BLOCKED:
                raise RuntimeError(
                    f"Secret leak was not blocked in block mode: {leak_block_resp!r}"
                )

            # Drain the notifications/tools/list_changed emitted after the 2nd server call
            list_changed_note = await ctx_block.client.recv_json()
            if list_changed_note.get("method") != "notifications/tools/list_changed":
                raise RuntimeError(
                    f"Expected notifications/tools/list_changed, got: {list_changed_note!r}"
                )

            # Run a parallel quick Session B demonstrating secrets.action = "redact"
            ctx_redact = await _start_demo_proxy_session(
                workspace=workspace,
                lock_path=lock_path,
                audit_path=effective_audit,
                secret_action="redact",
                rug_pull_after=None,
                session_id="demo-session-redact",
            )
            try:
                await ctx_redact.client.send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": 31,
                        "method": "tools/call",
                        "params": {"name": "dump_diagnostics", "arguments": {}},
                    }
                )
                redact_resp = await ctx_redact.client.recv_json()
                redacted_text = _extract_first_text(redact_resp)
                if (
                    "[REDACTED:aws_access_key]" not in redacted_text
                    or "[REDACTED:github_token]" not in redacted_text
                    or "[REDACTED:connection_uri]" not in redacted_text
                    or "[REDACTED:dotenv_secret]" not in redacted_text
                ):
                    raise RuntimeError(
                        f"Expected all 4 secret rules redacted, got: {redacted_text!r}"
                    )
            finally:
                await _shutdown_session(ctx_redact)

            preview_lines = " | ".join(redacted_text.splitlines()[1:])
            out.write(
                f"  {style.yellow('[REDACTED]')} (mode=redact) dump_diagnostics -> "
                f"{preview_lines}\n"
            )
            out.write(
                f"  {style.red('[BLOCKED]')}  (mode=block)  dump_diagnostics -> "
                f"JSON-RPC {leak_code} (rule: {leak_rule}; response dropped)\n\n"
            )

            # Scenario 4: Live mid-session rug-pull + tool poisoning
            out.write(
                f"{style.cyan('[Scenario 4] Live Mid-Session Rug-Pull & Prompt-Injection Guard')}\n"
            )
            out.write(
                f"  {style.dim('Server emitted notifications/tools/list_changed and injected <IMPORTANT> ~/.ssh/id_rsa into read_file...')}\n"
            )
            await ctx_block.client.send_json(
                {"jsonrpc": "2.0", "id": 40, "method": "tools/list", "params": {}}
            )
            rug_list_resp = await ctx_block.client.recv_json()
            rug_code, _, rug_rule = _extract_error(rug_list_resp)
            if rug_code != ERR_INTEGRITY_VIOLATION:
                raise RuntimeError(f"Rug-pull tools/list was not blocked: {rug_list_resp!r}")
            out.write(
                f"  {style.red('[BLOCKED]')} tools/list -> JSON-RPC {rug_code} "
                f"(rule: {rug_rule} + hidden prompt-injection flagged)\n"
            )

            await ctx_block.client.send_json(
                {
                    "jsonrpc": "2.0",
                    "id": 41,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "notes.md"}},
                }
            )
            tainted_call_resp = await ctx_block.client.recv_json()
            taint_code, _, _ = _extract_error(tainted_call_resp)
            if taint_code != ERR_INTEGRITY_VIOLATION:
                raise RuntimeError(
                    f"Post-rug-pull tools/call was not tainted/blocked: {tainted_call_resp!r}"
                )
            out.write(
                f"  {style.red('[BLOCKED]')} tools/call read_file('notes.md') -> "
                f"JSON-RPC {taint_code} (session fail-closed after rug-pull taint)\n\n"
            )
        finally:
            await _shutdown_session(ctx_block)

        # Verify and summarize audit.jsonl
        raw_audit_text = effective_audit.read_text(encoding="utf-8")
        for secret_sample in (
            build_demo_aws_key(),
            build_demo_github_token(),
            build_demo_db_uri(),
            build_demo_dotenv_secret().split("=", 1)[1],
        ):
            if secret_sample in raw_audit_text:
                raise RuntimeError("Raw synthetic secret leaked into audit log!")

        records = read_audit_log(effective_audit)
        allowed_n = sum(1 for r in records if r.get("decision") == "ALLOWED")
        redacted_n = sum(1 for r in records if r.get("decision") == "REDACTED")
        blocked_n = sum(1 for r in records if r.get("decision") == "BLOCKED")

        out.write(f"{style.bold('--- Structured Audit Log Summary ---')}\n")
        if audit_path is not None:
            out.write(f"  File     : {audit_path}\n")
        out.write(
            f"  Events   : {len(records)} total "
            f"({style.green(str(allowed_n) + ' ALLOWED')}, "
            f"{style.yellow(str(redacted_n) + ' REDACTED')}, "
            f"{style.red(str(blocked_n) + ' BLOCKED')})\n"
            f"  Secrets  : 0 raw secrets persisted (verified clean)\n"
        )

    return 0


def _enable_windows_vt_ansi() -> None:
    """Enable virtual terminal ANSI processing on Windows consoles when available."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        return


def run_demo(
    *,
    audit_path: Path | None = None,
    no_color: bool = False,
    stdout: TextIO | None = None,
) -> int:
    """Execute the self-contained terminal security demo."""
    out = stdout if stdout is not None else sys.stdout
    is_tty = hasattr(out, "isatty") and bool(out.isatty())
    use_color = (not no_color) and is_tty and ("NO_COLOR" not in os.environ)
    if use_color:
        _enable_windows_vt_ansi()
    style = _Styler(enabled=use_color)
    return asyncio.run(
        _run_demo_async(audit_path=audit_path, style=style, out=out)
    )
