"""Command-line interface for mcp-gate."""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO, TextIO

from mcp_gate import __version__
from mcp_gate.audit.logger import AuditEvent, AuditLogger, utc_now_iso
from mcp_gate.demo.scenario import run_demo
from mcp_gate.errors import LockfileError, McpGateError
from mcp_gate.integrity.guard import IntegrityGuard
from mcp_gate.integrity.lockfile import (
    Lockfile,
    build_lockfile,
    load_lockfile,
    save_lockfile,
    verify_command_against_lockfile,
    verify_instructions_against_lockfile,
    verify_server_info_against_lockfile,
    verify_tools_against_lockfile,
)
from mcp_gate.integrity.mcp_config import verify_mcp_config_file
from mcp_gate.policies.engine import PolicyEngine
from mcp_gate.policies.schema import default_policy, load_policy
from mcp_gate.proxy.lock_client import (
    DEFAULT_LOCK_TIMEOUT_SECONDS,
    discover_server_tools,
)
from mcp_gate.proxy.runner import ProxyRunner
from mcp_gate.proxy.transport import (
    DEFAULT_MAX_FRAME_BYTES,
    SubprocessStdioTransport,
    ThreadedBinaryLineSink,
    ThreadedBinaryLineSource,
)
from mcp_gate.types import IntegrityFinding


def _normalize_server_command(raw_cmd: Sequence[str]) -> list[str]:
    cmd = list(raw_cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    return cmd


def build_parser() -> argparse.ArgumentParser:
    """Construct the root ArgumentParser for mcp-gate."""
    parser = argparse.ArgumentParser(
        prog="mcp-gate",
        description="Lightweight, 100% local runtime security proxy & firewall for MCP servers.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"mcp-gate {__version__}",
    )

    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    # mcp-gate run
    run_parser = subparsers.add_parser(
        "run",
        help="Run transparent stdio JSON-RPC 2.0 security proxy around an MCP server.",
    )
    run_parser.add_argument(
        "--policy",
        "-p",
        type=Path,
        default=None,
        help="Path to declarative policy.yaml (defaults to fail-closed built-in policy).",
    )
    run_parser.add_argument(
        "--lock",
        "-l",
        type=Path,
        default=None,
        help="Path to mcp-gate.lock.json for SHA-256 command & tool pinning.",
    )
    run_parser.add_argument(
        "--audit",
        "-a",
        type=Path,
        default=None,
        help="Path to append structured JSONL security audit records.",
    )
    run_parser.add_argument(
        "--max-frame-bytes",
        type=int,
        default=DEFAULT_MAX_FRAME_BYTES,
        help=f"Maximum allowed UTF-8 bytes per JSON-RPC frame (default: {DEFAULT_MAX_FRAME_BYTES}).",
    )
    run_parser.add_argument(
        "server_command",
        nargs=argparse.REMAINDER,
        help="Server command and arguments (preceded by '--').",
    )

    # mcp-gate lock
    lock_parser = subparsers.add_parser(
        "lock",
        help="Discover MCP tools, scan for poisoning, and pin SHA-256 hashes in mcp-gate.lock.json.",
    )
    lock_parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=Path("mcp-gate.lock.json"),
        help="Lockfile path to write or verify (default: mcp-gate.lock.json).",
    )
    lock_parser.add_argument(
        "--check",
        action="store_true",
        help="Verify live MCP server command, identity, and tools against an existing lockfile.",
    )
    lock_parser.add_argument(
        "--allow-suspicious",
        action="store_true",
        help="Proceed even if tool-poisoning heuristics flag suspicious patterns.",
    )
    lock_parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_LOCK_TIMEOUT_SECONDS,
        help=f"Handshake and discovery timeout in seconds (default: {DEFAULT_LOCK_TIMEOUT_SECONDS}).",
    )
    lock_parser.add_argument(
        "server_command",
        nargs=argparse.REMAINDER,
        help="Server command and arguments (preceded by '--').",
    )

    # mcp-gate verify-config
    verify_cfg_parser = subparsers.add_parser(
        "verify-config",
        help="Verify server command/args in an .mcp.json file against a pinned lockfile.",
    )
    verify_cfg_parser.add_argument(
        "--config",
        "-c",
        type=Path,
        required=True,
        help="Path to MCP client configuration file (e.g., .mcp.json or claude_desktop_config.json).",
    )
    verify_cfg_parser.add_argument(
        "--lock",
        "-l",
        type=Path,
        required=True,
        help="Path to pinned mcp-gate.lock.json.",
    )
    verify_cfg_parser.add_argument(
        "--server",
        "-s",
        type=str,
        default=None,
        help="Optional specific server key inside mcpServers to verify (verifies all entries if omitted).",
    )

    # mcp-gate demo
    demo_parser = subparsers.add_parser(
        "demo",
        help="Spin up a built-in mock vulnerable MCP server and demonstrate live attack blocking.",
    )
    demo_parser.add_argument(
        "--audit",
        "-a",
        type=Path,
        default=None,
        help="Optional path to save the generated JSONL security audit trail.",
    )
    demo_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors even when attached to a TTY.",
    )

    return parser


async def _execute_lock_async(
    *,
    output_path: Path,
    check_only: bool,
    allow_suspicious: bool,
    timeout: float,
    server_cmd: Sequence[str],
    stdout: TextIO,
    stderr: TextIO,
    stderr_binary: BinaryIO | None = None,
) -> int:
    existing_lock: Lockfile | None = None
    if check_only:
        existing_lock = load_lockfile(output_path)
        cmd_drift = verify_command_against_lockfile(server_cmd, existing_lock)
        if cmd_drift is not None:
            stderr.write(
                f"[mcp-gate] INTEGRITY MISMATCH ({cmd_drift.rule_id}): "
                f"{cmd_drift.reason}\n"
            )
            return 1

    catalog = await discover_server_tools(
        server_cmd,
        timeout=timeout,
        stderr_sink=stderr_binary,
    )

    if catalog.poisoning_findings:
        for finding in catalog.poisoning_findings:
            stderr.write(
                f"[mcp-gate] SUSPICIOUS ({finding.rule_id}) in '{finding.tool_name}': "
                f"{finding.reason}\n"
            )
        if not allow_suspicious:
            stderr.write(
                "[mcp-gate] Aborting lock due to suspicious tool-poisoning findings "
                "(pass --allow-suspicious to override).\n"
            )
            return 1

    if check_only:
        assert existing_lock is not None
        mismatches: list[IntegrityFinding] = []
        info_drift = verify_server_info_against_lockfile(
            catalog.server_info, existing_lock
        )
        if info_drift is not None:
            mismatches.append(info_drift)
        instr_drift = verify_instructions_against_lockfile(
            catalog.instructions, existing_lock
        )
        if instr_drift is not None:
            mismatches.append(instr_drift)
        mismatches.extend(
            verify_tools_against_lockfile(
                catalog.tools,
                existing_lock,
                allow_unpinned_tools=False,
                check_missing_tools=True,
            )
        )
        if mismatches:
            for item in mismatches:
                stderr.write(
                    f"[mcp-gate] INTEGRITY MISMATCH ({item.rule_id}) on "
                    f"'{item.tool_name}': {item.reason}\n"
                )
            return 1
        stdout.write(
            f"[mcp-gate] Verified {len(catalog.tools)} tool(s) against '{output_path}' "
            f"(catalog sha256: {existing_lock.catalog_sha256[:16]}...).\n"
        )
        return 0

    lockfile = build_lockfile(
        catalog.tools,
        server_cmd,
        server_info=catalog.server_info,
        instructions=catalog.instructions,
    )
    save_lockfile(lockfile, output_path)
    stdout.write(
        f"[mcp-gate] Locked {len(lockfile.tools)} tool(s) to '{output_path}' "
        f"(catalog sha256: {lockfile.catalog_sha256[:16]}...).\n"
    )
    return 0


def _execute_verify_config(
    *,
    config_path: Path,
    lock_path: Path,
    server_name: str | None,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    lockfile = load_lockfile(lock_path)
    checked_names, findings = verify_mcp_config_file(
        config_path,
        lockfile,
        server_name=server_name,
    )
    if findings:
        for item in findings:
            stderr.write(
                f"[mcp-gate] CONFIG DRIFT ({item.rule_id}) in '{config_path}': "
                f"{item.reason}\n"
            )
        return 1

    stdout.write(
        f"[mcp-gate] Verified {len(checked_names)} server entry/entries "
        f"({', '.join(checked_names)}) in '{config_path}' against '{lock_path}' "
        f"(command sha256: {lockfile.server_command_sha256[:16]}...).\n"
    )
    return 0


async def _execute_run_async(
    *,
    policy_path: Path | None,
    lock_path: Path | None,
    audit_path: Path | None,
    max_frame_bytes: int,
    server_cmd: Sequence[str],
    stdin_binary: BinaryIO,
    stdout_binary: BinaryIO,
    stderr_binary: BinaryIO,
) -> int:
    if max_frame_bytes <= 0:
        raise McpGateError("--max-frame-bytes must be a positive integer.")

    policy_cfg = (
        load_policy(policy_path) if policy_path is not None else default_policy()
    )
    lockfile = load_lockfile(lock_path) if lock_path is not None else None

    policy_engine = PolicyEngine(policy_cfg)
    integrity_guard = IntegrityGuard(policy_cfg.integrity, lockfile=lockfile)

    with AuditLogger(
        audit_path, redactor=policy_engine.audit_redactor
    ) as audit_logger:
        # Fail closed BEFORE spawning the child subprocess if command/args drifted
        if lockfile is not None:
            cmd_drift = verify_command_against_lockfile(server_cmd, lockfile)
            if cmd_drift is not None:
                audit_logger.log(
                    AuditEvent(
                        timestamp=utc_now_iso(),
                        session_id="startup",
                        direction="internal",
                        rpc_id=None,
                        method="<startup>",
                        tool_name=None,
                        decision="BLOCKED",
                        category="integrity",
                        rule_id=cmd_drift.rule_id,
                        reason=cmd_drift.reason,
                        findings=(f"{cmd_drift.tool_name}:{cmd_drift.rule_id}",),
                    )
                )
                raise LockfileError(cmd_drift.reason)

        server_transport = await SubprocessStdioTransport.spawn(
            server_cmd,
            max_frame_bytes=max_frame_bytes,
            stderr_sink=stderr_binary,
        )
        loop = asyncio.get_running_loop()
        client_source = ThreadedBinaryLineSource(
            stdin_binary,
            max_frame_bytes=max_frame_bytes,
            loop=loop,
        )
        client_sink = ThreadedBinaryLineSink(
            stdout_binary,
            loop=loop,
        )
        runner = ProxyRunner(
            client_source=client_source,
            client_sink=client_sink,
            server_transport=server_transport,
            policy_engine=policy_engine,
            integrity_guard=integrity_guard,
            audit_logger=audit_logger,
        )
        return await runner.run()


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    stdin_binary: BinaryIO | None = None,
    stdout_binary: BinaryIO | None = None,
    stderr_binary: BinaryIO | None = None,
    stdout_text: TextIO | None = None,
    stderr_text: TextIO | None = None,
) -> int:
    """Parse arguments and execute the selected mcp-gate subcommand."""
    out_text = stdout_text if stdout_text is not None else sys.stdout
    err_text = stderr_text if stderr_text is not None else sys.stderr
    in_bin = stdin_binary if stdin_binary is not None else sys.stdin.buffer
    out_bin = stdout_binary if stdout_binary is not None else sys.stdout.buffer
    err_bin = stderr_binary if stderr_binary is not None else sys.stderr.buffer

    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    subcommand: str = args.subcommand

    if subcommand in ("run", "lock"):
        raw_cmd: list[str] = args.server_command
        server_cmd = _normalize_server_command(raw_cmd)
        if not server_cmd:
            err_text.write(
                f"[mcp-gate] error: '{subcommand}' requires a server command after '--'.\n"
            )
            return 2
    else:
        server_cmd = []

    try:
        if subcommand == "lock":
            output_path: Path = args.output
            check_only: bool = args.check
            allow_suspicious: bool = args.allow_suspicious
            timeout: float = args.timeout
            return asyncio.run(
                _execute_lock_async(
                    output_path=output_path,
                    check_only=check_only,
                    allow_suspicious=allow_suspicious,
                    timeout=timeout,
                    server_cmd=server_cmd,
                    stdout=out_text,
                    stderr=err_text,
                    stderr_binary=err_bin,
                )
            )

        if subcommand == "verify-config":
            cfg_path: Path = args.config
            verify_lock_path: Path = args.lock
            server_name: str | None = args.server
            return _execute_verify_config(
                config_path=cfg_path,
                lock_path=verify_lock_path,
                server_name=server_name,
                stdout=out_text,
                stderr=err_text,
            )

        if subcommand == "run":
            policy_path: Path | None = args.policy
            lock_path: Path | None = args.lock
            audit_path: Path | None = args.audit
            max_frame_bytes: int = args.max_frame_bytes
            return asyncio.run(
                _execute_run_async(
                    policy_path=policy_path,
                    lock_path=lock_path,
                    audit_path=audit_path,
                    max_frame_bytes=max_frame_bytes,
                    server_cmd=server_cmd,
                    stdin_binary=in_bin,
                    stdout_binary=out_bin,
                    stderr_binary=err_bin,
                )
            )

        if subcommand == "demo":
            demo_audit: Path | None = args.audit
            no_color: bool = args.no_color
            return run_demo(
                audit_path=demo_audit,
                no_color=no_color,
                stdout=out_text,
            )
    except McpGateError as exc:
        err_text.write(f"[mcp-gate] error: {exc}\n")
        return 2
    except KeyboardInterrupt:
        return 130

    err_text.write(f"[mcp-gate] unknown subcommand: {subcommand}\n")
    return 2


def main() -> None:
    """Console script entrypoint."""
    raise SystemExit(run_cli())
