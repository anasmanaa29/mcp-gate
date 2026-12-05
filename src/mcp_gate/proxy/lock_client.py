"""Standalone MCP handshake client for `mcp-gate lock` and `mcp-gate lock --check`."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import BinaryIO

from mcp_gate import __version__
from mcp_gate.errors import LockfileError, TransportError
from mcp_gate.integrity.lockfile import (
    ServerInfo,
    extract_instructions_from_init_result,
    extract_server_info_from_init_result,
)
from mcp_gate.integrity.scanner import (
    scan_instructions_for_poisoning,
    scan_tool_for_poisoning,
)
from mcp_gate.proxy.runner import MAX_PAGINATION_PAGES
from mcp_gate.proxy.transport import (
    DEFAULT_MAX_FRAME_BYTES,
    SubprocessStdioTransport,
)
from mcp_gate.types import IntegrityFinding, JsonObject, is_json_object

MCP_PROTOCOL_VERSION = "2024-11-05"
DEFAULT_LOCK_TIMEOUT_SECONDS: float = 15.0


@dataclass(frozen=True, slots=True)
class DiscoveredCatalog:
    """Complete MCP tool catalog and server identity discovered via initialize + tools/list."""

    tools: tuple[JsonObject, ...]
    poisoning_findings: tuple[IntegrityFinding, ...]
    server_info: ServerInfo | None = None
    instructions: str | None = None


async def _read_matching_response(
    transport: SubprocessStdioTransport,
    expected_id: str,
    timeout: float,
) -> JsonObject:
    """Read lines from server stdout, ignoring notifications until expected_id arrives."""
    deadline = asyncio.get_running_loop().time() + timeout
    while True:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise LockfileError(
                f"Timed out waiting for response to '{expected_id}'."
            )
        raw_line = await asyncio.wait_for(transport.read_line(), timeout=remaining)
        if raw_line is None:
            raise LockfileError(
                f"MCP server exited before replying to '{expected_id}'."
            )
        try:
            parsed: object = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LockfileError(
                f"MCP server emitted invalid JSON on stdout: {exc}"
            ) from exc

        if not is_json_object(parsed):
            continue
        if parsed.get("id") == expected_id:
            return parsed


async def discover_server_tools(
    server_command: Sequence[str],
    *,
    timeout: float = DEFAULT_LOCK_TIMEOUT_SECONDS,
    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
    stderr_sink: BinaryIO | None = None,
) -> DiscoveredCatalog:
    """Spawn MCP server, complete initialize handshake, and fetch all tools/list pages."""
    try:
        transport = await SubprocessStdioTransport.spawn(
            server_command,
            max_frame_bytes=max_frame_bytes,
            stderr_sink=stderr_sink,
        )
    except TransportError as exc:
        raise LockfileError(str(exc)) from exc

    try:
        init_id = "__mcpgate_lock_init"
        init_req: JsonObject = {
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "mcp-gate",
                    "version": __version__,
                },
            },
        }
        await transport.write_frame(init_req)
        init_resp = await _read_matching_response(transport, init_id, timeout)
        if "error" in init_resp or not is_json_object(init_resp.get("result")):
            raise LockfileError(
                f"MCP server rejected initialize handshake: {init_resp!r}"
            )
        init_result_obj = init_resp["result"]
        assert is_json_object(init_result_obj)
        discovered_server_info = extract_server_info_from_init_result(init_result_obj)
        discovered_instructions, instr_malformed = (
            extract_instructions_from_init_result(init_result_obj)
        )
        if instr_malformed is not None:
            raise LockfileError(instr_malformed.reason)

        await transport.write_frame(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )

        all_tools: list[JsonObject] = []
        poisoning: list[IntegrityFinding] = []
        if discovered_instructions:
            poisoning.extend(scan_instructions_for_poisoning(discovered_instructions))
        cursor: str | None = None

        for page_idx in range(1, MAX_PAGINATION_PAGES + 1):
            req_id = f"__mcpgate_lock_list_{page_idx}"
            params: JsonObject = {"cursor": cursor} if cursor is not None else {}
            await transport.write_frame(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/list",
                    "params": params,
                }
            )
            resp = await _read_matching_response(transport, req_id, timeout)
            if "error" in resp or not is_json_object(resp.get("result")):
                raise LockfileError(
                    f"MCP server returned error on tools/list: {resp!r}"
                )

            result_obj = resp["result"]
            assert is_json_object(result_obj)
            raw_tools = result_obj.get("tools")
            if not isinstance(raw_tools, list) or not all(
                is_json_object(item) for item in raw_tools
            ):
                raise LockfileError(
                    "MCP server tools/list 'result.tools' must be a list of objects."
                )

            for item in raw_tools:
                if is_json_object(item):
                    all_tools.append(item)
                    poisoning.extend(scan_tool_for_poisoning(item))

            raw_next = result_obj.get("nextCursor")
            if raw_next is None or raw_next == "":
                return DiscoveredCatalog(
                    tools=tuple(all_tools),
                    poisoning_findings=tuple(poisoning),
                    server_info=discovered_server_info,
                    instructions=discovered_instructions,
                )
            if not isinstance(raw_next, str):
                raise LockfileError(
                    "MCP server returned non-string 'nextCursor' in tools/list."
                )
            cursor = raw_next

        raise LockfileError(
            f"tools/list pagination exceeded {MAX_PAGINATION_PAGES} pages."
        )
    except TransportError as exc:
        raise LockfileError(str(exc)) from exc
    finally:
        await transport.aclose()
