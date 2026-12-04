"""Structured JSON-RPC 2.0 error codes, response builders, and exceptions."""

from __future__ import annotations

from collections.abc import Sequence

from mcp_gate.types import JsonObject, JsonValue, RpcId

# Standard JSON-RPC 2.0 error codes
ERR_PARSE_ERROR: int = -32700
ERR_INVALID_REQUEST: int = -32600
ERR_METHOD_NOT_FOUND: int = -32601
ERR_INVALID_PARAMS: int = -32602
ERR_INTERNAL_ERROR: int = -32603

# mcp-gate server-defined security error codes (-32000 to -32099)
ERR_POLICY_VIOLATION: int = -32001
ERR_INTEGRITY_VIOLATION: int = -32002
ERR_TOOL_POISONING: int = -32003
ERR_SECRET_BLOCKED: int = -32004
ERR_FRAME_TOO_LARGE: int = -32005


class McpGateError(Exception):
    """Base exception for mcp-gate errors."""


class PolicyConfigError(McpGateError):
    """Raised when a policy.yaml file is malformed or invalid."""


class LockfileError(McpGateError):
    """Raised when an mcp-gate.lock.json file is malformed or unreadable."""


class TransportError(McpGateError):
    """Raised on fatal stdio transport framing or subprocess failures."""


def build_gate_error_data(
    category: str,
    *,
    tool: str | None = None,
    rule_id: str | None = None,
    reason: str | None = None,
    argument: str | None = None,
    findings: Sequence[str] | None = None,
) -> JsonObject:
    """Construct a structured, JSON-serializable error `data` object."""
    data: JsonObject = {
        "gate": "mcp-gate",
        "category": category,
    }
    if tool is not None:
        data["tool"] = tool
    if rule_id is not None:
        data["rule_id"] = rule_id
    if reason is not None:
        data["reason"] = reason
    if argument is not None:
        data["argument"] = argument
    if findings:
        data["findings"] = [str(item) for item in findings]
    return data


def build_error_response(
    rpc_id: RpcId | None,
    code: int,
    message: str,
    data: JsonObject | None = None,
) -> JsonObject:
    """Build a compliant JSON-RPC 2.0 error response payload."""
    error_obj: dict[str, JsonValue] = {
        "code": code,
        "message": message,
    }
    if data is not None:
        error_obj["data"] = data
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": error_obj,
    }
