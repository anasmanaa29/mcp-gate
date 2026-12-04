"""Core strict type definitions for mcp-gate."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, TypeAlias, TypeGuard

JsonScalar: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]

RpcId: TypeAlias = str | int
Decision: TypeAlias = Literal["ALLOWED", "BLOCKED", "REDACTED"]
SecretAction: TypeAlias = Literal["block", "redact"]
Direction: TypeAlias = Literal["client_to_server", "server_to_client", "internal"]


def is_valid_rpc_id(value: object) -> TypeGuard[RpcId]:
    """Return True if value is a valid JSON-RPC 2.0 request ID (str or int, not bool)."""
    if isinstance(value, bool):
        return False
    return isinstance(value, (str, int))


def is_json_object(value: object) -> TypeGuard[JsonObject]:
    """Return True if value is a JSON object (dict with str keys)."""
    if not isinstance(value, dict):
        return False
    return all(isinstance(k, str) for k in value)


@dataclass(frozen=True, slots=True)
class PolicyVerdict:
    """Result of evaluating a policy rule against a request or response."""

    allowed: bool
    decision: Decision
    category: str
    rule_id: str | None = None
    reason: str | None = None
    error_code: int | None = None
    argument: str | None = None
    findings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class IntegrityFinding:
    """Finding emitted by tool integrity verification or poisoning inspection."""

    tool_name: str
    rule_id: str
    category: str
    reason: str
    location: str | None = None
