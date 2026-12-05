"""Deterministic canonical JSON SHA-256 fingerprinting for MCP tool definitions."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from mcp_gate.errors import LockfileError
from mcp_gate.types import JsonObject, JsonValue, is_json_object


@dataclass(frozen=True, slots=True)
class ToolFingerprint:
    """Cryptographic SHA-256 digests summarizing an MCP Tool definition."""

    name: str
    sha256: str
    description_sha256: str
    input_schema_sha256: str
    has_output_schema: bool
    has_annotations: bool


def canonical_json_bytes(value: JsonValue) -> bytes:
    """Serialize any JSON value into canonical UTF-8 bytes with sorted keys."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def compute_tool_fingerprint(tool: JsonObject) -> ToolFingerprint:
    """Compute canonical SHA-256 digests for a single MCP Tool object."""
    raw_name = tool.get("name")
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise LockfileError("MCP Tool object is missing a valid non-empty 'name'.")

    raw_desc = tool.get("description", "")
    if raw_desc is None:
        raw_desc = ""
    if not isinstance(raw_desc, str):
        raise LockfileError(f"Tool '{raw_name}' has a non-string 'description'.")

    raw_input_schema = tool.get("inputSchema", {})
    if raw_input_schema is None:
        raw_input_schema = {}
    if not is_json_object(raw_input_schema):
        raise LockfileError(
            f"Tool '{raw_name}' has a non-object 'inputSchema'."
        )

    raw_output_schema = tool.get("outputSchema")
    if raw_output_schema is not None and not is_json_object(raw_output_schema):
        raise LockfileError(
            f"Tool '{raw_name}' has a non-object 'outputSchema'."
        )

    raw_annotations = tool.get("annotations")
    if raw_annotations is not None and not is_json_object(raw_annotations):
        raise LockfileError(
            f"Tool '{raw_name}' has a non-object 'annotations' field."
        )

    # Normalize standard optional fields so semantically identical omissions hash
    # identically while still capturing every standard and custom key on `tool`.
    normalized_envelope: JsonObject = dict(tool)
    normalized_envelope["name"] = raw_name
    normalized_envelope["description"] = raw_desc
    normalized_envelope["inputSchema"] = raw_input_schema
    if "title" not in normalized_envelope:
        normalized_envelope["title"] = None
    if "outputSchema" not in normalized_envelope:
        normalized_envelope["outputSchema"] = None
    if "annotations" not in normalized_envelope:
        normalized_envelope["annotations"] = None

    return ToolFingerprint(
        name=raw_name,
        sha256=sha256_hex(canonical_json_bytes(normalized_envelope)),
        description_sha256=sha256_hex(canonical_json_bytes(raw_desc)),
        input_schema_sha256=sha256_hex(canonical_json_bytes(raw_input_schema)),
        has_output_schema=raw_output_schema is not None,
        has_annotations=raw_annotations is not None,
    )


def compute_catalog_sha256(fingerprints: Mapping[str, ToolFingerprint]) -> str:
    """Compute a deterministic aggregate SHA-256 digest over a map of tool fingerprints."""
    ordered_map: JsonObject = {
        name: fingerprints[name].sha256 for name in sorted(fingerprints.keys())
    }
    return sha256_hex(canonical_json_bytes(ordered_map))


def compute_command_sha256(server_command: Sequence[str]) -> str:
    """Compute canonical SHA-256 digest over an ordered server command argv."""
    argv_json: list[JsonValue] = [str(part) for part in server_command]
    return sha256_hex(canonical_json_bytes(argv_json))


def compute_instructions_sha256(instructions: str | None) -> str | None:
    """Compute canonical SHA-256 digest over MCP initialize `instructions` (or None)."""
    if instructions is None:
        return None
    return sha256_hex(canonical_json_bytes(instructions))
