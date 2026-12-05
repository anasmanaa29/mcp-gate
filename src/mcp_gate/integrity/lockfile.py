"""Lockfile persistence and verification for mcp-gate (mcp-gate.lock.json)."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from mcp_gate import __version__
from mcp_gate.audit.logger import utc_now_iso
from mcp_gate.errors import LockfileError
from mcp_gate.integrity.hasher import (
    ToolFingerprint,
    compute_catalog_sha256,
    compute_command_sha256,
    compute_instructions_sha256,
    compute_tool_fingerprint,
)
from mcp_gate.types import IntegrityFinding, JsonObject, is_json_object

LOCKFILE_SCHEMA_VERSION = "1.0"
_SHA256_HEX_LEN = 64
_HEX_CHARS = frozenset("0123456789abcdef")


def _require_sha256(value: object, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != _SHA256_HEX_LEN
        or not all(ch in _HEX_CHARS for ch in value)
    ):
        raise LockfileError(
            f"Field '{field_name}' must be a 64-character lowercase hex SHA-256 digest."
        )
    return value


@dataclass(frozen=True, slots=True)
class ServerInfo:
    """Pinned server identity (`serverInfo`) returned by MCP initialize."""

    name: str
    version: str

    def to_dict(self) -> JsonObject:
        return {
            "name": self.name,
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, raw: JsonObject, field_name: str = "server_info") -> ServerInfo:
        name = raw.get("name")
        version = raw.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise LockfileError(
                f"Field '{field_name}' must contain string 'name' and 'version'."
            )
        return cls(name=name, version=version)


@dataclass(frozen=True, slots=True)
class LockedToolEntry:
    """Pinned cryptographic record for a single MCP tool in mcp-gate.lock.json."""

    sha256: str
    description_sha256: str
    input_schema_sha256: str
    has_output_schema: bool
    has_annotations: bool

    def to_dict(self) -> JsonObject:
        return {
            "sha256": self.sha256,
            "description_sha256": self.description_sha256,
            "input_schema_sha256": self.input_schema_sha256,
            "has_output_schema": self.has_output_schema,
            "has_annotations": self.has_annotations,
        }

    @classmethod
    def from_fingerprint(cls, fp: ToolFingerprint) -> LockedToolEntry:
        return cls(
            sha256=fp.sha256,
            description_sha256=fp.description_sha256,
            input_schema_sha256=fp.input_schema_sha256,
            has_output_schema=fp.has_output_schema,
            has_annotations=fp.has_annotations,
        )

    @classmethod
    def from_dict(cls, raw: JsonObject, tool_name: str) -> LockedToolEntry:
        prefix = f"tools.{tool_name}"
        sha256 = _require_sha256(raw.get("sha256"), f"{prefix}.sha256")
        desc_sha = _require_sha256(
            raw.get("description_sha256"), f"{prefix}.description_sha256"
        )
        schema_sha = _require_sha256(
            raw.get("input_schema_sha256"), f"{prefix}.input_schema_sha256"
        )
        has_out = raw.get("has_output_schema", False)
        has_ann = raw.get("has_annotations", False)
        if not isinstance(has_out, bool) or not isinstance(has_ann, bool):
            raise LockfileError(
                f"Boolean flags in '{prefix}' must be booleans."
            )
        return cls(
            sha256=sha256,
            description_sha256=desc_sha,
            input_schema_sha256=schema_sha,
            has_output_schema=has_out,
            has_annotations=has_ann,
        )


@dataclass(frozen=True, slots=True)
class Lockfile:
    """Validated representation of mcp-gate.lock.json."""

    schema_version: str
    generated_by: str
    created_at: str
    server_command: tuple[str, ...]
    server_command_sha256: str
    server_info: ServerInfo | None
    catalog_sha256: str
    tools: Mapping[str, LockedToolEntry]
    instructions_sha256: str | None = None

    def to_dict(self) -> JsonObject:
        tools_obj: JsonObject = {
            name: self.tools[name].to_dict() for name in sorted(self.tools.keys())
        }
        return {
            "schema_version": self.schema_version,
            "generated_by": self.generated_by,
            "created_at": self.created_at,
            "server_command": [str(part) for part in self.server_command],
            "server_command_sha256": self.server_command_sha256,
            "server_info": (
                self.server_info.to_dict() if self.server_info is not None else None
            ),
            "instructions_sha256": self.instructions_sha256,
            "catalog_sha256": self.catalog_sha256,
            "tools": tools_obj,
        }


def build_lockfile(
    tools: Sequence[JsonObject],
    server_command: Sequence[str],
    *,
    server_info: ServerInfo | None = None,
    instructions: str | None = None,
    created_at: str | None = None,
) -> Lockfile:
    """Construct a deterministic Lockfile from discovered MCP Tool definitions."""
    cmd_tuple = tuple(str(part) for part in server_command)
    cmd_digest = compute_command_sha256(cmd_tuple)
    instr_digest = compute_instructions_sha256(instructions)

    fingerprints: dict[str, ToolFingerprint] = {}
    entries: dict[str, LockedToolEntry] = {}

    for tool in tools:
        fp = compute_tool_fingerprint(tool)
        if fp.name in fingerprints:
            raise LockfileError(
                f"Duplicate tool name '{fp.name}' returned by MCP server."
            )
        fingerprints[fp.name] = fp
        entries[fp.name] = LockedToolEntry.from_fingerprint(fp)

    catalog_digest = compute_catalog_sha256(fingerprints)
    return Lockfile(
        schema_version=LOCKFILE_SCHEMA_VERSION,
        generated_by=f"mcp-gate/{__version__}",
        created_at=created_at or utc_now_iso(),
        server_command=cmd_tuple,
        server_command_sha256=cmd_digest,
        server_info=server_info,
        catalog_sha256=catalog_digest,
        tools=MappingProxyType(entries),
        instructions_sha256=instr_digest,
    )


def save_lockfile(lockfile: Lockfile, path: Path) -> None:
    """Write Lockfile to disk as deterministic formatted JSON."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        serialized = (
            json.dumps(lockfile.to_dict(), indent=2, ensure_ascii=False) + "\n"
        )
        path.write_text(serialized, encoding="utf-8")
    except OSError as exc:
        raise LockfileError(
            f"Failed to write lockfile '{path}': {exc}"
        ) from exc


def load_lockfile(path: Path) -> Lockfile:
    """Load and cryptographically validate an mcp-gate.lock.json file from disk."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LockfileError(f"Unable to read lockfile '{path}': {exc}") from exc

    try:
        parsed: object = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise LockfileError(f"Invalid JSON in lockfile '{path}': {exc}") from exc

    if not is_json_object(parsed):
        raise LockfileError(f"Lockfile '{path}' root must be a JSON object.")

    schema_version = parsed.get("schema_version")
    if schema_version != LOCKFILE_SCHEMA_VERSION:
        raise LockfileError(
            f"Unsupported lockfile schema_version {schema_version!r}; "
            f"expected {LOCKFILE_SCHEMA_VERSION!r}."
        )

    generated_by = parsed.get("generated_by")
    created_at = parsed.get("created_at")
    if not isinstance(generated_by, str) or not isinstance(created_at, str):
        raise LockfileError(
            "Lockfile 'generated_by' and 'created_at' must be strings."
        )

    raw_cmd = parsed.get("server_command")
    if not isinstance(raw_cmd, list) or not all(
        isinstance(item, str) for item in raw_cmd
    ):
        raise LockfileError("Lockfile 'server_command' must be a list of strings.")
    server_cmd = tuple(str(item) for item in raw_cmd)

    cmd_sha256 = _require_sha256(
        parsed.get("server_command_sha256"), "server_command_sha256"
    )
    expected_cmd_sha256 = compute_command_sha256(server_cmd)
    if cmd_sha256 != expected_cmd_sha256:
        raise LockfileError(
            f"Lockfile '{path}' failed self-integrity check: server_command_sha256 "
            f"mismatch (expected {expected_cmd_sha256}, found {cmd_sha256})."
        )

    raw_server_info = parsed.get("server_info")
    server_info: ServerInfo | None
    if raw_server_info is None:
        server_info = None
    elif is_json_object(raw_server_info):
        server_info = ServerInfo.from_dict(raw_server_info, "server_info")
    else:
        raise LockfileError(
            "Lockfile 'server_info' must be a JSON object or null."
        )

    raw_instr_sha = parsed.get("instructions_sha256")
    instructions_sha256: str | None
    if raw_instr_sha is None:
        instructions_sha256 = None
    else:
        instructions_sha256 = _require_sha256(raw_instr_sha, "instructions_sha256")

    catalog_sha256 = _require_sha256(
        parsed.get("catalog_sha256"), "catalog_sha256"
    )

    raw_tools = parsed.get("tools")
    if not is_json_object(raw_tools):
        raise LockfileError("Lockfile 'tools' must be a JSON object.")

    entries: dict[str, LockedToolEntry] = {}
    synthetic_fps: dict[str, ToolFingerprint] = {}
    for tool_name, entry_val in raw_tools.items():
        if not tool_name.strip():
            raise LockfileError("Lockfile contains an empty tool name.")
        if not is_json_object(entry_val):
            raise LockfileError(
                f"Lockfile entry for tool '{tool_name}' must be an object."
            )
        entry = LockedToolEntry.from_dict(entry_val, tool_name)
        entries[tool_name] = entry
        synthetic_fps[tool_name] = ToolFingerprint(
            name=tool_name,
            sha256=entry.sha256,
            description_sha256=entry.description_sha256,
            input_schema_sha256=entry.input_schema_sha256,
            has_output_schema=entry.has_output_schema,
            has_annotations=entry.has_annotations,
        )

    expected_catalog = compute_catalog_sha256(synthetic_fps)
    if catalog_sha256 != expected_catalog:
        raise LockfileError(
            f"Lockfile '{path}' failed self-integrity check: catalog_sha256 "
            f"mismatch (expected {expected_catalog}, found {catalog_sha256})."
        )

    return Lockfile(
        schema_version=LOCKFILE_SCHEMA_VERSION,
        generated_by=generated_by,
        created_at=created_at,
        server_command=server_cmd,
        server_command_sha256=cmd_sha256,
        server_info=server_info,
        catalog_sha256=catalog_sha256,
        tools=MappingProxyType(entries),
        instructions_sha256=instructions_sha256,
    )


def verify_command_against_lockfile(
    server_command: Sequence[str],
    lockfile: Lockfile,
) -> IntegrityFinding | None:
    """Verify live server argv matches pinned server_command & SHA-256."""
    live_tuple = tuple(str(part) for part in server_command)
    live_sha256 = compute_command_sha256(live_tuple)
    if (
        live_sha256 != lockfile.server_command_sha256
        or live_tuple != lockfile.server_command
    ):
        return IntegrityFinding(
            tool_name="<server_command>",
            rule_id="command_drift",
            category="integrity",
            reason=(
                f"Server command/args drifted from pinned lockfile: "
                f"pinned={list(lockfile.server_command)!r} "
                f"(sha256={lockfile.server_command_sha256[:12]}...), "
                f"configured={list(live_tuple)!r} "
                f"(sha256={live_sha256[:12]}...)."
            ),
        )
    return None


def verify_server_info_against_lockfile(
    live_info: ServerInfo | None,
    lockfile: Lockfile,
) -> IntegrityFinding | None:
    """Verify MCP initialize serverInfo matches pinned server_info when present."""
    pinned = lockfile.server_info
    if pinned is None:
        return None
    if live_info is None:
        return IntegrityFinding(
            tool_name="<server_info>",
            rule_id="server_info_drift",
            category="integrity",
            reason=(
                f"MCP server omitted serverInfo during initialize; "
                f"pinned {pinned.name!r}@{pinned.version!r}."
            ),
        )
    if live_info != pinned:
        return IntegrityFinding(
            tool_name="<server_info>",
            rule_id="server_info_drift",
            category="integrity",
            reason=(
                f"MCP server identity drifted: pinned "
                f"{pinned.name!r}@{pinned.version!r}, "
                f"live {live_info.name!r}@{live_info.version!r}."
            ),
        )
    return None


def extract_server_info_from_init_result(result_obj: JsonObject) -> ServerInfo | None:
    """Extract ServerInfo from an MCP initialize response `result` object."""
    raw_info = result_obj.get("serverInfo")
    if not is_json_object(raw_info):
        return None
    name = raw_info.get("name")
    version = raw_info.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        return None
    return ServerInfo(name=name, version=version)


def extract_instructions_from_init_result(
    result_obj: JsonObject,
) -> tuple[str | None, IntegrityFinding | None]:
    """Extract optional `instructions` string from MCP initialize `result`."""
    if "instructions" not in result_obj or result_obj["instructions"] is None:
        return None, None
    raw_instructions = result_obj["instructions"]
    if not isinstance(raw_instructions, str):
        return (
            None,
            IntegrityFinding(
                tool_name="<initialize>",
                rule_id="malformed_instructions",
                category="integrity",
                reason="MCP initialize 'result.instructions' must be a string.",
            ),
        )
    return raw_instructions, None


def verify_instructions_against_lockfile(
    live_instructions: str | None,
    lockfile: Lockfile,
) -> IntegrityFinding | None:
    """Verify live MCP initialize `instructions` SHA-256 matches pinned Lockfile."""
    live_sha = compute_instructions_sha256(live_instructions)
    if live_sha != lockfile.instructions_sha256:
        pinned_disp = (
            f"{lockfile.instructions_sha256[:12]}..."
            if lockfile.instructions_sha256 is not None
            else "null"
        )
        live_disp = f"{live_sha[:12]}..." if live_sha is not None else "null"
        return IntegrityFinding(
            tool_name="<initialize>",
            rule_id="instructions_drift",
            category="integrity",
            reason=(
                f"MCP initialize instructions drifted from pinned lockfile: "
                f"pinned sha256={pinned_disp}, live sha256={live_disp}."
            ),
        )
    return None


def verify_tools_against_lockfile(
    tools: Sequence[JsonObject],
    lockfile: Lockfile,
    *,
    allow_unpinned_tools: bool = False,
    check_missing_tools: bool = False,
) -> tuple[IntegrityFinding, ...]:
    """Compare live MCP Tool definitions against a pinned Lockfile."""
    findings: list[IntegrityFinding] = []
    seen_names: set[str] = set()

    for tool in tools:
        try:
            fp = compute_tool_fingerprint(tool)
        except LockfileError as exc:
            findings.append(
                IntegrityFinding(
                    tool_name="<malformed>",
                    rule_id="malformed_tool",
                    category="integrity",
                    reason=str(exc),
                )
            )
            continue

        if fp.name in seen_names:
            findings.append(
                IntegrityFinding(
                    tool_name=fp.name,
                    rule_id="duplicate_tool",
                    category="integrity",
                    reason=f"Duplicate tool '{fp.name}' in tools/list response.",
                )
            )
            continue
        seen_names.add(fp.name)

        pinned = lockfile.tools.get(fp.name)
        if pinned is None:
            if not allow_unpinned_tools:
                findings.append(
                    IntegrityFinding(
                        tool_name=fp.name,
                        rule_id="unpinned_tool",
                        category="integrity",
                        reason=(
                            f"Tool '{fp.name}' is not present in mcp-gate.lock.json."
                        ),
                    )
                )
            continue

        if fp.sha256 != pinned.sha256:
            changed_parts: list[str] = []
            if fp.description_sha256 != pinned.description_sha256:
                changed_parts.append("description")
            if fp.input_schema_sha256 != pinned.input_schema_sha256:
                changed_parts.append("inputSchema")
            if not changed_parts:
                changed_parts.append("metadata/annotations")

            findings.append(
                IntegrityFinding(
                    tool_name=fp.name,
                    rule_id="lockfile_hash_mismatch",
                    category="integrity",
                    reason=(
                        f"Tool '{fp.name}' mutated ({', '.join(changed_parts)}): "
                        f"pinned sha256={pinned.sha256[:12]}..., "
                        f"live sha256={fp.sha256[:12]}..."
                    ),
                )
            )

    if check_missing_tools:
        for pinned_name in sorted(set(lockfile.tools.keys()) - seen_names):
            findings.append(
                IntegrityFinding(
                    tool_name=pinned_name,
                    rule_id="missing_pinned_tool",
                    category="integrity",
                    reason=(
                        f"Pinned tool '{pinned_name}' is missing from live server catalog."
                    ),
                )
            )

    return tuple(findings)
