"""Tool integrity pinning, rug-pull detection, and poisoning inspection."""

from __future__ import annotations

from mcp_gate.integrity.guard import IntegrityGuard, IntegrityVerdict
from mcp_gate.integrity.hasher import (
    ToolFingerprint,
    canonical_json_bytes,
    compute_catalog_sha256,
    compute_command_sha256,
    compute_instructions_sha256,
    compute_tool_fingerprint,
    sha256_hex,
)
from mcp_gate.integrity.lockfile import (
    LOCKFILE_SCHEMA_VERSION,
    LockedToolEntry,
    Lockfile,
    ServerInfo,
    build_lockfile,
    extract_instructions_from_init_result,
    extract_server_info_from_init_result,
    load_lockfile,
    save_lockfile,
    verify_command_against_lockfile,
    verify_instructions_against_lockfile,
    verify_server_info_against_lockfile,
    verify_tools_against_lockfile,
)
from mcp_gate.integrity.mcp_config import verify_mcp_config_file
from mcp_gate.integrity.scanner import (
    scan_instructions_for_poisoning,
    scan_tool_for_poisoning,
)

__all__ = [
    "LOCKFILE_SCHEMA_VERSION",
    "IntegrityGuard",
    "IntegrityVerdict",
    "LockedToolEntry",
    "Lockfile",
    "ServerInfo",
    "ToolFingerprint",
    "build_lockfile",
    "canonical_json_bytes",
    "compute_catalog_sha256",
    "compute_command_sha256",
    "compute_instructions_sha256",
    "compute_tool_fingerprint",
    "extract_instructions_from_init_result",
    "extract_server_info_from_init_result",
    "load_lockfile",
    "save_lockfile",
    "scan_instructions_for_poisoning",
    "scan_tool_for_poisoning",
    "sha256_hex",
    "verify_command_against_lockfile",
    "verify_instructions_against_lockfile",
    "verify_mcp_config_file",
    "verify_server_info_against_lockfile",
    "verify_tools_against_lockfile",
]
