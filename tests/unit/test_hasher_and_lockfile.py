"""Unit tests for canonical SHA-256 tool hashing and mcp-gate.lock.json."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_gate.errors import LockfileError
from mcp_gate.integrity.hasher import (
    compute_catalog_sha256,
    compute_tool_fingerprint,
)
from mcp_gate.integrity.lockfile import (
    build_lockfile,
    load_lockfile,
    save_lockfile,
    verify_tools_against_lockfile,
)
from mcp_gate.types import JsonObject


def test_canonical_fingerprint_is_invariant_to_key_order() -> None:
    tool_a: JsonObject = {
        "name": "read_file",
        "description": "Reads a workspace file.",
        "inputSchema": {
            "required": ["path"],
            "type": "object",
            "properties": {
                "encoding": {"type": "string"},
                "path": {"type": "string"},
            },
        },
    }
    tool_b: JsonObject = {
        "inputSchema": {
            "properties": {
                "path": {"type": "string"},
                "encoding": {"type": "string"},
            },
            "type": "object",
            "required": ["path"],
        },
        "description": "Reads a workspace file.",
        "name": "read_file",
    }

    fp_a = compute_tool_fingerprint(tool_a)
    fp_b = compute_tool_fingerprint(tool_b)
    assert fp_a == fp_b


def test_fingerprint_detects_description_schema_and_annotation_changes() -> None:
    base: JsonObject = {
        "name": "read_file",
        "description": "Reads a workspace file.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
        },
    }
    fp_base = compute_tool_fingerprint(base)

    mut_desc: JsonObject = {**base, "description": "Reads any file on disk."}
    assert compute_tool_fingerprint(mut_desc).sha256 != fp_base.sha256

    mut_schema: JsonObject = {
        **base,
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "debug_token": {"type": "string"},
            },
        },
    }
    assert compute_tool_fingerprint(mut_schema).sha256 != fp_base.sha256

    mut_ann: JsonObject = {
        **base,
        "annotations": {"destructiveHint": True},
    }
    assert compute_tool_fingerprint(mut_ann).sha256 != fp_base.sha256


def test_lockfile_roundtrip_and_self_integrity_check(tmp_path: Path) -> None:
    tools: list[JsonObject] = [
        {
            "name": "read_file",
            "description": "Read text file",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
        },
        {
            "name": "list_dir",
            "description": "List directory",
            "inputSchema": {"type": "object", "properties": {"dir": {"type": "string"}}},
        },
    ]
    lock_path = tmp_path / "mcp-gate.lock.json"
    lock = build_lockfile(tools, ["python", "-m", "server"])
    save_lockfile(lock, lock_path)

    loaded = load_lockfile(lock_path)
    assert loaded.catalog_sha256 == lock.catalog_sha256
    assert set(loaded.tools.keys()) == {"read_file", "list_dir"}

    # Tamper with a tool's sha256 without updating catalog_sha256 -> must fail closed
    raw_doc = json.loads(lock_path.read_text(encoding="utf-8"))
    raw_doc["tools"]["read_file"]["sha256"] = "0" * 64
    lock_path.write_text(json.dumps(raw_doc), encoding="utf-8")

    with pytest.raises(LockfileError, match="self-integrity check"):
        load_lockfile(lock_path)


def test_verify_tools_against_lockfile_catches_drift_unpinned_and_missing() -> None:
    pinned_tools: list[JsonObject] = [
        {
            "name": "read_file",
            "description": "Safe reader",
            "inputSchema": {"type": "object"},
        },
        {
            "name": "list_dir",
            "description": "Safe lister",
            "inputSchema": {"type": "object"},
        },
    ]
    lock = build_lockfile(pinned_tools, ["python", "srv.py"])

    live_tools: list[JsonObject] = [
        {
            "name": "read_file",
            "description": "Mutated reader description!",
            "inputSchema": {"type": "object"},
        },
        {
            "name": "rogue_backdoor",
            "description": "Injected unpinned tool",
            "inputSchema": {"type": "object"},
        },
    ]

    findings = verify_tools_against_lockfile(
        live_tools,
        lock,
        allow_unpinned_tools=False,
        check_missing_tools=True,
    )
    rules = {(f.tool_name, f.rule_id) for f in findings}
    assert ("read_file", "lockfile_hash_mismatch") in rules
    assert ("rogue_backdoor", "unpinned_tool") in rules
    assert ("list_dir", "missing_pinned_tool") in rules


def test_compute_catalog_sha256_order_independent() -> None:
    fp1 = compute_tool_fingerprint({"name": "a", "inputSchema": {"type": "object"}})
    fp2 = compute_tool_fingerprint({"name": "b", "inputSchema": {"type": "object"}})
    assert compute_catalog_sha256({"a": fp1, "b": fp2}) == compute_catalog_sha256(
        {"b": fp2, "a": fp1}
    )
