"""Verification of MCP client config files (.mcp.json) against mcp-gate.lock.json."""

from __future__ import annotations

import json
from pathlib import Path

from mcp_gate.errors import LockfileError
from mcp_gate.integrity.lockfile import Lockfile, verify_command_against_lockfile
from mcp_gate.types import IntegrityFinding, JsonObject, is_json_object

_DANGEROUS_ENV_KEYS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "NODE_OPTIONS",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "RUBYLIB",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "DOTNET_STARTUP_HOOKS",
        "COR_ENABLE_PROFILING",
        "CORECLR_ENABLE_PROFILING",
    }
)


def _is_mcpgate_wrapper(command: str, args: list[str]) -> bool:
    """Return True if the .mcp.json entry invokes `mcp-gate run ... -- <cmd>`."""
    stem = Path(command).stem.lower()
    if stem in ("mcp-gate", "mcp_gate"):
        return True
    # Also recognize `python -m mcp_gate run ... -- <cmd>`
    if len(args) >= 3 and args[0] == "-m" and args[1] in ("mcp_gate", "mcp_gate.cli"):
        return True
    return False


def _extract_server_argv(server_key: str, entry: JsonObject) -> list[str]:
    raw_cmd = entry.get("command")
    if not isinstance(raw_cmd, str) or not raw_cmd.strip():
        raise LockfileError(
            f"Server entry '{server_key}' in config is missing a non-empty string 'command'."
        )

    raw_args = entry.get("args", [])
    if raw_args is None:
        raw_args = []
    if not isinstance(raw_args, list) or not all(
        isinstance(item, str) for item in raw_args
    ):
        raise LockfileError(
            f"Server entry '{server_key}' field 'args' must be a list of strings."
        )
    str_args = [str(item) for item in raw_args]

    if _is_mcpgate_wrapper(raw_cmd, str_args):
        if "--" not in str_args:
            raise LockfileError(
                f"Wrapped mcp-gate entry '{server_key}' is missing '--' separator before target server command."
            )
        sep_idx = str_args.index("--")
        upstream = str_args[sep_idx + 1 :]
        if not upstream:
            raise LockfileError(
                f"Wrapped mcp-gate entry '{server_key}' has an empty command after '--'."
            )
        return upstream

    return [raw_cmd, *str_args]


def verify_mcp_config_file(
    config_path: Path,
    lockfile: Lockfile,
    *,
    server_name: str | None = None,
) -> tuple[tuple[str, ...], tuple[IntegrityFinding, ...]]:
    """Verify server command(s) in an MCP client config (.mcp.json) against a Lockfile.

    Returns `(checked_server_names, drift_findings)`.
    """
    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LockfileError(
            f"Unable to read MCP config '{config_path}': {exc}"
        ) from exc

    try:
        parsed: object = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise LockfileError(
            f"Invalid JSON in MCP config '{config_path}': {exc}"
        ) from exc

    if not is_json_object(parsed):
        raise LockfileError(
            f"MCP config '{config_path}' root must be a JSON object."
        )

    servers_obj: JsonObject | None = None
    for container_key in ("mcpServers", "servers"):
        candidate = parsed.get(container_key)
        if is_json_object(candidate):
            servers_obj = candidate
            break

    if servers_obj is None:
        raise LockfileError(
            f"MCP config '{config_path}' must contain an 'mcpServers' or 'servers' object."
        )
    if not servers_obj:
        raise LockfileError(
            f"MCP config '{config_path}' contains zero configured MCP servers."
        )

    target_keys: list[str]
    if server_name is not None:
        if server_name not in servers_obj:
            return (
                (),
                (
                    IntegrityFinding(
                        tool_name=server_name,
                        rule_id="missing_server_entry",
                        category="integrity",
                        reason=(
                            f"Server '{server_name}' is not present in '{config_path}'."
                        ),
                    ),
                ),
            )
        target_keys = [server_name]
    else:
        target_keys = sorted(servers_obj.keys())

    findings: list[IntegrityFinding] = []
    checked: list[str] = []

    for key in target_keys:
        raw_entry = servers_obj[key]
        if not is_json_object(raw_entry):
            raise LockfileError(
                f"Server entry '{key}' in '{config_path}' must be a JSON object."
            )
        argv = _extract_server_argv(key, raw_entry)
        checked.append(key)
        drift = verify_command_against_lockfile(argv, lockfile)
        if drift is not None:
            findings.append(
                IntegrityFinding(
                    tool_name=key,
                    rule_id=drift.rule_id,
                    category=drift.category,
                    reason=f"[{key}] {drift.reason}",
                )
            )

        raw_env = raw_entry.get("env")
        if raw_env is not None:
            if not is_json_object(raw_env):
                raise LockfileError(
                    f"Server entry '{key}' in '{config_path}' field 'env' must be a JSON object."
                )
            for env_key in sorted(raw_env.keys()):
                if env_key.upper() in _DANGEROUS_ENV_KEYS:
                    findings.append(
                        IntegrityFinding(
                            tool_name=key,
                            rule_id="dangerous_env_override",
                            category="integrity",
                            reason=(
                                f"[{key}] MCP config sets dangerous code-injection "
                                f"environment variable '{env_key}'."
                            ),
                        )
                    )

    return tuple(checked), tuple(findings)
