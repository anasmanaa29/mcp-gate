"""Strict YAML policy schema loader and validated configuration models."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

import yaml

from mcp_gate.errors import PolicyConfigError
from mcp_gate.types import SecretAction

SUPPORTED_POLICY_VERSION = "1"

DEFAULT_ALLOWED_RESOURCE_SCHEMES: tuple[str, ...] = ("file",)
_URI_SCHEME_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")

DEFAULT_PATH_ARG_NAMES: tuple[str, ...] = (
    "path",
    "paths",
    "file",
    "files",
    "filepath",
    "file_path",
    "filename",
    "dir",
    "directory",
    "folder",
    "root",
    "cwd",
    "source",
    "src",
    "destination",
    "dest",
    "target",
    "uri",
)

DEFAULT_BUILTIN_SECRETS: tuple[str, ...] = (
    "aws_access_key",
    "aws_secret_key",
    "github_token",
    "private_key_pem",
    "api_key_vendor",
    "jwt_token",
    "connection_uri",
    "dotenv_secret",
)

BUILTIN_SECRET_IDS: frozenset[str] = frozenset(DEFAULT_BUILTIN_SECRETS)

_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {"version", "tools", "paths", "resources", "secrets", "integrity", "taint"}
)
_TOOLS_KEYS: frozenset[str] = frozenset({"allowlist", "denylist", "hide_denied_tools"})
_PATHS_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "workspace_root",
        "allowed_roots",
        "allow_broad_roots",
        "path_arg_names",
        "tool_path_args",
        "scan_all_string_arguments",
    }
)
_RESOURCES_KEYS: frozenset[str] = frozenset({"allowed_schemes"})
_SECRETS_KEYS: frozenset[str] = frozenset(
    {"enabled", "action", "scan_requests", "builtins", "custom_patterns"}
)
_CUSTOM_PATTERN_KEYS: frozenset[str] = frozenset(
    {"id", "description", "pattern", "action"}
)
_INTEGRITY_KEYS: frozenset[str] = frozenset(
    {"block_on_poisoning", "pin_session_tools", "allow_unpinned_tools"}
)
_TAINT_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "untrusted_sources",
        "sensitive_sinks",
        "taint_on_resources_read",
        "untrusted_resource_uris",
    }
)


def _empty_tool_path_args() -> Mapping[str, tuple[str, ...]]:
    return MappingProxyType({})


def _is_filesystem_root(resolved: Path) -> bool:
    if resolved.parent == resolved:
        return True
    if str(resolved) == "/":
        return True
    if resolved.anchor:
        try:
            if os.path.normcase(str(resolved)) == os.path.normcase(
                str(Path(resolved.anchor).resolve())
            ):
                return True
        except OSError:
            pass
    return False


def _is_user_home_root(resolved: Path) -> bool:
    try:
        home_resolved = Path.home().resolve()
    except (OSError, RuntimeError):
        return False
    return os.path.normcase(str(resolved)) == os.path.normcase(str(home_resolved))


def _validate_not_broad_root(resolved: Path, field_name: str) -> None:
    if _is_filesystem_root(resolved):
        raise PolicyConfigError(
            f"Broad filesystem root '{resolved}' in '{field_name}' is forbidden by default "
            f"(set 'paths.allow_broad_roots: true' to explicitly permit it)."
        )
    if _is_user_home_root(resolved):
        raise PolicyConfigError(
            f"User home directory '{resolved}' in '{field_name}' is forbidden by default "
            f"(set 'paths.allow_broad_roots: true' to explicitly permit it)."
        )


@dataclass(frozen=True, slots=True)
class ToolsPolicy:
    """Allowlist and denylist rules governing tool visibility and invocation."""

    allowlist: tuple[str, ...] | None = None
    denylist: tuple[str, ...] = ()
    hide_denied_tools: bool = True


@dataclass(frozen=True, slots=True)
class PathsPolicy:
    """Workspace filesystem boundary enforcement rules."""

    enabled: bool = True
    workspace_root: Path = field(default_factory=lambda: Path.cwd().resolve())
    allowed_roots: tuple[Path, ...] = field(
        default_factory=lambda: (Path.cwd().resolve(),)
    )
    allow_broad_roots: bool = False
    path_arg_names: tuple[str, ...] = DEFAULT_PATH_ARG_NAMES
    tool_path_args: Mapping[str, tuple[str, ...]] = field(
        default_factory=_empty_tool_path_args
    )
    scan_all_string_arguments: bool = True


@dataclass(frozen=True, slots=True)
class ResourcesPolicy:
    """Allowed URI schemes for MCP resources/read requests."""

    allowed_schemes: tuple[str, ...] = DEFAULT_ALLOWED_RESOURCE_SCHEMES


@dataclass(frozen=True, slots=True)
class CustomSecretPattern:
    """User-defined regex detector for response secret scanning."""

    id: str
    description: str
    pattern: str
    action: SecretAction | None = None


@dataclass(frozen=True, slots=True)
class SecretsPolicy:
    """Secret detection and bidirectional request/response guard configuration."""

    enabled: bool = True
    action: SecretAction = "block"
    scan_requests: bool = True
    builtins: tuple[str, ...] = DEFAULT_BUILTIN_SECRETS
    custom_patterns: tuple[CustomSecretPattern, ...] = ()


@dataclass(frozen=True, slots=True)
class IntegrityPolicy:
    """Tool-poisoning inspection and rug-pull pinning rules."""

    block_on_poisoning: bool = True
    pin_session_tools: bool = True
    allow_unpinned_tools: bool = False


@dataclass(frozen=True, slots=True)
class TaintPolicy:
    """Session taint latch rules preventing untrusted-source -> sensitive-sink chains."""

    enabled: bool = True
    untrusted_sources: tuple[str, ...] = ()
    sensitive_sinks: tuple[str, ...] = ()
    taint_on_resources_read: bool = False
    untrusted_resource_uris: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    """Validated root configuration loaded from policy.yaml."""

    version: str
    tools: ToolsPolicy
    paths: PathsPolicy
    secrets: SecretsPolicy
    integrity: IntegrityPolicy
    taint: TaintPolicy = field(default_factory=TaintPolicy)
    resources: ResourcesPolicy = field(default_factory=ResourcesPolicy)


def default_policy(
    workspace_root: Path | None = None,
    *,
    allow_broad_roots: bool = False,
) -> PolicyConfig:
    """Return a fail-closed default PolicyConfig anchored to workspace_root (or CWD)."""
    root = (workspace_root or Path.cwd()).resolve()
    if not allow_broad_roots:
        _validate_not_broad_root(root, "paths.workspace_root")
    return PolicyConfig(
        version=SUPPORTED_POLICY_VERSION,
        tools=ToolsPolicy(),
        paths=PathsPolicy(
            workspace_root=root,
            allowed_roots=(root,),
            allow_broad_roots=allow_broad_roots,
        ),
        secrets=SecretsPolicy(),
        integrity=IntegrityPolicy(),
        taint=TaintPolicy(),
        resources=ResourcesPolicy(),
    )


def _require_mapping(value: object, section: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise PolicyConfigError(f"Section '{section}' must be a YAML mapping.")
    result: dict[str, object] = {}
    for k, v in value.items():
        if not isinstance(k, str):
            raise PolicyConfigError(
                f"Section '{section}' contains a non-string key: {k!r}."
            )
        result[k] = v
    return result


def _check_unknown_keys(
    mapping: Mapping[str, object], allowed: frozenset[str], section: str
) -> None:
    unknown = sorted(set(mapping.keys()) - allowed)
    if unknown:
        raise PolicyConfigError(
            f"Unknown key(s) in '{section}': {', '.join(unknown)}."
        )


def _require_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyConfigError(f"Field '{field_name}' must be a boolean.")
    return value


def _require_str(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PolicyConfigError(f"Field '{field_name}' must be a non-empty string.")
    return value


def _require_str_tuple(value: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise PolicyConfigError(f"Field '{field_name}' must be a list of strings.")
    items: list[str] = []
    for idx, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise PolicyConfigError(
                f"Item {idx} in '{field_name}' must be a non-empty string."
            )
        items.append(item)
    return tuple(items)


def _require_secret_action(value: object, field_name: str) -> SecretAction:
    if value == "block":
        return "block"
    if value == "redact":
        return "redact"
    raise PolicyConfigError(
        f"Field '{field_name}' must be 'block' or 'redact', got {value!r}."
    )


def _resolve_root(raw_path: str, base_dir: Path) -> Path:
    expanded = Path(raw_path).expanduser()
    if expanded.is_absolute():
        return expanded.resolve()
    return (base_dir / expanded).resolve()


def _parse_tools_section(raw: object) -> ToolsPolicy:
    data = _require_mapping(raw, "tools")
    _check_unknown_keys(data, _TOOLS_KEYS, "tools")

    allowlist: tuple[str, ...] | None = None
    if "allowlist" in data and data["allowlist"] is not None:
        allowlist = _require_str_tuple(data["allowlist"], "tools.allowlist")

    denylist: tuple[str, ...] = ()
    if "denylist" in data and data["denylist"] is not None:
        denylist = _require_str_tuple(data["denylist"], "tools.denylist")

    hide_denied = True
    if "hide_denied_tools" in data:
        hide_denied = _require_bool(
            data["hide_denied_tools"], "tools.hide_denied_tools"
        )

    return ToolsPolicy(
        allowlist=allowlist,
        denylist=denylist,
        hide_denied_tools=hide_denied,
    )


def _parse_paths_section(raw: object, base_dir: Path) -> PathsPolicy:
    data = _require_mapping(raw, "paths")
    _check_unknown_keys(data, _PATHS_KEYS, "paths")

    enabled = True
    if "enabled" in data:
        enabled = _require_bool(data["enabled"], "paths.enabled")

    allow_broad_roots = False
    if "allow_broad_roots" in data:
        allow_broad_roots = _require_bool(
            data["allow_broad_roots"], "paths.allow_broad_roots"
        )

    workspace_root = base_dir.resolve()
    if "workspace_root" in data:
        ws_str = _require_str(data["workspace_root"], "paths.workspace_root")
        workspace_root = _resolve_root(ws_str, base_dir)

    allowed_roots: tuple[Path, ...]
    if "allowed_roots" in data:
        raw_roots = _require_str_tuple(data["allowed_roots"], "paths.allowed_roots")
        allowed_roots = tuple(_resolve_root(p, base_dir) for p in raw_roots)
    else:
        allowed_roots = (workspace_root,)

    if enabled and not allowed_roots:
        raise PolicyConfigError(
            "Field 'paths.allowed_roots' cannot be empty when paths.enabled is true."
        )

    if enabled and not allow_broad_roots:
        _validate_not_broad_root(workspace_root, "paths.workspace_root")
        for idx, root_item in enumerate(allowed_roots):
            _validate_not_broad_root(root_item, f"paths.allowed_roots[{idx}]")

    path_arg_names = DEFAULT_PATH_ARG_NAMES
    if "path_arg_names" in data:
        path_arg_names = _require_str_tuple(
            data["path_arg_names"], "paths.path_arg_names"
        )

    tool_path_args_dict: dict[str, tuple[str, ...]] = {}
    if "tool_path_args" in data and data["tool_path_args"] is not None:
        raw_map = _require_mapping(data["tool_path_args"], "paths.tool_path_args")
        for tool_name, arg_list in raw_map.items():
            tool_path_args_dict[tool_name] = _require_str_tuple(
                arg_list, f"paths.tool_path_args.{tool_name}"
            )

    scan_all = True
    if "scan_all_string_arguments" in data:
        scan_all = _require_bool(
            data["scan_all_string_arguments"], "paths.scan_all_string_arguments"
        )

    return PathsPolicy(
        enabled=enabled,
        workspace_root=workspace_root,
        allowed_roots=allowed_roots,
        allow_broad_roots=allow_broad_roots,
        path_arg_names=path_arg_names,
        tool_path_args=MappingProxyType(tool_path_args_dict),
        scan_all_string_arguments=scan_all,
    )


def _parse_resources_section(raw: object) -> ResourcesPolicy:
    data = _require_mapping(raw, "resources")
    _check_unknown_keys(data, _RESOURCES_KEYS, "resources")

    allowed_schemes = DEFAULT_ALLOWED_RESOURCE_SCHEMES
    if "allowed_schemes" in data and data["allowed_schemes"] is not None:
        if not isinstance(data["allowed_schemes"], list):
            raise PolicyConfigError(
                "Field 'resources.allowed_schemes' must be a list of scheme names."
            )
        normalized_schemes: list[str] = []
        for idx, item in enumerate(data["allowed_schemes"]):
            if not isinstance(item, str) or not item.strip():
                raise PolicyConfigError(
                    f"Item {idx} in 'resources.allowed_schemes' must be a non-empty string."
                )
            cleaned = item.strip().rstrip(":/").lower()
            if not _URI_SCHEME_NAME_RE.match(cleaned) or len(cleaned) < 2:
                raise PolicyConfigError(
                    f"Invalid URI scheme '{item}' in 'resources.allowed_schemes'."
                )
            if cleaned not in normalized_schemes:
                normalized_schemes.append(cleaned)
        allowed_schemes = tuple(normalized_schemes)

    return ResourcesPolicy(allowed_schemes=allowed_schemes)


def _parse_custom_patterns(raw: object) -> tuple[CustomSecretPattern, ...]:
    if not isinstance(raw, list):
        raise PolicyConfigError("Field 'secrets.custom_patterns' must be a list.")
    parsed: list[CustomSecretPattern] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw):
        section = f"secrets.custom_patterns[{idx}]"
        item = _require_mapping(entry, section)
        _check_unknown_keys(item, _CUSTOM_PATTERN_KEYS, section)

        rule_id = _require_str(item.get("id"), f"{section}.id")
        if rule_id in seen_ids or rule_id in BUILTIN_SECRET_IDS:
            raise PolicyConfigError(
                f"Duplicate or conflicting secret pattern id '{rule_id}'."
            )
        seen_ids.add(rule_id)

        description = _require_str(
            item.get("description", rule_id), f"{section}.description"
        )
        pattern_str = _require_str(item.get("pattern"), f"{section}.pattern")
        try:
            re.compile(pattern_str)
        except re.error as exc:
            raise PolicyConfigError(
                f"Invalid regex in '{section}.pattern': {exc}"
            ) from exc

        action: SecretAction | None = None
        if "action" in item and item["action"] is not None:
            action = _require_secret_action(item["action"], f"{section}.action")

        parsed.append(
            CustomSecretPattern(
                id=rule_id,
                description=description,
                pattern=pattern_str,
                action=action,
            )
        )
    return tuple(parsed)


def _parse_secrets_section(raw: object) -> SecretsPolicy:
    data = _require_mapping(raw, "secrets")
    _check_unknown_keys(data, _SECRETS_KEYS, "secrets")

    enabled = True
    if "enabled" in data:
        enabled = _require_bool(data["enabled"], "secrets.enabled")

    action: SecretAction = "block"
    if "action" in data:
        action = _require_secret_action(data["action"], "secrets.action")

    scan_requests = True
    if "scan_requests" in data:
        scan_requests = _require_bool(
            data["scan_requests"], "secrets.scan_requests"
        )

    builtins = DEFAULT_BUILTIN_SECRETS
    if "builtins" in data:
        builtins = _require_str_tuple(data["builtins"], "secrets.builtins")
        unknown_builtins = sorted(set(builtins) - BUILTIN_SECRET_IDS)
        if unknown_builtins:
            raise PolicyConfigError(
                f"Unknown builtin secret detector(s): {', '.join(unknown_builtins)}."
            )

    custom_patterns: tuple[CustomSecretPattern, ...] = ()
    if "custom_patterns" in data and data["custom_patterns"] is not None:
        custom_patterns = _parse_custom_patterns(data["custom_patterns"])

    return SecretsPolicy(
        enabled=enabled,
        action=action,
        scan_requests=scan_requests,
        builtins=builtins,
        custom_patterns=custom_patterns,
    )


def _parse_integrity_section(raw: object) -> IntegrityPolicy:
    data = _require_mapping(raw, "integrity")
    _check_unknown_keys(data, _INTEGRITY_KEYS, "integrity")

    block_on_poisoning = True
    if "block_on_poisoning" in data:
        block_on_poisoning = _require_bool(
            data["block_on_poisoning"], "integrity.block_on_poisoning"
        )

    pin_session_tools = True
    if "pin_session_tools" in data:
        pin_session_tools = _require_bool(
            data["pin_session_tools"], "integrity.pin_session_tools"
        )

    allow_unpinned_tools = False
    if "allow_unpinned_tools" in data:
        allow_unpinned_tools = _require_bool(
            data["allow_unpinned_tools"], "integrity.allow_unpinned_tools"
        )

    return IntegrityPolicy(
        block_on_poisoning=block_on_poisoning,
        pin_session_tools=pin_session_tools,
        allow_unpinned_tools=allow_unpinned_tools,
    )


def _parse_taint_section(raw: object) -> TaintPolicy:
    data = _require_mapping(raw, "taint")
    _check_unknown_keys(data, _TAINT_KEYS, "taint")

    enabled = True
    if "enabled" in data:
        enabled = _require_bool(data["enabled"], "taint.enabled")

    untrusted_sources: tuple[str, ...] = ()
    if "untrusted_sources" in data and data["untrusted_sources"] is not None:
        untrusted_sources = _require_str_tuple(
            data["untrusted_sources"], "taint.untrusted_sources"
        )

    sensitive_sinks: tuple[str, ...] = ()
    if "sensitive_sinks" in data and data["sensitive_sinks"] is not None:
        sensitive_sinks = _require_str_tuple(
            data["sensitive_sinks"], "taint.sensitive_sinks"
        )

    taint_on_resources_read = False
    if "taint_on_resources_read" in data:
        taint_on_resources_read = _require_bool(
            data["taint_on_resources_read"], "taint.taint_on_resources_read"
        )

    untrusted_resource_uris: tuple[str, ...] = ()
    if (
        "untrusted_resource_uris" in data
        and data["untrusted_resource_uris"] is not None
    ):
        untrusted_resource_uris = _require_str_tuple(
            data["untrusted_resource_uris"], "taint.untrusted_resource_uris"
        )

    return TaintPolicy(
        enabled=enabled,
        untrusted_sources=untrusted_sources,
        sensitive_sinks=sensitive_sinks,
        taint_on_resources_read=taint_on_resources_read,
        untrusted_resource_uris=untrusted_resource_uris,
    )


def parse_policy_dict(
    raw: object, *, base_dir: Path | None = None
) -> PolicyConfig:
    """Validate and parse a raw YAML object into a strict PolicyConfig."""
    if raw is None:
        raise PolicyConfigError("Policy configuration cannot be empty.")

    root_map = _require_mapping(raw, "root")
    _check_unknown_keys(root_map, _TOP_LEVEL_KEYS, "root")

    raw_version = root_map.get("version", SUPPORTED_POLICY_VERSION)
    if isinstance(raw_version, int) and not isinstance(raw_version, bool):
        version = str(raw_version)
    elif isinstance(raw_version, str):
        version = raw_version.strip()
    else:
        raise PolicyConfigError("Field 'version' must be string '1'.")

    if version != SUPPORTED_POLICY_VERSION:
        raise PolicyConfigError(
            f"Unsupported policy version '{version}'. Expected '{SUPPORTED_POLICY_VERSION}'."
        )

    resolved_base = (base_dir or Path.cwd()).resolve()

    tools = (
        _parse_tools_section(root_map["tools"])
        if "tools" in root_map and root_map["tools"] is not None
        else ToolsPolicy()
    )
    if "paths" in root_map and root_map["paths"] is not None:
        paths = _parse_paths_section(root_map["paths"], resolved_base)
    else:
        _validate_not_broad_root(resolved_base, "paths.workspace_root")
        paths = PathsPolicy(
            workspace_root=resolved_base, allowed_roots=(resolved_base,)
        )
    resources = (
        _parse_resources_section(root_map["resources"])
        if "resources" in root_map and root_map["resources"] is not None
        else ResourcesPolicy()
    )
    secrets = (
        _parse_secrets_section(root_map["secrets"])
        if "secrets" in root_map and root_map["secrets"] is not None
        else SecretsPolicy()
    )
    integrity = (
        _parse_integrity_section(root_map["integrity"])
        if "integrity" in root_map and root_map["integrity"] is not None
        else IntegrityPolicy()
    )
    taint = (
        _parse_taint_section(root_map["taint"])
        if "taint" in root_map and root_map["taint"] is not None
        else TaintPolicy()
    )

    return PolicyConfig(
        version=version,
        tools=tools,
        paths=paths,
        secrets=secrets,
        integrity=integrity,
        taint=taint,
        resources=resources,
    )


def load_policy(path: Path, *, base_dir: Path | None = None) -> PolicyConfig:
    """Load and validate a policy.yaml file from disk (fail-closed on any error).

    Relative roots in `paths` resolve against `path.resolve().parent` unless
    `base_dir` is explicitly provided.
    """
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyConfigError(
            f"Unable to read policy file '{path}': {exc}"
        ) from exc

    try:
        parsed_yaml: object = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise PolicyConfigError(
            f"Invalid YAML syntax in policy file '{path}': {exc}"
        ) from exc

    effective_base = base_dir if base_dir is not None else path.resolve().parent
    return parse_policy_dict(parsed_yaml, base_dir=effective_base)
