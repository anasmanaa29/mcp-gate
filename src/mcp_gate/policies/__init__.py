"""Declarative YAML policy engine for mcp-gate."""

from __future__ import annotations

from mcp_gate.policies.engine import PolicyEngine
from mcp_gate.policies.path_sandbox import PathSandbox
from mcp_gate.policies.schema import (
    BUILTIN_SECRET_IDS,
    DEFAULT_ALLOWED_RESOURCE_SCHEMES,
    DEFAULT_BUILTIN_SECRETS,
    DEFAULT_PATH_ARG_NAMES,
    CustomSecretPattern,
    IntegrityPolicy,
    PathsPolicy,
    PolicyConfig,
    ResourcesPolicy,
    SecretsPolicy,
    TaintPolicy,
    ToolsPolicy,
    default_policy,
    load_policy,
    parse_policy_dict,
)
from mcp_gate.policies.secrets import SecretScanner, SecretScanResult
from mcp_gate.policies.taint import SessionTaintTracker
from mcp_gate.policies.tool_access import ToolAccessPolicy

__all__ = [
    "BUILTIN_SECRET_IDS",
    "DEFAULT_ALLOWED_RESOURCE_SCHEMES",
    "DEFAULT_BUILTIN_SECRETS",
    "DEFAULT_PATH_ARG_NAMES",
    "CustomSecretPattern",
    "IntegrityPolicy",
    "PathSandbox",
    "PathsPolicy",
    "PolicyConfig",
    "PolicyEngine",
    "ResourcesPolicy",
    "SecretScanResult",
    "SecretScanner",
    "SecretsPolicy",
    "SessionTaintTracker",
    "TaintPolicy",
    "ToolAccessPolicy",
    "ToolsPolicy",
    "default_policy",
    "load_policy",
    "parse_policy_dict",
]
