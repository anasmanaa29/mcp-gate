"""Unified policy evaluation facade combining tool access, path sandbox, and secrets."""

from __future__ import annotations

import re
from collections.abc import Sequence
from urllib.parse import unquote

from mcp_gate.errors import ERR_POLICY_VIOLATION, ERR_SECRET_BLOCKED
from mcp_gate.policies.path_sandbox import PathSandbox
from mcp_gate.policies.schema import PolicyConfig
from mcp_gate.policies.secrets import SecretScanner
from mcp_gate.policies.taint import SessionTaintTracker
from mcp_gate.policies.tool_access import ToolAccessPolicy
from mcp_gate.types import JsonObject, PolicyVerdict

_EXPLICIT_URI_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]+):")
_SINGLE_LETTER_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _extract_resource_scheme(raw_uri: str) -> str:
    """Return lowercase URI scheme, treating schemeless or Windows drive paths as 'file'."""
    probe = raw_uri.strip()
    for _ in range(4):
        decoded = unquote(probe)
        if decoded == probe:
            break
        probe = decoded.strip()
    if _SINGLE_LETTER_DRIVE_RE.match(probe):
        return "file"
    match = _EXPLICIT_URI_SCHEME_RE.match(probe)
    if match is not None:
        return match.group(1).lower()
    return "file"


class PolicyEngine:
    """Evaluates MCP tool discovery, invocation requests, and tool responses."""

    def __init__(self, config: PolicyConfig) -> None:
        self._config = config
        self._tool_access = ToolAccessPolicy(config.tools)
        self._path_sandbox = PathSandbox(config.paths)
        self._secret_scanner = SecretScanner(config.secrets)
        self._audit_redactor = SecretScanner(config.secrets, force_redact_only=True)
        self._taint_tracker = SessionTaintTracker(config.taint)

    @property
    def config(self) -> PolicyConfig:
        return self._config

    @property
    def audit_redactor(self) -> SecretScanner:
        """Return a redact-only SecretScanner for sanitizing audit log records."""
        return self._audit_redactor

    @property
    def taint_tracker(self) -> SessionTaintTracker:
        """Return the stateful session taint tracker for untrusted-source -> sink rules."""
        return self._taint_tracker

    def filter_tools_list(self, tools: Sequence[JsonObject]) -> list[JsonObject]:
        """Filter denied tools out of a tools/list response when configured."""
        return self._tool_access.filter_tools(tools)

    def evaluate_tool_call(
        self, tool_name: str, arguments: JsonObject
    ) -> PolicyVerdict:
        """Enforce ACLs, taint latch, path sandbox, and outbound secret guard."""
        # 1. Allowlist / denylist check
        access_verdict = self._tool_access.is_allowed(tool_name)
        if not access_verdict.allowed:
            return access_verdict

        # 2. Session taint latch check (untrusted_sources -> sensitive_sinks)
        taint_verdict = self._taint_tracker.check_before_call(tool_name)
        if not taint_verdict.allowed:
            return taint_verdict

        # 3. Workspace filesystem path boundary check
        path_verdict = self._path_sandbox.validate_arguments(tool_name, arguments)
        if not path_verdict.allowed:
            return path_verdict

        # 4. Outbound credential exfiltration guard (secrets.scan_requests)
        if self._config.secrets.enabled and self._config.secrets.scan_requests:
            outbound_scan = self._secret_scanner.scan_and_transform(arguments)
            if outbound_scan.matched_rule_ids:
                findings = outbound_scan.matched_rule_ids
                return PolicyVerdict(
                    allowed=False,
                    decision="BLOCKED",
                    category="secret_leak",
                    rule_id=findings[0],
                    reason=(
                        f"Outbound arguments to tool '{tool_name}' blocked due to "
                        f"detected secret pattern(s): {', '.join(findings)}."
                    ),
                    error_code=ERR_SECRET_BLOCKED,
                    findings=findings,
                )

        # 5. Permitted call: engage session taint latch if tool is an untrusted source
        self._taint_tracker.record_permitted_call(tool_name)

        return PolicyVerdict(
            allowed=True,
            decision="ALLOWED",
            category="policy",
            rule_id=access_verdict.rule_id,
        )

    def evaluate_resource_read(self, params: JsonObject) -> PolicyVerdict:
        """Enforce URI scheme policy, path_sandbox, outbound secrets, and taint latching."""
        raw_uri = params.get("uri")
        if isinstance(raw_uri, str):
            scheme = _extract_resource_scheme(raw_uri)
            if scheme not in self._config.resources.allowed_schemes:
                return PolicyVerdict(
                    allowed=False,
                    decision="BLOCKED",
                    category="resource_policy",
                    rule_id=f"disallowed_uri_scheme:{scheme}",
                    reason=(
                        f"Resource URI scheme '{scheme}' is not permitted by "
                        f"resources.allowed_schemes ({list(self._config.resources.allowed_schemes)!r})."
                    ),
                    error_code=ERR_POLICY_VIOLATION,
                    argument="uri",
                )

            if scheme == "file":
                uri_verdict = self._path_sandbox.validate_resource_uri(raw_uri)
                if not uri_verdict.allowed:
                    return uri_verdict
                args_verdict = self._path_sandbox.validate_arguments(
                    "resources/read", params
                )
                if not args_verdict.allowed:
                    return args_verdict
            else:
                non_file_verdict = self._path_sandbox.scan_non_file_resource_uri(
                    raw_uri
                )
                if not non_file_verdict.allowed:
                    return non_file_verdict
                other_params: JsonObject = {
                    k: v for k, v in params.items() if k != "uri"
                }
                if other_params:
                    args_verdict = self._path_sandbox.validate_arguments(
                        "resources/read", other_params
                    )
                    if not args_verdict.allowed:
                        return args_verdict
        else:
            args_verdict = self._path_sandbox.validate_arguments(
                "resources/read", params
            )
            if not args_verdict.allowed:
                return args_verdict

        secret_verdict = self._evaluate_outbound_secrets("resources/read", params)
        if not secret_verdict.allowed:
            return secret_verdict

        if isinstance(raw_uri, str):
            self._taint_tracker.record_permitted_resource_read(raw_uri)

        return secret_verdict

    def evaluate_prompt_get(self, params: JsonObject) -> PolicyVerdict:
        """Enforce path_sandbox and outbound secret scanning on `prompts/get` params."""
        args_verdict = self._path_sandbox.validate_arguments("prompts/get", params)
        if not args_verdict.allowed:
            return args_verdict

        return self._evaluate_outbound_secrets("prompts/get", params)

    def evaluate_client_response(self, msg: JsonObject) -> PolicyVerdict:
        """Enforce outbound secret scanning on client replies to server requests (e.g. sampling)."""
        return self._evaluate_outbound_secrets("client_response", msg)

    def _evaluate_outbound_secrets(
        self, target_label: str, payload: JsonObject
    ) -> PolicyVerdict:
        if self._config.secrets.enabled and self._config.secrets.scan_requests:
            outbound_scan = self._secret_scanner.scan_and_transform(payload)
            if outbound_scan.matched_rule_ids:
                findings = outbound_scan.matched_rule_ids
                return PolicyVerdict(
                    allowed=False,
                    decision="BLOCKED",
                    category="secret_leak",
                    rule_id=findings[0],
                    reason=(
                        f"Outbound parameters to '{target_label}' blocked due to "
                        f"detected secret pattern(s): {', '.join(findings)}."
                    ),
                    error_code=ERR_SECRET_BLOCKED,
                    findings=findings,
                )
        return PolicyVerdict(
            allowed=True,
            decision="ALLOWED",
            category="policy",
        )

    def evaluate_tool_response(
        self, tool_name: str, response_obj: JsonObject
    ) -> tuple[PolicyVerdict, JsonObject]:
        """Inspect a tools/call response (result or error) for leaked secrets."""
        if not self._config.secrets.enabled:
            return (
                PolicyVerdict(
                    allowed=True, decision="ALLOWED", category="secret_leak"
                ),
                response_obj,
            )

        updated: JsonObject = dict(response_obj)
        matched_rules: list[str] = []
        should_block = False
        was_modified = False

        for field_name in ("result", "error"):
            if field_name not in response_obj:
                continue
            scan = self._secret_scanner.scan_and_transform(response_obj[field_name])
            if scan.matched_rule_ids:
                for rule_id in scan.matched_rule_ids:
                    if rule_id not in matched_rules:
                        matched_rules.append(rule_id)
                if scan.should_block:
                    should_block = True
                if scan.was_modified:
                    was_modified = True
                    updated[field_name] = scan.redacted_payload

        if not matched_rules:
            return (
                PolicyVerdict(
                    allowed=True, decision="ALLOWED", category="secret_leak"
                ),
                response_obj,
            )

        findings = tuple(matched_rules)
        primary_rule = findings[0]

        if should_block:
            return (
                PolicyVerdict(
                    allowed=False,
                    decision="BLOCKED",
                    category="secret_leak",
                    rule_id=primary_rule,
                    reason=(
                        f"Response from tool '{tool_name}' blocked due to detected "
                        f"secret pattern(s): {', '.join(findings)}."
                    ),
                    error_code=ERR_SECRET_BLOCKED,
                    findings=findings,
                ),
                response_obj,
            )

        return (
            PolicyVerdict(
                allowed=True,
                decision="REDACTED" if was_modified else "ALLOWED",
                category="secret_leak",
                rule_id=primary_rule,
                reason=(
                    f"Redacted secret pattern(s) in response from tool '{tool_name}': "
                    f"{', '.join(findings)}."
                ),
                findings=findings,
            ),
            updated,
        )

    def evaluate_server_event(
        self, method_name: str, event_obj: JsonObject
    ) -> tuple[PolicyVerdict, JsonObject]:
        """Scan server notifications or server-initiated requests for secret leaks."""
        if not self._config.secrets.enabled or "params" not in event_obj:
            return (
                PolicyVerdict(
                    allowed=True, decision="ALLOWED", category="secret_leak"
                ),
                event_obj,
            )

        scan = self._secret_scanner.scan_and_transform(event_obj["params"])
        if not scan.matched_rule_ids:
            return (
                PolicyVerdict(
                    allowed=True, decision="ALLOWED", category="secret_leak"
                ),
                event_obj,
            )

        findings = scan.matched_rule_ids
        if scan.should_block:
            return (
                PolicyVerdict(
                    allowed=False,
                    decision="BLOCKED",
                    category="secret_leak",
                    rule_id=findings[0],
                    reason=(
                        f"Server message '{method_name}' dropped due to detected "
                        f"secret pattern(s): {', '.join(findings)}."
                    ),
                    error_code=ERR_SECRET_BLOCKED,
                    findings=findings,
                ),
                event_obj,
            )

        updated = dict(event_obj)
        updated["params"] = scan.redacted_payload
        return (
            PolicyVerdict(
                allowed=True,
                decision="REDACTED",
                category="secret_leak",
                rule_id=findings[0],
                reason=(
                    f"Redacted secret pattern(s) in server message '{method_name}': "
                    f"{', '.join(findings)}."
                ),
                findings=findings,
            ),
            updated,
        )
