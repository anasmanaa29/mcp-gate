"""Secret detection and response redaction/blocking engine."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable
from dataclasses import dataclass

from mcp_gate.policies.schema import BUILTIN_SECRET_IDS, SecretsPolicy
from mcp_gate.types import JsonObject, JsonValue, SecretAction

_RecordCallback = Callable[[tuple[str, ...], bool], None]
MAX_SCAN_DEPTH: int = 64
_MAX_B64_LAYERS: int = 2
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])([A-Za-z0-9+/_-]{20,}={0,2})(?![A-Za-z0-9+/_=-])"
)


@dataclass(frozen=True, slots=True)
class _CompiledSecretRule:
    rule_id: str
    description: str
    pattern: re.Pattern[str]
    action: SecretAction
    preserve_assignment_groups: bool = False


# Built-in high-precision secret signatures (evaluated in deterministic order).
# Assignment-style patterns use 3 capture groups: (prefix)(secret_value)(closing_quote)
# and exclude already-redacted placeholders to guarantee idempotency.
_BUILTIN_RULE_SPECS: tuple[tuple[str, str, str, bool], ...] = (
    (
        "aws_access_key",
        "AWS Access Key ID",
        r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
        False,
    ),
    (
        "aws_secret_key",
        "AWS Secret Access Key assignment",
        r"(?i)(\baws[_-]?secret(?:[_-]?access)?[_-]?key\s*[:=]\s*['\"]?)"
        r"(?!\[REDACTED:)([A-Za-z0-9/+=]{32,})(['\"]?)",
        True,
    ),
    (
        "github_token",
        "GitHub personal/OAuth/fine-grained access token",
        r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
        False,
    ),
    (
        "private_key_pem",
        "PEM-encoded private key block",
        r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----"
        r"[\s\S]*?(?:-----END (?:RSA |OPENSSH |EC |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----|$)",
        False,
    ),
    (
        "api_key_vendor",
        "Vendor API key (OpenAI, Anthropic, Slack, Google, Stripe, SendGrid)",
        r"\b(?:sk-(?:proj-|ant-api\d+-|live-|test-)?[A-Za-z0-9_-]{20,}"
        r"|xox[baprs]-[0-9A-Za-z-]{10,}"
        r"|AIza[0-9A-Za-z_-]{35}"
        r"|rk_live_[0-9A-Za-z]{24,}"
        r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b",
        False,
    ),
    (
        "jwt_token",
        "JSON Web Token (JWT)",
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        False,
    ),
    (
        "connection_uri",
        "Database or broker URI containing embedded credentials",
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)"
        r"://[^\s:@/\"']+:[^\s@/\"']+@[^\s\"']+",
        False,
    ),
    (
        "dotenv_secret",
        "Generic .env / config secret assignment",
        r"(?i)(\b[A-Z0-9_]*(?:API[_-]?KEY|SECRET[_-]?KEY|ACCESS[_-]?TOKEN|"
        r"AUTH[_-]?TOKEN|CLIENT[_-]?SECRET|PRIVATE[_-]?KEY|SIGNING[_-]?SECRET|"
        r"DB[_-]?PASSWORD|DATABASE[_-]?PASSWORD|PASSWORD|PASSWD|TOKEN)"
        r"['\"]?\s*(?<![=!<>])[:=](?![=>])\s*['\"]?+)"
        r"(?!\[REDACTED:)"
        r"(?!\$\{?[A-Za-z_])"
        r"(?!%[A-Za-z_][A-Za-z0-9_]*%)"
        r"(?!(?:true|false|null|none|undefined|changeme)\b)"
        r"(?![A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+(?=$|[\s\"'`,;#}\]]))"
        r"(?!(?<!['\"])[A-Za-z_]+(?=$|[\s,;}\]]|#))"
        r"([^\s\"'`,;(){}\[\]<>]{8,})"
        r"(['\"]?)(?=$|[\s,;}\]]|#)",
        True,
    ),
)

_BUILTIN_SPEC_MAP: dict[str, tuple[str, str, bool]] = {
    rule_id: (desc, pattern, preserve_groups)
    for rule_id, desc, pattern, preserve_groups in _BUILTIN_RULE_SPECS
}
assert frozenset(_BUILTIN_SPEC_MAP.keys()) == BUILTIN_SECRET_IDS


@dataclass(frozen=True, slots=True)
class SecretScanResult:
    """Result of recursively scanning and optionally redacting a JSON payload."""

    matched_rule_ids: tuple[str, ...]
    redacted_payload: JsonValue
    was_modified: bool
    should_block: bool


class SecretScanner:
    """Detects and redacts/blocks sensitive credentials across JSON payloads."""

    def __init__(
        self,
        policy: SecretsPolicy,
        *,
        force_redact_only: bool = False,
    ) -> None:
        self._policy = policy
        self._force_redact_only = force_redact_only
        self._rules = self._compile_rules(policy)

    @staticmethod
    def _compile_rules(policy: SecretsPolicy) -> tuple[_CompiledSecretRule, ...]:
        rules: list[_CompiledSecretRule] = []
        enabled_builtins = set(policy.builtins)

        # Preserve deterministic built-in evaluation priority order
        for rule_id, desc, pattern_str, preserve_groups in _BUILTIN_RULE_SPECS:
            if rule_id in enabled_builtins:
                rules.append(
                    _CompiledSecretRule(
                        rule_id=rule_id,
                        description=desc,
                        pattern=re.compile(pattern_str),
                        action=policy.action,
                        preserve_assignment_groups=preserve_groups,
                    )
                )

        for custom in policy.custom_patterns:
            rules.append(
                _CompiledSecretRule(
                    rule_id=custom.id,
                    description=custom.description,
                    pattern=re.compile(custom.pattern),
                    action=custom.action or policy.action,
                    preserve_assignment_groups=False,
                )
            )
        return tuple(rules)

    def _scan_direct(self, text: str) -> tuple[str, list[str], bool]:
        current = text
        matched: list[str] = []
        should_block = False

        for rule in self._rules:
            placeholder = f"[REDACTED:{rule.rule_id}]"
            if rule.preserve_assignment_groups:
                updated, count = rule.pattern.subn(
                    rf"\g<1>{placeholder}\g<3>", current
                )
            else:
                updated, count = rule.pattern.subn(placeholder, current)

            if count > 0:
                if rule.rule_id not in matched:
                    matched.append(rule.rule_id)
                if not self._force_redact_only and rule.action == "block":
                    should_block = True
                current = updated

        return current, matched, should_block

    @staticmethod
    def _try_decode_utf8_base64(token: str) -> str | None:
        if len(token) % 4 == 1:
            return None
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            if "-" in token or "_" in token:
                raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            else:
                raw = base64.b64decode(padded.encode("ascii"), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
        if not decoded or decoded == token:
            return None
        return decoded

    def _redact_text_layered(
        self, text: str, b64_layer: int
    ) -> tuple[str, tuple[str, ...], bool]:
        if not self._policy.enabled or not text:
            return text, (), False

        current, matched, should_block = self._scan_direct(text)

        if b64_layer < _MAX_B64_LAYERS:
            def _replace_b64(match: re.Match[str]) -> str:
                nonlocal should_block
                token = match.group(1)
                decoded = self._try_decode_utf8_base64(token)
                if decoded is None:
                    return token
                _, inner_rules, inner_block = self._redact_text_layered(
                    decoded, b64_layer + 1
                )
                if not inner_rules:
                    return token
                for r_id in inner_rules:
                    if r_id not in matched:
                        matched.append(r_id)
                if inner_block:
                    should_block = True
                return f"[REDACTED:{inner_rules[0]}]"

            current = _BASE64_CANDIDATE_RE.sub(_replace_b64, current)

        return current, tuple(matched), should_block

    def redact_text(self, text: str) -> tuple[str, tuple[str, ...], bool]:
        """Scan a single string (and embedded UTF-8 base64 spans) for secrets."""
        return self._redact_text_layered(text, b64_layer=0)

    def scan_and_transform(self, payload: JsonValue) -> SecretScanResult:
        """Recursively scan and redact a JSON value without mutating the original."""
        if not self._policy.enabled:
            return SecretScanResult(
                matched_rule_ids=(),
                redacted_payload=payload,
                was_modified=False,
                should_block=False,
            )

        matched: list[str] = []
        should_block_flag = [False]
        modified_flag = [False]

        def _record(rules: tuple[str, ...], block: bool) -> None:
            for rule_id in rules:
                if rule_id not in matched:
                    matched.append(rule_id)
            if block:
                should_block_flag[0] = True

        def _walk(
            node: JsonValue,
            parent_is_resource: bool = False,
            depth: int = 0,
        ) -> JsonValue:
            if depth > MAX_SCAN_DEPTH:
                _record(
                    ("max_response_depth",),
                    not self._force_redact_only and self._policy.action == "block",
                )
                modified_flag[0] = True
                return "[REDACTED:max_response_depth]"

            if isinstance(node, str):
                redacted, rules, block = self.redact_text(node)
                if rules:
                    _record(rules, block)
                    modified_flag[0] = True
                return redacted

            if isinstance(node, list):
                return [
                    _walk(item, parent_is_resource=False, depth=depth + 1)
                    for item in node
                ]

            if isinstance(node, dict):
                out: JsonObject = {}
                is_resource_container = node.get("type") == "resource"
                has_resource_uri = isinstance(node.get("uri"), str)
                for key, val in node.items():
                    clean_key, k_rules, k_block = self.redact_text(key)
                    if k_rules:
                        _record(k_rules, k_block)
                        modified_flag[0] = True
                    if (
                        (parent_is_resource or has_resource_uri)
                        and key == "blob"
                        and isinstance(val, str)
                    ):
                        out[clean_key] = self._scan_base64_blob(
                            val, _record, modified_flag
                        )
                    else:
                        child_is_resource = (
                            is_resource_container and key == "resource"
                        )
                        out[clean_key] = _walk(
                            val,
                            parent_is_resource=child_is_resource,
                            depth=depth + 1,
                        )
                return out

            return node

        transformed = _walk(payload)
        return SecretScanResult(
            matched_rule_ids=tuple(matched),
            redacted_payload=transformed,
            was_modified=modified_flag[0],
            should_block=should_block_flag[0],
        )

    def _scan_base64_blob(
        self,
        encoded_blob: str,
        record_fn: _RecordCallback,
        modified_flag: list[bool],
    ) -> str:
        """Decode UTF-8 base64 resource blobs to detect/redact encoded secrets."""
        try:
            raw_bytes = base64.b64decode(encoded_blob, validate=True)
            decoded_text = raw_bytes.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            # Binary non-UTF-8 blob (e.g., PNG image): fall back to scanning raw string
            redacted_raw, rules, block = self.redact_text(encoded_blob)
            if rules:
                record_fn(rules, block)
                modified_flag[0] = True
            return redacted_raw

        redacted_text, rules, block = self.redact_text(decoded_text)
        if not rules:
            return encoded_blob

        record_fn(rules, block)
        modified_flag[0] = True
        return base64.b64encode(redacted_text.encode("utf-8")).decode("ascii")
