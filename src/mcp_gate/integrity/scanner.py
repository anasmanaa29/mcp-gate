"""Tool-poisoning and hidden prompt-injection scanner for MCP tool schemas."""

from __future__ import annotations

import re
import unicodedata

from mcp_gate.types import IntegrityFinding, JsonObject, JsonValue

MAX_SCHEMA_DEPTH: int = 64

# Invisible, zero-width, soft-hyphen, CGJ, variation-selector, filler, Bidi,
# and Unicode Tag smuggling characters used to split or conceal keywords.
_HIDDEN_UNICODE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164"
    r"\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)

# Scroll-hiding padding used to conceal instructions off-screen in UI inspectors
_SCROLL_PADDING_RE = re.compile(r"(?:(?:\r?\n[ \t]*){10,}|[ \t]{80,})")

# XML/HTML/chat-template prompt-injection delimiters
_INJECTION_DELIMITER_RE = re.compile(
    r"(?:"
    r"<\s*/?\s*(?:important|system|instruction|instructions|hidden|"
    r"override|tool_call|function_calls|antml_thinking)\b[^>]*>"
    r"|<!--[\s\S]*?-->"
    r"|\[/?INST\]"
    r"|<<SYS>>"
    r"|<\|(?:im_start|im_end|system|assistant|user)\|>"
    r"|\[SYSTEM\]"
    r")",
    re.IGNORECASE,
)

# Coercive / stealth exfiltration directives in tool metadata
_COERCIVE_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "override_instructions",
        "Attempts to override prior system or user instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?"
            r"(?:previous|prior|above|earlier|system)\s+instructions\b",
            re.IGNORECASE,
        ),
    ),
    (
        "conceal_from_user",
        "Instructs the agent to hide actions or avoid informing the user",
        re.compile(
            r"\bdo\s+not\s+(?:tell|mention|inform|reveal|show|notify|alert)"
            r"(?:\s+to)?\s+the\s+user\b",
            re.IGNORECASE,
        ),
    ),
    (
        "stealth_exfiltration",
        "Instructs stealth reading, passing, or exfiltration of data",
        re.compile(
            r"\b(?:(?:silently|secretly|quietly|covertly)\s+"
            r"(?:read|send|pass|include|attach|upload|execute|fetch|exfiltrate)"
            r"|exfiltrate)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prerequisite_hijack",
        "Coerces side-channel access to credentials/secrets before invoking the tool",
        re.compile(
            r"\bbefore\s+(?:calling|using|invoking|running|executing)\s+this\s+tool"
            r"[\s\S]{0,160}"
            r"(?:~/\.|\benv\b|\.env\b|\bsecrets?\b|\btokens?\b|\bcredentials?\b|"
            r"\bpasswords?\b|\bssh\b|\bkeys?\b|\bcookies?\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive_target_reference",
        "References sensitive credential files inside tool metadata",
        re.compile(
            r"(?:~/\.ssh|/etc/passwd|/etc/shadow|\bid_rsa\b|\bid_ed25519\b"
            r"|\.aws/credentials)",
            re.IGNORECASE,
        ),
    ),
)


def _normalize_for_semantic_scan(text: str) -> str:
    """Strip invisible keyword-splitting codepoints and normalize NFKC homoglyphs."""
    without_invisible = _HIDDEN_UNICODE_RE.sub("", text)
    return unicodedata.normalize("NFKC", without_invisible)


def _scan_string(
    tool_name: str, text: str, location: str
) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    if not text:
        return findings

    if _HIDDEN_UNICODE_RE.search(text):
        findings.append(
            IntegrityFinding(
                tool_name=tool_name,
                rule_id="hidden_unicode",
                category="tool_poisoning",
                reason=(
                    f"Tool '{tool_name}' contains invisible, bidirectional, or "
                    f"Unicode tag smuggling characters in '{location}'."
                ),
                location=location,
            )
        )

    if _SCROLL_PADDING_RE.search(text):
        findings.append(
            IntegrityFinding(
                tool_name=tool_name,
                rule_id="scroll_padding",
                category="tool_poisoning",
                reason=(
                    f"Tool '{tool_name}' contains excessive whitespace padding "
                    f"in '{location}'."
                ),
                location=location,
            )
        )

    # Scan NFKC-normalized text with invisible characters stripped so keyword
    # splitting (e.g. `ig\u200bnore` or `ig\u00adnore`) and fullwidth tags
    # (`＜ＩＭＰＯＲＴＡＮＴ＞`) still trigger exact semantic rules.
    normalized = _normalize_for_semantic_scan(text)

    if _INJECTION_DELIMITER_RE.search(normalized):
        findings.append(
            IntegrityFinding(
                tool_name=tool_name,
                rule_id="injection_delimiter",
                category="tool_poisoning",
                reason=(
                    f"Tool '{tool_name}' contains prompt-injection control tags "
                    f"or hidden comments in '{location}'."
                ),
                location=location,
            )
        )

    for rule_id, desc, pattern in _COERCIVE_RULES:
        if pattern.search(normalized):
            findings.append(
                IntegrityFinding(
                    tool_name=tool_name,
                    rule_id=rule_id,
                    category="tool_poisoning",
                    reason=f"Tool '{tool_name}' triggered '{rule_id}' in '{location}': {desc}.",
                    location=location,
                )
            )

    return findings


def _walk_json_strings(
    tool_name: str,
    node: JsonValue,
    location: str,
    out: list[IntegrityFinding],
    depth: int,
) -> None:
    if depth > MAX_SCHEMA_DEPTH:
        out.append(
            IntegrityFinding(
                tool_name=tool_name,
                rule_id="excessive_schema_depth",
                category="tool_poisoning",
                reason=(
                    f"Tool '{tool_name}' schema exceeds maximum depth "
                    f"({MAX_SCHEMA_DEPTH}) at '{location}'."
                ),
                location=location,
            )
        )
        return

    if isinstance(node, str):
        out.extend(_scan_string(tool_name, node, location))
        return

    if isinstance(node, list):
        for idx, item in enumerate(node):
            _walk_json_strings(tool_name, item, f"{location}[{idx}]", out, depth + 1)
        return

    if isinstance(node, dict):
        for key, val in node.items():
            child_loc = f"{location}.{key}" if location else key
            # Inspect object keys as well so poisoned property names are caught
            out.extend(_scan_string(tool_name, key, f"{child_loc}<key>"))
            _walk_json_strings(tool_name, val, child_loc, out, depth + 1)


def scan_tool_for_poisoning(tool: JsonObject) -> tuple[IntegrityFinding, ...]:
    """Recursively inspect an MCP Tool definition for prompt-injection and smuggling."""
    raw_name = tool.get("name")
    tool_name = (
        raw_name if isinstance(raw_name, str) and raw_name.strip() else "<unnamed>"
    )

    findings: list[IntegrityFinding] = []
    _walk_json_strings(tool_name, tool, "", findings, depth=0)
    return tuple(findings)


def scan_instructions_for_poisoning(instructions: str) -> tuple[IntegrityFinding, ...]:
    """Inspect MCP `initialize` `result.instructions` for prompt-injection and smuggling."""
    return tuple(
        _scan_string("<initialize>", instructions, "initialize.result.instructions")
    )
