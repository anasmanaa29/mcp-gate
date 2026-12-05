"""Workspace filesystem path boundary and traversal enforcement."""

from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path
from urllib.parse import unquote, urlparse

from mcp_gate.errors import ERR_POLICY_VIOLATION
from mcp_gate.policies.schema import PathsPolicy
from mcp_gate.types import JsonObject, JsonValue, PolicyVerdict

MAX_ARGUMENT_DEPTH: int = 64
_MAX_UNQUOTE_ROUNDS: int = 8

_WINDOWS_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")
_WINDOWS_DRIVE_REL_RE = re.compile(r"^[A-Za-z]:(?![/\\])")
_FILE_URI_WIN_DRIVE_RE = re.compile(r"^/[A-Za-z]:[/\\]")
_NT_NAMESPACE_PREFIX_RE = re.compile(r"^[/\\]\?\?[/\\]")

# Universal scan patterns for non-explicit-path string arguments
_TRAVERSAL_TOKEN_RE = re.compile(
    r"(?:^|[\s\"'=,;:(/\\])\.\.[ .]*(?:[/\\]|$)"
)
_FILE_URI_EMBEDDED_RE = re.compile(r"file://[^\s\"'<>]+", re.IGNORECASE)
_UNC_EMBEDDED_RE = re.compile(
    r"(?:^|[\s\"'=,(])(?:\\\\[?.\w-][^\s\"'`,;)]*|//(?![/])[?.\w-][^\s\"'`,;)]*|"
    r"[/\\]\?\?[/\\][^\s\"'`,;)]*)"
)
_WINDOWS_DRIVE_EMBEDDED_RE = re.compile(
    r"(?:^|[\s\"'=,(])([A-Za-z]:[/\\][^\s\"'`,;)]*)"
)
_HOME_PATH_EMBEDDED_RE = re.compile(r"(?:^|[\s\"'=,(])(~[/\\][^\s\"'`,;)]*)")
_POSIX_ABS_TOKEN_RE = re.compile(r"(?:^|[\s\"'=,(])(/+[^\s\"'`,;)]+)")
_SENSITIVE_POSIX_ROOT_SEGMENTS: frozenset[str] = frozenset(
    {
        "etc",
        "root",
        "home",
        "users",
        "var",
        "tmp",
        "proc",
        "sys",
        "dev",
        "private",
        "opt",
        "usr",
        "bin",
        "sbin",
        "boot",
        "mnt",
        "volumes",
        "library",
        "system",
        "windows",
        "programdata",
        "srv",
        "run",
        "media",
        "snap",
        "nix",
        "lost+found",
    }
)

# Shell/OS environment variable path expansions ($HOME/, ${HOME}/, %USERPROFILE%\, etc.)
_ENV_VAR_PATH_RE = re.compile(
    r"(?:^|[\s\"'=,(])(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|"
    r"%[A-Za-z_][A-Za-z0-9_]*%)[/\\]"
)
_ENV_HOME_STANDALONE_RE = re.compile(
    r"(?:^|[\s\"'=,(])(?:\$\{?(?:HOME|USERPROFILE|APPDATA|LOCALAPPDATA|TMPDIR|"
    r"TEMP|TMP|XDG_CONFIG_HOME|XDG_DATA_HOME|SystemRoot|windir)\}?|"
    r"%(?:HOME|USERPROFILE|APPDATA|LOCALAPPDATA|TMPDIR|TEMP|TMP|SystemRoot|windir)%)"
    r"(?=$|[\s\"'`,;)/\\])",
    re.IGNORECASE,
)


def _has_env_var_expansion(text: str) -> bool:
    return bool(
        _ENV_VAR_PATH_RE.search(text) or _ENV_HOME_STANDALONE_RE.search(text)
    )


def _iterative_unquote(value: str) -> tuple[str, bool]:
    """Iteratively URL-decode up to _MAX_UNQUOTE_ROUNDS; flag if still changing."""
    current = value
    for _ in range(_MAX_UNQUOTE_ROUNDS):
        decoded = unquote(current)
        if decoded == current:
            return current, False
        current = decoded
    still_changing = unquote(current) != current
    return current, still_changing


def _has_traversal_segment(path_str: str) -> bool:
    normalized = path_str.replace("\\", "/")
    for segment in normalized.split("/"):
        stripped = segment.strip()
        if stripped == ".." or (len(stripped) >= 2 and all(c == "." for c in stripped)):
            return True
    return False


def _has_trailing_dot_or_space_segment(path_str: str) -> bool:
    """Detect Win32 trailing dots/spaces on segments (e.g. 'notes.txt.' or 'dir ')."""
    normalized = path_str.replace("\\", "/")
    for idx, segment in enumerate(normalized.split("/")):
        if segment in ("", "."):
            continue
        if idx == 0 and len(segment) == 2 and segment[0].isalpha() and segment[1] == ":":
            continue
        if segment[-1] in (".", " "):
            return True
    return False


def _is_within_root(candidate: Path, root: Path) -> bool:
    norm_candidate = Path(os.path.normcase(str(candidate)))
    norm_root = Path(os.path.normcase(str(root)))
    try:
        norm_candidate.relative_to(norm_root)
        return True
    except ValueError:
        return False


def _block(argument: str, rule_id: str, reason: str) -> PolicyVerdict:
    return PolicyVerdict(
        allowed=False,
        decision="BLOCKED",
        category="path_boundary",
        rule_id=rule_id,
        reason=reason,
        error_code=ERR_POLICY_VIOLATION,
        argument=argument,
    )


class PathSandbox:
    """Validates tool call arguments against allowed workspace filesystem roots."""

    def __init__(self, policy: PathsPolicy) -> None:
        self._policy = policy
        self._workspace_root = policy.workspace_root.resolve()
        self._allowed_roots = tuple(root.resolve() for root in policy.allowed_roots)
        self._path_arg_names = frozenset(name.lower() for name in policy.path_arg_names)

    def _is_within_allowed_roots(self, resolved: Path) -> bool:
        return any(_is_within_root(resolved, root) for root in self._allowed_roots)

    def _explicit_keys_for_tool(self, tool_name: str) -> frozenset[str]:
        extra = self._policy.tool_path_args.get(tool_name)
        if not extra:
            return self._path_arg_names
        return self._path_arg_names | frozenset(name.lower() for name in extra)

    def validate_resource_uri(self, uri: str) -> PolicyVerdict:
        """Strictly validate a `file:` or local-path MCP `resources/read` URI."""
        if not self._policy.enabled:
            return PolicyVerdict(
                allowed=True, decision="ALLOWED", category="path_boundary"
            )
        return self._validate_explicit_path(uri, "uri")

    def scan_non_file_resource_uri(self, uri: str) -> PolicyVerdict:
        """Scan an explicitly allowed non-file resource URI for traversal/smuggling."""
        decoded, unstable_encoding = _iterative_unquote(uri)
        if unstable_encoding:
            return _block(
                "uri",
                "excessive_url_encoding",
                "Argument 'uri' uses excessive nested URL encoding.",
            )
        if "\x00" in uri or "\x00" in decoded:
            return _block(
                "uri",
                "null_byte",
                "Argument 'uri' contains a forbidden NUL byte.",
            )
        if any(ord(ch) < 32 for ch in decoded):
            return _block(
                "uri",
                "control_char",
                "Argument 'uri' contains control characters.",
            )
        if not self._policy.enabled:
            return PolicyVerdict(
                allowed=True, decision="ALLOWED", category="path_boundary"
            )
        return self._scan_generic_string(uri, "uri")

    def validate_arguments(
        self, tool_name: str, arguments: JsonObject
    ) -> PolicyVerdict:
        """Recursively inspect all tool arguments for boundary violations."""
        if not self._policy.enabled:
            return PolicyVerdict(
                allowed=True, decision="ALLOWED", category="path_boundary"
            )

        explicit_keys = self._explicit_keys_for_tool(tool_name)
        for key, value in arguments.items():
            is_explicit = key.lower() in explicit_keys
            verdict = self._inspect_value(
                value=value,
                arg_path=key,
                is_explicit_path=is_explicit,
                explicit_keys=explicit_keys,
                depth=1,
            )
            if not verdict.allowed:
                return verdict

        return PolicyVerdict(
            allowed=True, decision="ALLOWED", category="path_boundary"
        )

    def _inspect_value(
        self,
        *,
        value: JsonValue,
        arg_path: str,
        is_explicit_path: bool,
        explicit_keys: frozenset[str],
        depth: int,
    ) -> PolicyVerdict:
        if depth > MAX_ARGUMENT_DEPTH:
            return _block(
                arg_path,
                "max_argument_depth",
                f"Argument '{arg_path}' exceeds maximum nesting depth ({MAX_ARGUMENT_DEPTH}).",
            )

        if isinstance(value, str):
            if is_explicit_path:
                return self._validate_explicit_path(value, arg_path)
            if self._policy.scan_all_string_arguments:
                return self._scan_generic_string(value, arg_path)
            return PolicyVerdict(
                allowed=True, decision="ALLOWED", category="path_boundary"
            )

        if isinstance(value, list):
            for idx, item in enumerate(value):
                item_verdict = self._inspect_value(
                    value=item,
                    arg_path=f"{arg_path}[{idx}]",
                    is_explicit_path=is_explicit_path,
                    explicit_keys=explicit_keys,
                    depth=depth + 1,
                )
                if not item_verdict.allowed:
                    return item_verdict
            return PolicyVerdict(
                allowed=True, decision="ALLOWED", category="path_boundary"
            )

        if isinstance(value, dict):
            for nested_key, nested_val in value.items():
                nested_explicit = nested_key.lower() in explicit_keys
                nested_verdict = self._inspect_value(
                    value=nested_val,
                    arg_path=f"{arg_path}.{nested_key}",
                    is_explicit_path=nested_explicit,
                    explicit_keys=explicit_keys,
                    depth=depth + 1,
                )
                if not nested_verdict.allowed:
                    return nested_verdict
            return PolicyVerdict(
                allowed=True, decision="ALLOWED", category="path_boundary"
            )

        return PolicyVerdict(
            allowed=True, decision="ALLOWED", category="path_boundary"
        )

    def _validate_explicit_path(self, raw_value: str, arg_path: str) -> PolicyVerdict:
        decoded, unstable_encoding = _iterative_unquote(raw_value)
        if unstable_encoding:
            return _block(
                arg_path,
                "excessive_url_encoding",
                f"Argument '{arg_path}' uses excessive nested URL encoding.",
            )

        if "\x00" in raw_value or "\x00" in decoded:
            return _block(
                arg_path,
                "null_byte",
                f"Argument '{arg_path}' contains a forbidden NUL byte.",
            )

        if any(ord(ch) < 32 for ch in decoded):
            return _block(
                arg_path,
                "control_char",
                f"Argument '{arg_path}' contains control characters.",
            )

        candidate = decoded.strip()

        if _has_env_var_expansion(raw_value) or _has_env_var_expansion(candidate):
            return _block(
                arg_path,
                "env_var_path_expansion",
                f"Argument '{arg_path}' contains a forbidden shell/environment path expansion.",
            )

        # Handle file:// URIs explicitly
        if candidate.lower().startswith("file:"):
            parsed = urlparse(candidate)
            if parsed.scheme.lower() != "file":
                return _block(
                    arg_path,
                    "invalid_uri",
                    f"Argument '{arg_path}' uses a malformed file URI.",
                )
            if parsed.netloc.lower() not in ("", "localhost"):
                return _block(
                    arg_path,
                    "remote_file_uri",
                    f"Argument '{arg_path}' references a non-local file URI host.",
                )
            if parsed.params or parsed.query or parsed.fragment:
                return _block(
                    arg_path,
                    "invalid_uri",
                    f"Argument '{arg_path}' contains forbidden query or fragment parameters in file URI.",
                )
            uri_path, uri_unstable = _iterative_unquote(parsed.path)
            if uri_unstable:
                return _block(
                    arg_path,
                    "excessive_url_encoding",
                    f"Argument '{arg_path}' uses excessive nested URL encoding in file URI.",
                )
            if "\x00" in uri_path:
                return _block(
                    arg_path,
                    "null_byte",
                    f"Argument '{arg_path}' contains a forbidden NUL byte in file URI.",
                )
            if _FILE_URI_WIN_DRIVE_RE.match(uri_path):
                uri_path = uri_path[1:]
            candidate = uri_path

        # Reject UNC, Windows extended/device (\\?\, \\.\), and NT (\??\) prefixes
        if candidate.startswith(("\\\\", "//")) or _NT_NAMESPACE_PREFIX_RE.match(
            candidate
        ):
            return _block(
                arg_path,
                "unc_or_device_path",
                f"Argument '{arg_path}' uses a forbidden UNC or device path.",
            )

        # Reject explicit path traversal segments before and after decoding
        if _has_traversal_segment(raw_value) or _has_traversal_segment(candidate):
            return _block(
                arg_path,
                "traversal_sequence",
                f"Argument '{arg_path}' contains a parent-directory traversal ('..').",
            )

        # Reject Win32 trailing dots or spaces on path segments (canonicalization spoofing)
        if _has_trailing_dot_or_space_segment(decoded) or _has_trailing_dot_or_space_segment(
            candidate
        ):
            return _block(
                arg_path,
                "trailing_dot_or_space",
                f"Argument '{arg_path}' contains ambiguous trailing dots or spaces.",
            )

        # Reject Windows drive-relative paths such as C:secret.txt
        if _WINDOWS_DRIVE_REL_RE.match(candidate):
            return _block(
                arg_path,
                "drive_relative_path",
                f"Argument '{arg_path}' uses an ambiguous Windows drive-relative path.",
            )

        # Reject colons outside a leading Windows drive specifier (e.g., ADS streams)
        after_drive = candidate[2:] if _WINDOWS_DRIVE_ABS_RE.match(candidate) else candidate
        if ":" in after_drive:
            return _block(
                arg_path,
                "invalid_colon_or_ads",
                f"Argument '{arg_path}' contains an illegal colon/alternate data stream.",
            )

        # Handle home directory paths (~ or ~/... or ~user/...)
        if candidate == "~" or candidate.startswith(("~/", "~\\")):
            tail = candidate[2:].replace("\\", "/") if len(candidate) > 2 else ""
            try:
                resolved_home = (
                    (Path.home() / tail).resolve() if tail else Path.home().resolve()
                )
            except (OSError, RuntimeError, ValueError) as exc:
                return _block(
                    arg_path,
                    "invalid_path",
                    f"Argument '{arg_path}' could not be resolved: {exc}",
                )
            if not self._is_within_allowed_roots(resolved_home):
                return _block(
                    arg_path,
                    "outside_allowed_roots",
                    f"Argument '{arg_path}' resolves outside allowed workspace roots.",
                )
            return PolicyVerdict(
                allowed=True, decision="ALLOWED", category="path_boundary"
            )
        if candidate.startswith("~"):
            return _block(
                arg_path,
                "home_user_expansion",
                f"Argument '{arg_path}' attempts user home directory expansion.",
            )

        # Cross-platform Windows drive path check
        if _WINDOWS_DRIVE_ABS_RE.match(candidate):
            if os.name != "nt":
                return _block(
                    arg_path,
                    "outside_allowed_roots",
                    f"Argument '{arg_path}' references a Windows drive path outside allowed roots.",
                )
            return self._resolve_and_verify(Path(candidate), arg_path)

        # Absolute or root-anchored POSIX/Windows path (leading / or \)
        if candidate.startswith(("/", "\\")):
            return self._resolve_and_verify(Path(candidate), arg_path)

        # Relative path anchored to workspace_root (normalize backslashes on POSIX)
        normalized_rel = candidate.replace("\\", "/") if os.name != "nt" else candidate
        return self._resolve_and_verify(
            self._workspace_root / normalized_rel, arg_path
        )

    def _resolve_and_verify(self, path_obj: Path, arg_path: str) -> PolicyVerdict:
        try:
            resolved = path_obj.resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            return _block(
                arg_path,
                "invalid_path",
                f"Argument '{arg_path}' could not be resolved safely: {exc}",
            )

        if not self._is_within_allowed_roots(resolved):
            return _block(
                arg_path,
                "outside_allowed_roots",
                f"Argument '{arg_path}' resolves outside allowed workspace roots.",
            )

        return PolicyVerdict(
            allowed=True, decision="ALLOWED", category="path_boundary"
        )

    def _scan_generic_string(self, raw_value: str, arg_path: str) -> PolicyVerdict:
        decoded, unstable_encoding = _iterative_unquote(raw_value)
        if unstable_encoding:
            return _block(
                arg_path,
                "excessive_url_encoding",
                f"Argument '{arg_path}' uses excessive nested URL encoding.",
            )

        if "\x00" in raw_value or "\x00" in decoded:
            return _block(
                arg_path,
                "null_byte",
                f"Argument '{arg_path}' contains a forbidden NUL byte.",
            )

        if _TRAVERSAL_TOKEN_RE.search(raw_value) or _TRAVERSAL_TOKEN_RE.search(decoded):
            return _block(
                arg_path,
                "traversal_sequence",
                f"Argument '{arg_path}' contains a path traversal sequence ('..').",
            )

        if _has_env_var_expansion(raw_value) or _has_env_var_expansion(decoded):
            return _block(
                arg_path,
                "env_var_path_expansion",
                f"Argument '{arg_path}' contains a forbidden shell/environment path expansion.",
            )

        for uri_match in _FILE_URI_EMBEDDED_RE.finditer(decoded):
            verdict = self._validate_explicit_path(uri_match.group(0), arg_path)
            if not verdict.allowed:
                return verdict

        if _UNC_EMBEDDED_RE.search(decoded):
            return _block(
                arg_path,
                "unc_or_device_path",
                f"Argument '{arg_path}' contains a forbidden UNC or device path.",
            )

        for win_match in _WINDOWS_DRIVE_EMBEDDED_RE.finditer(decoded):
            verdict = self._validate_explicit_path(win_match.group(1), arg_path)
            if not verdict.allowed:
                return verdict

        for home_match in _HOME_PATH_EMBEDDED_RE.finditer(decoded):
            verdict = self._validate_explicit_path(home_match.group(1), arg_path)
            if not verdict.allowed:
                return verdict

        for posix_match in _POSIX_ABS_TOKEN_RE.finditer(decoded):
            raw_token = posix_match.group(1)
            collapsed = "/" + raw_token.replace("\\", "/").lstrip("/")
            norm_posix = posixpath.normpath(collapsed)
            if not norm_posix.startswith("/") or norm_posix == "/":
                continue
            first_seg = norm_posix.lstrip("/").split("/", 1)[0]
            if not first_seg:
                continue
            is_sensitive_root = first_seg.lower() in _SENSITIVE_POSIX_ROOT_SEGMENTS
            exists_on_posix = os.name != "nt" and Path(f"/{first_seg}").exists()
            if is_sensitive_root or exists_on_posix:
                verdict = self._validate_explicit_path(norm_posix, arg_path)
                if not verdict.allowed:
                    return verdict

        return PolicyVerdict(
            allowed=True, decision="ALLOWED", category="path_boundary"
        )
