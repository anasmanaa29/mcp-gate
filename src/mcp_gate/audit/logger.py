"""Secret-safe structured JSONL audit logging for mcp-gate."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import IO

from mcp_gate.policies.schema import SecretsPolicy
from mcp_gate.policies.secrets import SecretScanner
from mcp_gate.types import (
    Decision,
    Direction,
    JsonObject,
    JsonValue,
    RpcId,
    is_json_object,
)


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with millisecond precision."""
    return (
        datetime.now(UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """Structured security telemetry record written to audit.jsonl."""

    timestamp: str
    session_id: str
    direction: Direction
    rpc_id: RpcId | None
    method: str
    tool_name: str | None
    decision: Decision
    category: str
    rule_id: str | None = None
    reason: str | None = None
    sanitized_args: JsonObject | None = None
    findings: tuple[str, ...] = ()
    latency_ms: float | None = None

    def to_dict(self) -> JsonObject:
        """Convert event into a JSON-serializable dictionary."""
        payload: JsonObject = {
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "direction": self.direction,
            "rpc_id": self.rpc_id,
            "method": self.method,
            "tool_name": self.tool_name,
            "decision": self.decision,
            "category": self.category,
            "rule_id": self.rule_id,
            "reason": self.reason,
        }
        if self.sanitized_args is not None:
            payload["sanitized_args"] = self.sanitized_args
        if self.findings:
            payload["findings"] = [str(f) for f in self.findings]
        if self.latency_ms is not None:
            payload["latency_ms"] = round(self.latency_ms, 3)
        return payload


class AuditLogger:
    """Thread-safe JSONL writer that strips secrets prior to persistence."""

    def __init__(
        self,
        path: Path | None,
        *,
        redactor: SecretScanner | None = None,
    ) -> None:
        self._path = path
        self._redactor = redactor or SecretScanner(
            SecretsPolicy(action="redact"), force_redact_only=True
        )
        self._lock = threading.Lock()
        self._stream: IO[str] | None = None
        self._events_written = 0

        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._stream = self._path.open("a", encoding="utf-8", newline="\n")

    @property
    def path(self) -> Path | None:
        return self._path

    @property
    def events_written(self) -> int:
        return self._events_written

    def sanitize_value(self, value: JsonValue) -> JsonValue:
        """Redact any embedded secrets from an arbitrary JSON value."""
        return self._redactor.scan_and_transform(value).redacted_payload

    def log(self, event: AuditEvent) -> None:
        """Sanitize and append a single JSONL record to the audit stream."""
        sanitized_args: JsonObject | None = None
        if event.sanitized_args is not None:
            transformed = self.sanitize_value(event.sanitized_args)
            if isinstance(transformed, dict):
                sanitized_args = transformed

        sanitized_reason: str | None = event.reason
        if sanitized_reason is not None:
            sanitized_reason, _, _ = self._redactor.redact_text(sanitized_reason)

        sanitized_tool_name: str | None = event.tool_name
        if sanitized_tool_name is not None:
            sanitized_tool_name, _, _ = self._redactor.redact_text(sanitized_tool_name)

        sanitized_rpc_id: RpcId | None = event.rpc_id
        if isinstance(sanitized_rpc_id, str):
            sanitized_rpc_id, _, _ = self._redactor.redact_text(sanitized_rpc_id)

        sanitized_method, _, _ = self._redactor.redact_text(event.method)

        safe_event = AuditEvent(
            timestamp=event.timestamp,
            session_id=event.session_id,
            direction=event.direction,
            rpc_id=sanitized_rpc_id,
            method=sanitized_method,
            tool_name=sanitized_tool_name,
            decision=event.decision,
            category=event.category,
            rule_id=event.rule_id,
            reason=sanitized_reason,
            sanitized_args=sanitized_args,
            findings=event.findings,
            latency_ms=event.latency_ms,
        )

        line = (
            json.dumps(safe_event.to_dict(), separators=(",", ":"), ensure_ascii=False)
            + "\n"
        )

        with self._lock:
            self._events_written += 1
            if self._stream is not None and not self._stream.closed:
                self._stream.write(line)
                self._stream.flush()

    def close(self) -> None:
        """Flush and close the underlying audit file stream."""
        with self._lock:
            if self._stream is not None and not self._stream.closed:
                self._stream.flush()
                self._stream.close()

    def __enter__(self) -> AuditLogger:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()


def read_audit_log(path: Path) -> list[JsonObject]:
    """Read and parse all JSONL audit records from disk."""
    records: list[JsonObject] = []
    if not path.exists():
        return records
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parsed: object = json.loads(stripped)
        if not is_json_object(parsed):
            raise ValueError(f"Audit log entry is not a JSON object: {stripped!r}")
        records.append(parsed)
    return records
