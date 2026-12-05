"""Unit tests for the secret-safe structured JSONL AuditLogger."""

from __future__ import annotations

from pathlib import Path

from mcp_gate.audit.logger import AuditEvent, AuditLogger, read_audit_log, utc_now_iso
from tests.conftest import make_synthetic_aws_key, make_synthetic_github_pat


def test_audit_logger_writes_valid_jsonl_and_sanitizes_secrets(tmp_path: Path) -> None:
    log_path = tmp_path / "logs" / "audit.jsonl"
    fake_aws = make_synthetic_aws_key()
    fake_gh = make_synthetic_github_pat()

    with AuditLogger(log_path) as logger:
        logger.log(
            AuditEvent(
                timestamp=utc_now_iso(),
                session_id="sess-001",
                direction="client_to_server",
                rpc_id=42,
                method="tools/call",
                tool_name="read_file",
                decision="BLOCKED",
                category="path_boundary",
                rule_id="traversal_sequence",
                reason=f"Rejected input containing {fake_aws}",
                sanitized_args={"path": "../../.env", "token": fake_gh},
                findings=("traversal_sequence",),
                latency_ms=1.2345,
            )
        )
        assert logger.events_written == 1

    raw_disk = log_path.read_text(encoding="utf-8")
    # Raw secrets must NEVER be persisted to disk
    assert fake_aws not in raw_disk
    assert fake_gh not in raw_disk
    assert "[REDACTED:aws_access_key]" in raw_disk
    assert "[REDACTED:github_token]" in raw_disk

    records = read_audit_log(log_path)
    assert len(records) == 1
    entry = records[0]
    assert entry["session_id"] == "sess-001"
    assert entry["rpc_id"] == 42
    assert entry["decision"] == "BLOCKED"
    assert entry["latency_ms"] == 1.234
    args = entry["sanitized_args"]
    assert isinstance(args, dict)
    assert args["token"] == "[REDACTED:github_token]"


def test_audit_logger_none_path_acts_as_noop() -> None:
    with AuditLogger(None) as logger:
        logger.log(
            AuditEvent(
                timestamp=utc_now_iso(),
                session_id="sess-noop",
                direction="internal",
                rpc_id=None,
                method="tools/list",
                tool_name=None,
                decision="ALLOWED",
                category="integrity",
            )
        )
        assert logger.events_written == 1


def test_audit_logger_redacts_secrets_in_tool_name_uri_and_string_rpc_id(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "uri_leak_audit.jsonl"
    fake_gh = make_synthetic_github_pat()
    fake_aws = make_synthetic_aws_key()
    cred_uri = "postgres" + "://admin:" + "TopS3cretUriPass!@" + "db.internal:5432/prod"

    with AuditLogger(log_path) as logger:
        logger.log(
            AuditEvent(
                timestamp=utc_now_iso(),
                session_id="sess-uri",
                direction="client_to_server",
                rpc_id=f"req-{fake_aws}",
                method="resources/read",
                tool_name=cred_uri,
                decision="BLOCKED",
                category="resource_policy",
                rule_id="disallowed_uri_scheme:postgres",
                reason="Blocked disallowed scheme",
                sanitized_args={"uri": cred_uri, "extra": fake_gh},
            )
        )

    raw_disk = log_path.read_text(encoding="utf-8")
    assert "TopS3cretUriPass!" not in raw_disk
    assert fake_aws not in raw_disk
    assert fake_gh not in raw_disk
    records = read_audit_log(log_path)
    assert records[0]["tool_name"] == "[REDACTED:connection_uri]"
    assert records[0]["rpc_id"] == "req-[REDACTED:aws_access_key]"
