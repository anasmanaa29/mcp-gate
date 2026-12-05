"""Unit tests for secret detection, response blocking, and redaction."""

from __future__ import annotations

import base64

from mcp_gate.errors import ERR_SECRET_BLOCKED
from mcp_gate.policies.engine import PolicyEngine
from mcp_gate.policies.schema import (
    CustomSecretPattern,
    PolicyConfig,
    SecretsPolicy,
    default_policy,
)
from mcp_gate.policies.secrets import SecretScanner
from mcp_gate.types import JsonObject
from tests.conftest import (
    make_synthetic_aws_key,
    make_synthetic_aws_secret,
    make_synthetic_db_uri,
    make_synthetic_dotenv,
    make_synthetic_github_fine_pat,
    make_synthetic_github_pat,
    make_synthetic_jwt,
    make_synthetic_pem_key,
    make_synthetic_vendor_key,
)


def test_detects_all_builtin_secret_families_and_redacts_idempotently() -> None:
    scanner = SecretScanner(SecretsPolicy(action="redact"))
    samples: list[tuple[str, str]] = [
        ("aws_access_key", make_synthetic_aws_key()),
        ("aws_secret_key", make_synthetic_aws_secret()),
        ("github_token", make_synthetic_github_pat()),
        ("github_token", make_synthetic_github_fine_pat()),
        ("private_key_pem", make_synthetic_pem_key()),
        ("api_key_vendor", make_synthetic_vendor_key()),
        ("jwt_token", make_synthetic_jwt()),
        ("connection_uri", make_synthetic_db_uri()),
        ("dotenv_secret", make_synthetic_dotenv()),
    ]

    for expected_rule, secret_text in samples:
        redacted, rules, should_block = scanner.redact_text(f"prefix {secret_text} suffix")
        assert expected_rule in rules, f"Expected {expected_rule}, got {rules}"
        assert should_block is False
        assert f"[REDACTED:{expected_rule}]" in redacted
        # Raw secret material must not remain
        if "=" in secret_text:
            raw_val = secret_text.split("=", 1)[1]
            assert raw_val not in redacted
        else:
            assert secret_text not in redacted

        # Second pass must be idempotent (zero new detections)
        redacted_again, second_rules, _ = scanner.redact_text(redacted)
        assert redacted_again == redacted
        assert second_rules == ()


def test_policy_engine_blocks_secrets_by_default_fail_closed() -> None:
    engine = PolicyEngine(default_policy())
    token = make_synthetic_github_pat()
    response: JsonObject = {
        "jsonrpc": "2.0",
        "id": 10,
        "result": {
            "content": [{"type": "text", "text": f"Found token: {token}"}],
            "isError": False,
        },
    }

    verdict, _ = engine.evaluate_tool_response("dump_config", response)
    assert verdict.allowed is False
    assert verdict.decision == "BLOCKED"
    assert verdict.error_code == ERR_SECRET_BLOCKED
    assert "github_token" in verdict.findings


def test_policy_engine_redacts_content_structured_blob_and_error() -> None:
    base = default_policy()
    redact_cfg = PolicyConfig(
        version=base.version,
        tools=base.tools,
        paths=base.paths,
        secrets=SecretsPolicy(action="redact"),
        integrity=base.integrity,
    )
    engine = PolicyEngine(redact_cfg)

    aws_key = make_synthetic_aws_key()
    dotenv_line = make_synthetic_dotenv()
    encoded_blob = base64.b64encode(dotenv_line.encode("utf-8")).decode("ascii")

    response: JsonObject = {
        "jsonrpc": "2.0",
        "id": 11,
        "result": {
            "content": [
                {"type": "text", "text": f"AWS key is {aws_key}"},
                {
                    "type": "resource",
                    "resource": {
                        "uri": "file:///workspace/.env",
                        "blob": encoded_blob,
                    },
                },
            ],
            "structuredContent": {"key": aws_key},
            "isError": False,
        },
    }

    verdict, sanitized = engine.evaluate_tool_response("dump_config", response)
    assert verdict.allowed is True
    assert verdict.decision == "REDACTED"
    assert set(verdict.findings) == {"aws_access_key", "dotenv_secret"}

    result_obj = sanitized["result"]
    assert isinstance(result_obj, dict)
    content = result_obj["content"]
    assert isinstance(content, list)
    first_block = content[0]
    assert isinstance(first_block, dict)
    assert first_block["text"] == "AWS key is [REDACTED:aws_access_key]"

    second_block = content[1]
    assert isinstance(second_block, dict)
    resource_obj = second_block["resource"]
    assert isinstance(resource_obj, dict)
    blob_str = resource_obj["blob"]
    assert isinstance(blob_str, str)
    decoded_blob = base64.b64decode(blob_str).decode("utf-8")
    assert decoded_blob == "SERVICE_API_KEY=[REDACTED:dotenv_secret]"

    structured = result_obj["structuredContent"]
    assert isinstance(structured, dict)
    assert structured["key"] == "[REDACTED:aws_access_key]"

    # Original input must remain unmutated
    orig_result = response["result"]
    assert isinstance(orig_result, dict)
    orig_structured = orig_result["structuredContent"]
    assert isinstance(orig_structured, dict)
    assert orig_structured["key"] == aws_key


def test_preserves_non_utf8_binary_resource_blob() -> None:
    scanner = SecretScanner(SecretsPolicy(action="redact"))
    raw_png_like = b"\x89PNG\r\n\x1a\n\xff\xfe\xfd"
    encoded = base64.b64encode(raw_png_like).decode("ascii")
    payload: JsonObject = {
        "content": [
            {"type": "resource", "resource": {"uri": "file:///img.png", "blob": encoded}}
        ]
    }
    res = scanner.scan_and_transform(payload)
    assert res.matched_rule_ids == ()
    assert res.was_modified is False


def test_custom_pattern_with_per_rule_block_override() -> None:
    policy = SecretsPolicy(
        action="redact",
        custom_patterns=(
            CustomSecretPattern(
                id="corp_secret",
                description="Internal corp token",
                pattern=r"\bCORP-[0-9]{8}\b",
                action="block",
            ),
        ),
    )
    scanner = SecretScanner(policy)
    res = scanner.scan_and_transform({"text": "Internal ID CORP-12345678"})
    assert res.matched_rule_ids == ("corp_secret",)
    assert res.should_block is True


def test_clean_response_passes_without_modification() -> None:
    engine = PolicyEngine(default_policy())
    response: JsonObject = {
        "jsonrpc": "2.0",
        "id": 12,
        "result": {
            "content": [{"type": "text", "text": "Hello from mcp-gate tests!"}],
            "isError": False,
        },
    }
    verdict, out = engine.evaluate_tool_response("read_file", response)
    assert verdict.allowed is True
    assert verdict.decision == "ALLOWED"
    assert out == response


def test_dotenv_secret_ignores_normal_source_code_and_catches_real_configs() -> None:
    scanner = SecretScanner(SecretsPolicy(action="block"))

    benign_code_lines = [
        "password = hash_password(raw_input)",
        'token = jwt.encode(payload, signing_key, algorithm="HS256")',
        'api_key = os.environ.get("STRIPE_API_KEY")',
        'secret_key = os.getenv("APP_SECRET_KEY")',
        "auth_token = self.auth_token_provider",
        "client_secret = process.env.OAUTH_CLIENT_SECRET",
        "secret_key = settings.DJANGO_SECRET_KEY",
        'db_password = config["database_password"]',
        "password: Optional[str] = None",
        "password = hashed_user_password",
        "if token == expected_session_token:",
        "STRIPE_API_KEY=${STRIPE_API_KEY}",
        "API_KEY=%PROD_API_KEY%",
    ]
    for code_line in benign_code_lines:
        _, rules, should_block = scanner.redact_text(code_line)
        assert rules == (), f"False positive on source code line {code_line!r}: {rules}"
        assert should_block is False

    # Real .env, YAML, and JSON secret assignments MUST still be caught
    real_secret_lines = [
        "DB_PASSWORD=" + "Sup3rS3cretDatabasePass!99",
        'API_KEY="' + 'prod_live_secret_value_12345"',
        "auth_token: '" + "BearerStaticSecret987654'",
        '{"client_secret": "' + 'oauth_secret_val_99887766"}',
    ]
    for secret_line in real_secret_lines:
        _, rules, should_block = scanner.redact_text(secret_line)
        assert "dotenv_secret" in rules, f"Missed real secret line: {secret_line!r}"
        assert should_block is True
