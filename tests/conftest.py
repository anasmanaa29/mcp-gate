"""Shared pytest fixtures and synthetic test-token helpers for mcp-gate."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest


@pytest.fixture()
def sandbox_dirs(tmp_path: Path) -> tuple[Path, Path]:
    """Create isolated workspace and outside-workspace directories."""
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    (workspace / "notes.txt").write_text("safe workspace content\n", encoding="utf-8")
    (workspace / "sub").mkdir()
    (workspace / "sub" / "readme.md").write_text("# Subdir\n", encoding="utf-8")
    (outside / "secret.txt").write_text("outside sensitive file\n", encoding="utf-8")
    return workspace, outside


def make_synthetic_aws_key() -> str:
    """Build a synthetic AWS-shaped access key ID at runtime (never hardcoded)."""
    return "".join(["AK", "IA", "TEST", "0000", "1111", "2222"])


def make_synthetic_aws_secret() -> str:
    """Build a synthetic AWS secret assignment at runtime."""
    val = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0"
    return f"AWS_SECRET_ACCESS_KEY={val}"


def make_synthetic_github_pat() -> str:
    """Build a synthetic GitHub classic PAT at runtime."""
    return "gh" + "p_" + ("a1B2c3D4e5F6" * 3)


def make_synthetic_github_fine_pat() -> str:
    """Build a synthetic GitHub fine-grained PAT at runtime."""
    return "github" + "_pat_" + ("11AA22BB33CC_" * 4)


def make_synthetic_pem_key() -> str:
    """Build a synthetic PEM private key header/body at runtime."""
    header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    footer = "-----END " + "OPENSSH PRIVATE KEY-----"
    body = base64.b64encode(b"synthetic-not-a-real-key-material").decode("ascii")
    return f"{header}\n{body}\n{footer}"


def make_synthetic_vendor_key() -> str:
    """Build a synthetic OpenAI-shaped key at runtime."""
    return "sk-" + "proj-" + ("AbCdEfGhIjKlMnOpQrStUvWx" * 2)


def make_synthetic_jwt() -> str:
    """Build a synthetic 3-segment JWT string at runtime."""
    part1 = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    part2 = base64.urlsafe_b64encode(b'{"sub":"1234567890","role":"admin"}').decode("ascii").rstrip("=")
    part3 = "syntheticSignatureSegment12345"
    return f"{part1}.{part2}.{part3}"


def make_synthetic_db_uri() -> str:
    """Build a synthetic credentialed Postgres URI at runtime."""
    return "postgres" + "://appuser:" + "Sup3rS3cretPass!@" + "db.internal:5432/prod"


def make_synthetic_dotenv() -> str:
    """Build a synthetic .env secret assignment at runtime."""
    return "SERVICE_API_KEY=" + "synthetic_token_value_987654321"
