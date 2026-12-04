"""Built-in live attack and defense demonstration for mcp-gate."""

from __future__ import annotations

from mcp_gate.demo.scenario import run_demo
from mcp_gate.demo.vulnerable_server import VulnerableDemoServer

__all__ = [
    "VulnerableDemoServer",
    "run_demo",
]
