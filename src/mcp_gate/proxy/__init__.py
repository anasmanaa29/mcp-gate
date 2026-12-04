"""Stdio JSON-RPC 2.0 proxy transport, request correlation, and session runner."""

from __future__ import annotations

from mcp_gate.proxy.correlator import (
    INTERNAL_ID_PREFIX,
    PREFLIGHT_ID_PREFIX,
    CorrelationKey,
    PendingClientRequest,
    RequestCorrelator,
    is_reserved_internal_id,
    make_correlation_key,
)
from mcp_gate.proxy.lock_client import DiscoveredCatalog, discover_server_tools
from mcp_gate.proxy.runner import ProxyRunner
from mcp_gate.proxy.transport import (
    DEFAULT_MAX_FRAME_BYTES,
    AsyncLineSink,
    AsyncLineSource,
    FrameTooLargeError,
    SubprocessStdioTransport,
    ThreadedBinaryLineSink,
    ThreadedBinaryLineSource,
    serialize_jsonrpc_frame,
)

__all__ = [
    "DEFAULT_MAX_FRAME_BYTES",
    "INTERNAL_ID_PREFIX",
    "PREFLIGHT_ID_PREFIX",
    "AsyncLineSink",
    "AsyncLineSource",
    "CorrelationKey",
    "DiscoveredCatalog",
    "FrameTooLargeError",
    "PendingClientRequest",
    "ProxyRunner",
    "RequestCorrelator",
    "SubprocessStdioTransport",
    "ThreadedBinaryLineSink",
    "ThreadedBinaryLineSource",
    "discover_server_tools",
    "is_reserved_internal_id",
    "make_correlation_key",
    "serialize_jsonrpc_frame",
]
