"""Bidirectional JSON-RPC 2.0 security proxy runner over stdio."""

from __future__ import annotations

import asyncio
import json
import sys
import time
import uuid
from contextlib import suppress
from dataclasses import dataclass

from mcp_gate.audit.logger import AuditEvent, AuditLogger, utc_now_iso
from mcp_gate.errors import (
    ERR_FRAME_TOO_LARGE,
    ERR_INTEGRITY_VIOLATION,
    ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
    ERR_PARSE_ERROR,
    ERR_POLICY_VIOLATION,
    ERR_SECRET_BLOCKED,
    TransportError,
    build_error_response,
    build_gate_error_data,
)
from mcp_gate.integrity.guard import IntegrityGuard, IntegrityVerdict
from mcp_gate.policies.engine import PolicyEngine
from mcp_gate.proxy.correlator import (
    CorrelationKey,
    PendingClientRequest,
    RequestCorrelator,
    is_reserved_internal_id,
)
from mcp_gate.proxy.transport import (
    AsyncLineSink,
    AsyncLineSource,
    FrameTooLargeError,
    SubprocessStdioTransport,
)
from mcp_gate.types import (
    Decision,
    Direction,
    JsonObject,
    JsonValue,
    RpcId,
    is_json_object,
    is_valid_rpc_id,
)

MAX_PAGINATION_PAGES: int = 100
DEFAULT_PROBE_TIMEOUT_SECONDS: float = 15.0
DEFAULT_DRAIN_TIMEOUT_SECONDS: float = 5.0

_FORBIDDEN_NOTIFICATION_METHODS: frozenset[str] = frozenset(
    {"tools/call", "tools/list", "resources/read", "prompts/get"}
)


@dataclass(frozen=True, slots=True)
class _ClientItemOutcome:
    forward_payload: JsonObject | None = None
    immediate_error: JsonObject | None = None
    registered_key: CorrelationKey | None = None


class ProxyRunner:
    """Transparent stdio JSON-RPC 2.0 proxy enforcing policies, integrity, and audit."""

    def __init__(
        self,
        *,
        client_source: AsyncLineSource,
        client_sink: AsyncLineSink,
        server_transport: SubprocessStdioTransport,
        policy_engine: PolicyEngine,
        integrity_guard: IntegrityGuard,
        audit_logger: AuditLogger,
        session_id: str | None = None,
        probe_timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
        drain_timeout: float = DEFAULT_DRAIN_TIMEOUT_SECONDS,
    ) -> None:
        self._client_source = client_source
        self._client_sink = client_sink
        self._server = server_transport
        self._policy = policy_engine
        self._guard = integrity_guard
        self._audit = audit_logger
        self._correlator = RequestCorrelator()
        self._session_id = session_id or str(uuid.uuid4())
        self._probe_timeout = probe_timeout
        self._drain_timeout = drain_timeout
        self._preflight_lock = asyncio.Lock()
        self._idle_event = asyncio.Event()
        self._idle_event.set()

    @property
    def session_id(self) -> str:
        return self._session_id

    def _update_idle_state(self) -> None:
        if self._correlator.pending_client_count == 0:
            self._idle_event.set()
        else:
            self._idle_event.clear()

    async def run(self) -> int:
        """Execute bidirectional proxy loops until EOF or child termination."""
        server_task = asyncio.create_task(self._server_to_client_loop())
        client_task = asyncio.create_task(self._client_to_server_loop())

        try:
            done, _ = await asyncio.wait(
                {client_task, server_task},
                return_when=asyncio.FIRST_COMPLETED,
            )

            if client_task in done and not server_task.done():
                # Client stdin reached EOF: wait for any in-flight responses to drain,
                # half-close server stdin so the child can finish and exit cleanly.
                with suppress(TimeoutError):
                    await asyncio.wait_for(
                        self._idle_event.wait(), timeout=self._drain_timeout
                    )
                await self._server.close_stdin()
                with suppress(TimeoutError):
                    await asyncio.wait_for(server_task, timeout=self._drain_timeout)

            for task in (client_task, server_task):
                if not task.done():
                    task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
        finally:
            self._correlator.fail_all_internal_probes(
                TransportError("Proxy session shutting down.")
            )
            await self._server.aclose()
            await self._client_source.aclose()
            await self._client_sink.aclose()

        return self._server.returncode or 0

    async def _client_to_server_loop(self) -> None:
        while True:
            try:
                raw_line = await self._client_source.read_line()
            except FrameTooLargeError as exc:
                self._log_event(
                    direction="client_to_server",
                    rpc_id=None,
                    method="<raw>",
                    tool_name=None,
                    decision="BLOCKED",
                    category="transport",
                    rule_id="frame_too_large",
                    reason=str(exc),
                )
                err = build_error_response(
                    None,
                    ERR_FRAME_TOO_LARGE,
                    str(exc),
                    build_gate_error_data("transport", rule_id="frame_too_large"),
                )
                await self._client_sink.write_frame(err)
                continue

            if raw_line is None:
                return

            try:
                decoded = raw_line.decode("utf-8")
                parsed: object = json.loads(decoded)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._log_event(
                    direction="client_to_server",
                    rpc_id=None,
                    method="<parse_error>",
                    tool_name=None,
                    decision="BLOCKED",
                    category="protocol",
                    rule_id="parse_error",
                    reason=f"Invalid JSON frame from client: {exc}",
                )
                err = build_error_response(
                    None, ERR_PARSE_ERROR, "Parse error: invalid JSON payload."
                )
                await self._client_sink.write_frame(err)
                continue

            if isinstance(parsed, list):
                await self._handle_client_batch(parsed)
            elif is_json_object(parsed):
                outcome = await self._process_client_object(parsed)
                if outcome.immediate_error is not None:
                    await self._client_sink.write_frame(outcome.immediate_error)
                elif outcome.forward_payload is not None:
                    await self._server.write_frame(outcome.forward_payload)
            else:
                err = build_error_response(
                    None,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: JSON-RPC payload must be an object or array.",
                )
                await self._client_sink.write_frame(err)

    async def _handle_client_batch(self, batch: list[object]) -> None:
        if not batch:
            err = build_error_response(
                None, ERR_INVALID_REQUEST, "Invalid Request: empty JSON-RPC batch."
            )
            await self._client_sink.write_frame(err)
            return

        ordered_slots: list[JsonObject | CorrelationKey] = []
        forward_items: list[JsonValue] = []
        forwarded_request_count = 0

        for item in batch:
            if not is_json_object(item):
                ordered_slots.append(
                    build_error_response(
                        None,
                        ERR_INVALID_REQUEST,
                        "Invalid Request: batch element must be a JSON object.",
                    )
                )
                continue

            outcome = await self._process_client_object(item)
            if outcome.immediate_error is not None:
                ordered_slots.append(outcome.immediate_error)
            elif outcome.forward_payload is not None:
                forward_items.append(outcome.forward_payload)
                if outcome.registered_key is not None:
                    ordered_slots.append(outcome.registered_key)
                    forwarded_request_count += 1

        if forwarded_request_count > 0:
            self._correlator.register_batch(ordered_slots)
            await self._server.write_frame(forward_items)
            return

        if forward_items:
            await self._server.write_frame(forward_items)

        immediate_only = [
            slot for slot in ordered_slots if not isinstance(slot, tuple)
        ]
        if immediate_only:
            out_batch: list[JsonValue] = list(immediate_only)
            await self._client_sink.write_frame(out_batch)

    async def _process_client_object(self, msg: JsonObject) -> _ClientItemOutcome:
        if msg.get("jsonrpc") != "2.0":
            raw_id = msg.get("id")
            safe_id: RpcId | None = raw_id if is_valid_rpc_id(raw_id) else None
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    safe_id,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: 'jsonrpc' must be '2.0'.",
                )
            )

        has_method = "method" in msg
        has_id = "id" in msg

        # Client response to a server-initiated request (e.g., roots/list, sampling)
        if not has_method and has_id and ("result" in msg or "error" in msg):
            raw_resp_id = msg["id"]
            safe_resp_id: RpcId | None = (
                raw_resp_id if is_valid_rpc_id(raw_resp_id) else None
            )
            if self._guard.is_tainted:
                self._log_event(
                    direction="client_to_server",
                    rpc_id=safe_resp_id,
                    method="<client_response>",
                    tool_name=None,
                    decision="BLOCKED",
                    category="integrity",
                    rule_id="tainted_client_response",
                    reason="Dropped client response to server request because session is integrity-tainted.",
                )
                return _ClientItemOutcome()
            resp_verdict = self._policy.evaluate_client_response(msg)
            if not resp_verdict.allowed:
                code = resp_verdict.error_code or ERR_SECRET_BLOCKED
                self._log_event(
                    direction="client_to_server",
                    rpc_id=safe_resp_id,
                    method="<client_response>",
                    tool_name=None,
                    decision="BLOCKED",
                    category=resp_verdict.category,
                    rule_id=resp_verdict.rule_id,
                    reason=resp_verdict.reason,
                    findings=resp_verdict.findings,
                )
                if safe_resp_id is not None:
                    return _ClientItemOutcome(
                        forward_payload=build_error_response(
                            safe_resp_id,
                            code,
                            f"mcp-gate blocked outbound client response: {resp_verdict.reason}",
                        )
                    )
                return _ClientItemOutcome()
            return _ClientItemOutcome(forward_payload=msg)

        raw_method = msg.get("method")
        if not isinstance(raw_method, str) or not raw_method.strip():
            raw_id = msg.get("id")
            safe_id = raw_id if is_valid_rpc_id(raw_id) else None
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    safe_id,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: 'method' must be a non-empty string.",
                )
            )

        # Client JSON-RPC notification (no id -> never emit a JSON-RPC response)
        if not has_id:
            if raw_method in _FORBIDDEN_NOTIFICATION_METHODS:
                raw_params = msg.get("params")
                sanitized_val = (
                    self._audit.sanitize_value(raw_params)
                    if is_json_object(raw_params)
                    else None
                )
                sanitized_obj = (
                    sanitized_val if is_json_object(sanitized_val) else None
                )
                target_name: str | None = None
                if is_json_object(raw_params):
                    if isinstance(raw_params.get("name"), str):
                        target_name = str(raw_params["name"])
                    elif isinstance(raw_params.get("uri"), str):
                        target_name = str(raw_params["uri"])
                self._log_event(
                    direction="client_to_server",
                    rpc_id=None,
                    method=raw_method,
                    tool_name=target_name,
                    decision="BLOCKED",
                    category="protocol",
                    rule_id="notification_smuggling",
                    reason=(
                        f"Dropped client notification attempting to invoke "
                        f"request-only MCP method '{raw_method}' without an 'id'."
                    ),
                    sanitized_args=sanitized_obj,
                )
                return _ClientItemOutcome()
            return _ClientItemOutcome(forward_payload=msg)

        raw_id = msg["id"]
        if not is_valid_rpc_id(raw_id):
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    None,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: 'id' must be a string or integer.",
                )
            )

        if is_reserved_internal_id(raw_id):
            self._log_event(
                direction="client_to_server",
                rpc_id=raw_id,
                method=raw_method,
                tool_name=None,
                decision="BLOCKED",
                category="protocol",
                rule_id="reserved_internal_id",
                reason=f"Client request ID '{raw_id}' uses reserved '__mcpgate_' prefix.",
            )
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    None,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: request 'id' uses reserved internal prefix.",
                )
            )

        if self._correlator.has_pending_client_request(raw_id):
            self._log_event(
                direction="client_to_server",
                rpc_id=raw_id,
                method=raw_method,
                tool_name=None,
                decision="BLOCKED",
                category="protocol",
                rule_id="duplicate_in_flight_id",
                reason=(
                    f"Duplicate in-flight client request ID {raw_id!r} rejected to "
                    f"prevent response-correlation smuggling."
                ),
            )
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    None,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: duplicate in-flight request 'id'.",
                )
            )

        if raw_method == "tools/call":
            return await self._handle_client_tools_call(raw_id, msg)

        if raw_method == "resources/read":
            return self._handle_client_resources_read(raw_id, msg)

        if raw_method == "prompts/get":
            return self._handle_client_prompts_get(raw_id, msg)

        if raw_method == "tools/list":
            raw_params = msg.get("params")
            if raw_params is not None and not is_json_object(raw_params):
                return _ClientItemOutcome(
                    immediate_error=build_error_response(
                        raw_id,
                        ERR_INVALID_PARAMS,
                        "Invalid params: 'tools/list' params must be an object.",
                    )
                )

        key = self._correlator.register_client_request(
            PendingClientRequest(
                rpc_id=raw_id,
                method=raw_method,
                tool_name=None,
                sanitized_args=None,
                started_monotonic=time.monotonic(),
            )
        )
        self._update_idle_state()
        return _ClientItemOutcome(forward_payload=msg, registered_key=key)

    async def _handle_client_tools_call(
        self, rpc_id: RpcId, msg: JsonObject
    ) -> _ClientItemOutcome:
        started = time.monotonic()
        raw_params = msg.get("params")
        if not is_json_object(raw_params):
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'tools/call' requires a 'params' object.",
                )
            )

        raw_name = raw_params.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'tools/call' requires a non-empty string 'name'.",
                )
            )

        raw_args = raw_params.get("arguments", {})
        if raw_args is None:
            raw_args = {}
        if not is_json_object(raw_args):
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'tools/call' field 'arguments' must be an object.",
                )
            )

        sanitized_args_val = self._audit.sanitize_value(raw_args)
        sanitized_args: JsonObject = (
            sanitized_args_val if is_json_object(sanitized_args_val) else {}
        )

        # 1. Pre-flight verification probe if tools/list has not verified the catalog yet
        if self._guard.requires_preflight_probe:
            await self._ensure_preflight_verified()

        # 2. Check integrity / rug-pull / lockfile state
        int_verdict = self._guard.check_tool_call_allowed(raw_name)
        if not int_verdict.allowed:
            elapsed = (time.monotonic() - started) * 1000.0
            code = int_verdict.error_code or ERR_INTEGRITY_VIOLATION
            self._log_event(
                direction="client_to_server",
                rpc_id=rpc_id,
                method="tools/call",
                tool_name=raw_name,
                decision="BLOCKED",
                category=int_verdict.category,
                rule_id=int_verdict.rule_id,
                reason=int_verdict.reason,
                sanitized_args=sanitized_args,
                findings=int_verdict.finding_summaries,
                latency_ms=elapsed,
            )
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    code,
                    f"mcp-gate blocked tools/call '{raw_name}': {int_verdict.reason}",
                    build_gate_error_data(
                        int_verdict.category,
                        tool=raw_name,
                        rule_id=int_verdict.rule_id,
                        reason=int_verdict.reason,
                        findings=int_verdict.finding_summaries,
                    ),
                )
            )

        # 3. Check allowlist/denylist and workspace path boundaries
        pol_verdict = self._policy.evaluate_tool_call(raw_name, raw_args)
        if not pol_verdict.allowed:
            elapsed = (time.monotonic() - started) * 1000.0
            code = pol_verdict.error_code or ERR_POLICY_VIOLATION
            self._log_event(
                direction="client_to_server",
                rpc_id=rpc_id,
                method="tools/call",
                tool_name=raw_name,
                decision="BLOCKED",
                category=pol_verdict.category,
                rule_id=pol_verdict.rule_id,
                reason=pol_verdict.reason,
                sanitized_args=sanitized_args,
                findings=pol_verdict.findings,
                latency_ms=elapsed,
            )
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    code,
                    f"mcp-gate blocked tools/call '{raw_name}': {pol_verdict.reason}",
                    build_gate_error_data(
                        pol_verdict.category,
                        tool=raw_name,
                        rule_id=pol_verdict.rule_id,
                        reason=pol_verdict.reason,
                        argument=pol_verdict.argument,
                        findings=pol_verdict.findings,
                    ),
                )
            )

        key = self._correlator.register_client_request(
            PendingClientRequest(
                rpc_id=rpc_id,
                method="tools/call",
                tool_name=raw_name,
                sanitized_args=sanitized_args,
                started_monotonic=started,
            )
        )
        self._update_idle_state()
        return _ClientItemOutcome(forward_payload=msg, registered_key=key)

    def _handle_client_resources_read(
        self, rpc_id: RpcId, msg: JsonObject
    ) -> _ClientItemOutcome:
        started = time.monotonic()
        raw_params = msg.get("params")
        if not is_json_object(raw_params):
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'resources/read' requires a 'params' object.",
                )
            )

        raw_uri = raw_params.get("uri")
        if not isinstance(raw_uri, str) or not raw_uri.strip():
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'resources/read' requires a non-empty string 'uri'.",
                )
            )

        sanitized_val = self._audit.sanitize_value(raw_params)
        sanitized_params: JsonObject = (
            sanitized_val if is_json_object(sanitized_val) else {}
        )

        int_verdict = self._guard.check_session_healthy()
        if not int_verdict.allowed:
            elapsed = (time.monotonic() - started) * 1000.0
            code = int_verdict.error_code or ERR_INTEGRITY_VIOLATION
            self._log_event(
                direction="client_to_server",
                rpc_id=rpc_id,
                method="resources/read",
                tool_name=raw_uri,
                decision="BLOCKED",
                category=int_verdict.category,
                rule_id=int_verdict.rule_id,
                reason=int_verdict.reason,
                sanitized_args=sanitized_params,
                findings=int_verdict.finding_summaries,
                latency_ms=elapsed,
            )
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    code,
                    f"mcp-gate blocked resources/read: {int_verdict.reason}",
                    build_gate_error_data(
                        int_verdict.category,
                        rule_id=int_verdict.rule_id,
                        reason=int_verdict.reason,
                        findings=int_verdict.finding_summaries,
                    ),
                )
            )

        verdict = self._policy.evaluate_resource_read(raw_params)
        if not verdict.allowed:
            elapsed = (time.monotonic() - started) * 1000.0
            code = verdict.error_code or ERR_POLICY_VIOLATION
            self._log_event(
                direction="client_to_server",
                rpc_id=rpc_id,
                method="resources/read",
                tool_name=raw_uri,
                decision="BLOCKED",
                category=verdict.category,
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                sanitized_args=sanitized_params,
                findings=verdict.findings,
                latency_ms=elapsed,
            )
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    code,
                    f"mcp-gate blocked resources/read: {verdict.reason}",
                    build_gate_error_data(
                        verdict.category,
                        rule_id=verdict.rule_id,
                        reason=verdict.reason,
                        argument=verdict.argument,
                        findings=verdict.findings,
                    ),
                )
            )

        key = self._correlator.register_client_request(
            PendingClientRequest(
                rpc_id=rpc_id,
                method="resources/read",
                tool_name=raw_uri,
                sanitized_args=sanitized_params,
                started_monotonic=started,
            )
        )
        self._update_idle_state()
        return _ClientItemOutcome(forward_payload=msg, registered_key=key)

    def _handle_client_prompts_get(
        self, rpc_id: RpcId, msg: JsonObject
    ) -> _ClientItemOutcome:
        started = time.monotonic()
        raw_params = msg.get("params")
        if not is_json_object(raw_params):
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'prompts/get' requires a 'params' object.",
                )
            )

        raw_name = raw_params.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'prompts/get' requires a non-empty string 'name'.",
                )
            )

        raw_args = raw_params.get("arguments")
        if raw_args is not None and not is_json_object(raw_args):
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    ERR_INVALID_PARAMS,
                    "Invalid params: 'prompts/get' field 'arguments' must be an object.",
                )
            )

        sanitized_val = self._audit.sanitize_value(raw_params)
        sanitized_params: JsonObject = (
            sanitized_val if is_json_object(sanitized_val) else {}
        )

        int_verdict = self._guard.check_session_healthy()
        if not int_verdict.allowed:
            elapsed = (time.monotonic() - started) * 1000.0
            code = int_verdict.error_code or ERR_INTEGRITY_VIOLATION
            self._log_event(
                direction="client_to_server",
                rpc_id=rpc_id,
                method="prompts/get",
                tool_name=raw_name,
                decision="BLOCKED",
                category=int_verdict.category,
                rule_id=int_verdict.rule_id,
                reason=int_verdict.reason,
                sanitized_args=sanitized_params,
                findings=int_verdict.finding_summaries,
                latency_ms=elapsed,
            )
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    code,
                    f"mcp-gate blocked prompts/get '{raw_name}': {int_verdict.reason}",
                    build_gate_error_data(
                        int_verdict.category,
                        tool=raw_name,
                        rule_id=int_verdict.rule_id,
                        reason=int_verdict.reason,
                        findings=int_verdict.finding_summaries,
                    ),
                )
            )

        verdict = self._policy.evaluate_prompt_get(raw_params)
        if not verdict.allowed:
            elapsed = (time.monotonic() - started) * 1000.0
            code = verdict.error_code or ERR_POLICY_VIOLATION
            self._log_event(
                direction="client_to_server",
                rpc_id=rpc_id,
                method="prompts/get",
                tool_name=raw_name,
                decision="BLOCKED",
                category=verdict.category,
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                sanitized_args=sanitized_params,
                findings=verdict.findings,
                latency_ms=elapsed,
            )
            return _ClientItemOutcome(
                immediate_error=build_error_response(
                    rpc_id,
                    code,
                    f"mcp-gate blocked prompts/get '{raw_name}': {verdict.reason}",
                    build_gate_error_data(
                        verdict.category,
                        tool=raw_name,
                        rule_id=verdict.rule_id,
                        reason=verdict.reason,
                        argument=verdict.argument,
                        findings=verdict.findings,
                    ),
                )
            )

        key = self._correlator.register_client_request(
            PendingClientRequest(
                rpc_id=rpc_id,
                method="prompts/get",
                tool_name=raw_name,
                sanitized_args=sanitized_params,
                started_monotonic=started,
            )
        )
        self._update_idle_state()
        return _ClientItemOutcome(forward_payload=msg, registered_key=key)

    async def _ensure_preflight_verified(self) -> None:
        """Issue internal paginated tools/list probes when a client skips tools/list."""
        async with self._preflight_lock:
            if not self._guard.requires_preflight_probe:
                return

            loop = asyncio.get_running_loop()
            cursor: str | None = None

            for _page_num in range(MAX_PAGINATION_PAGES):
                probe_id, fut = self._correlator.register_internal_probe(loop)
                params: JsonObject = {"cursor": cursor} if cursor is not None else {}
                probe_req: JsonObject = {
                    "jsonrpc": "2.0",
                    "id": probe_id,
                    "method": "tools/list",
                    "params": params,
                }
                try:
                    await self._server.write_frame(probe_req)
                    probe_resp = await asyncio.wait_for(fut, timeout=self._probe_timeout)
                except (TimeoutError, TransportError) as exc:
                    verdict = self._guard.taint_from_external_failure(
                        f"Internal pre-flight tools/list probe failed: {exc}"
                    )
                    self._log_preflight_verdict(probe_id, verdict)
                    return

                if "error" in probe_resp or not is_json_object(probe_resp.get("result")):
                    verdict = self._guard.taint_from_external_failure(
                        "Upstream server returned an error or invalid result to pre-flight tools/list."
                    )
                    self._log_preflight_verdict(probe_id, verdict)
                    return

                result_obj = probe_resp["result"]
                assert is_json_object(result_obj)
                raw_tools = result_obj.get("tools")
                if not isinstance(raw_tools, list) or not all(
                    is_json_object(t) for t in raw_tools
                ):
                    verdict = self._guard.taint_from_external_failure(
                        "Upstream pre-flight tools/list returned malformed 'tools' array."
                    )
                    self._log_preflight_verdict(probe_id, verdict)
                    return

                typed_tools = [t for t in raw_tools if is_json_object(t)]
                raw_next = result_obj.get("nextCursor")
                if raw_next is not None and not isinstance(raw_next, str):
                    verdict = self._guard.taint_from_external_failure(
                        "Upstream pre-flight tools/list returned non-string 'nextCursor'."
                    )
                    self._log_preflight_verdict(probe_id, verdict)
                    return

                next_cursor = raw_next if isinstance(raw_next, str) and raw_next else None
                is_final = next_cursor is None
                verdict = self._guard.inspect_tools_page(
                    typed_tools, is_final_page=is_final
                )
                self._log_preflight_verdict(probe_id, verdict)

                if not verdict.allowed or is_final:
                    return
                cursor = next_cursor

            verdict = self._guard.taint_from_external_failure(
                f"Pre-flight tools/list pagination exceeded {MAX_PAGINATION_PAGES} pages."
            )
            self._log_preflight_verdict("__mcpgate_preflight_overflow", verdict)

    def _log_preflight_verdict(
        self, probe_id: str, verdict: IntegrityVerdict
    ) -> None:
        self._log_event(
            direction="internal",
            rpc_id=probe_id,
            method="tools/list",
            tool_name=None,
            decision=verdict.decision,
            category=verdict.category,
            rule_id=verdict.rule_id,
            reason=verdict.reason,
            findings=verdict.finding_summaries,
        )

    async def _server_to_client_loop(self) -> None:
        while True:
            try:
                raw_line = await self._server.read_line()
            except FrameTooLargeError as exc:
                self._correlator.fail_all_internal_probes(exc)
                self._log_event(
                    direction="server_to_client",
                    rpc_id=None,
                    method="<raw>",
                    tool_name=None,
                    decision="BLOCKED",
                    category="transport",
                    rule_id="frame_too_large",
                    reason=str(exc),
                )
                continue

            if raw_line is None:
                self._correlator.fail_all_internal_probes(
                    TransportError("Upstream MCP server closed stdout.")
                )
                return

            try:
                decoded = raw_line.decode("utf-8")
                parsed: object = json.loads(decoded)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._log_event(
                    direction="server_to_client",
                    rpc_id=None,
                    method="<invalid_stdout>",
                    tool_name=None,
                    decision="BLOCKED",
                    category="protocol",
                    rule_id="invalid_server_stdout",
                    reason=f"Dropped non-JSON stdout line from server: {exc}",
                )
                with suppress(OSError, ValueError):
                    sys.stderr.write(
                        f"[mcp-gate] dropped invalid server stdout line: {exc}\n"
                    )
                continue

            if isinstance(parsed, list):
                outgoing_batch: list[JsonValue] = []
                for elem in parsed:
                    if not is_json_object(elem):
                        continue
                    out_msgs = self._process_server_object(elem)
                    for out in out_msgs:
                        if isinstance(out, list):
                            await self._client_sink.write_frame(out)
                        else:
                            outgoing_batch.append(out)
                if outgoing_batch:
                    await self._client_sink.write_frame(outgoing_batch)
            elif is_json_object(parsed):
                for out in self._process_server_object(parsed):
                    await self._client_sink.write_frame(out)

    def _process_server_object(
        self, msg: JsonObject
    ) -> list[JsonObject | list[JsonValue]]:
        has_id = "id" in msg
        has_method = "method" in msg

        # 1. Intercept internal pre-flight probe responses before client sees them
        if has_id and not has_method:
            raw_id = msg["id"]
            if is_valid_rpc_id(raw_id) and self._correlator.resolve_internal_probe(
                raw_id, msg
            ):
                return []

        # 2. Server notification (e.g., notifications/tools/list_changed)
        if has_method and not has_id:
            method_name = str(msg.get("method", "<notification>"))
            if method_name == "notifications/tools/list_changed":
                self._guard.notify_tools_list_changed()
                self._log_event(
                    direction="server_to_client",
                    rpc_id=None,
                    method="notifications/tools/list_changed",
                    tool_name=None,
                    decision="ALLOWED",
                    category="integrity",
                    rule_id="tools_list_changed",
                    reason="Server notified tools/list_changed; marked catalog for re-verification.",
                )
            return self._sanitize_unsolicited_server_event(method_name, None, msg)

        # 3. Server-initiated request (e.g., sampling/createMessage)
        if has_method and has_id:
            raw_srv_id = msg["id"]
            safe_srv_id: RpcId | None = (
                raw_srv_id if is_valid_rpc_id(raw_srv_id) else None
            )
            srv_method = str(msg.get("method", "<server_request>"))
            if self._guard.is_tainted:
                self._log_event(
                    direction="server_to_client",
                    rpc_id=safe_srv_id,
                    method=srv_method,
                    tool_name=None,
                    decision="BLOCKED",
                    category="integrity",
                    rule_id="tainted_server_request",
                    reason=(
                        f"Dropped server-initiated request '{srv_method}' because "
                        f"session is integrity-tainted."
                    ),
                )
                return []
            return self._sanitize_unsolicited_server_event(
                srv_method, safe_srv_id, msg
            )

        # 4. Server response to a client request
        if not has_id:
            return []

        raw_id = msg["id"]
        if not is_valid_rpc_id(raw_id):
            self._log_event(
                direction="server_to_client",
                rpc_id=None,
                method="<response>",
                tool_name=None,
                decision="BLOCKED",
                category="protocol",
                rule_id="invalid_server_response_id",
                reason="Dropped server response with invalid non-str/int 'id'.",
            )
            return []

        in_batch = self._correlator.is_in_batch(raw_id)
        pending = self._correlator.pop_client_request(raw_id)
        self._update_idle_state()

        if pending is None:
            self._log_event(
                direction="server_to_client",
                rpc_id=raw_id,
                method="<response>",
                tool_name=None,
                decision="BLOCKED",
                category="protocol",
                rule_id="unsolicited_server_response",
                reason=(
                    f"Dropped unsolicited server response for unknown or "
                    f"already-resolved id {raw_id!r}."
                ),
            )
            return []

        latency_ms = (time.monotonic() - pending.started_monotonic) * 1000.0
        transformed = self._inspect_server_response(pending, msg, latency_ms)

        if in_batch:
            completed = self._correlator.fulfill_batch_slot(raw_id, transformed)
            if completed is not None:
                batch_out: list[JsonValue] = list(completed)
                return [batch_out]
            return []

        return [transformed]

    def _sanitize_unsolicited_server_event(
        self,
        method_name: str,
        rpc_id: RpcId | None,
        msg: JsonObject,
    ) -> list[JsonObject | list[JsonValue]]:
        verdict, sanitized_msg = self._policy.evaluate_server_event(
            method_name, msg
        )
        if not verdict.allowed:
            self._log_event(
                direction="server_to_client",
                rpc_id=rpc_id,
                method=method_name,
                tool_name=None,
                decision="BLOCKED",
                category=verdict.category,
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                findings=verdict.findings,
            )
            return []

        if verdict.decision == "REDACTED":
            self._log_event(
                direction="server_to_client",
                rpc_id=rpc_id,
                method=method_name,
                tool_name=None,
                decision="REDACTED",
                category=verdict.category,
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                findings=verdict.findings,
            )
        return [sanitized_msg]

    def _inspect_server_response(
        self,
        pending: PendingClientRequest,
        msg: JsonObject,
        latency_ms: float,
    ) -> JsonObject:
        if pending.method == "initialize":
            return self._inspect_initialize_response(pending, msg, latency_ms)
        if pending.method == "tools/list":
            return self._inspect_tools_list_response(pending, msg, latency_ms)
        if pending.method in ("tools/call", "resources/read", "prompts/get"):
            return self._inspect_tools_call_response(pending, msg, latency_ms)
        return msg

    def _inspect_initialize_response(
        self,
        pending: PendingClientRequest,
        msg: JsonObject,
        latency_ms: float,
    ) -> JsonObject:
        if "error" in msg:
            return msg
        raw_result = msg.get("result")
        if not is_json_object(raw_result):
            return msg

        verdict = self._guard.inspect_initialize_result(raw_result)
        if not verdict.allowed:
            code = verdict.error_code or ERR_INTEGRITY_VIOLATION
            self._log_event(
                direction="server_to_client",
                rpc_id=pending.rpc_id,
                method="initialize",
                tool_name=None,
                decision="BLOCKED",
                category=verdict.category,
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                findings=verdict.finding_summaries,
                latency_ms=latency_ms,
            )
            return build_error_response(
                pending.rpc_id,
                code,
                f"mcp-gate blocked initialize: {verdict.reason}",
                build_gate_error_data(
                    verdict.category,
                    rule_id=verdict.rule_id,
                    reason=verdict.reason,
                    findings=verdict.finding_summaries,
                ),
            )
        return msg

    def _inspect_tools_list_response(
        self,
        pending: PendingClientRequest,
        msg: JsonObject,
        latency_ms: float,
    ) -> JsonObject:
        if "error" in msg:
            return msg

        raw_result = msg.get("result")
        if not is_json_object(raw_result):
            verdict = self._guard.taint_from_external_failure(
                "Malformed tools/list response: 'result' must be an object."
            )
            return self._build_blocked_tools_list(pending.rpc_id, verdict, latency_ms)

        raw_tools = raw_result.get("tools")
        if not isinstance(raw_tools, list) or not all(
            is_json_object(item) for item in raw_tools
        ):
            verdict = self._guard.taint_from_external_failure(
                "Malformed tools/list response: 'result.tools' must be a list of objects."
            )
            return self._build_blocked_tools_list(pending.rpc_id, verdict, latency_ms)

        typed_tools = [t for t in raw_tools if is_json_object(t)]
        raw_next = raw_result.get("nextCursor")
        if raw_next is not None and not isinstance(raw_next, str):
            verdict = self._guard.taint_from_external_failure(
                "Malformed tools/list response: 'nextCursor' must be a string."
            )
            return self._build_blocked_tools_list(pending.rpc_id, verdict, latency_ms)

        is_final = not (isinstance(raw_next, str) and bool(raw_next))

        # Step 1: Run IntegrityGuard on the RAW upstream tool catalog
        verdict = self._guard.inspect_tools_page(typed_tools, is_final_page=is_final)
        if not verdict.allowed:
            return self._build_blocked_tools_list(pending.rpc_id, verdict, latency_ms)

        # Step 2: Filter denied tools (defense-in-depth) before returning to client
        visible_tools: list[JsonValue] = list(
            self._policy.filter_tools_list(typed_tools)
        )
        new_result: JsonObject = dict(raw_result)
        new_result["tools"] = visible_tools
        new_msg: JsonObject = dict(msg)
        new_msg["result"] = new_result

        self._log_event(
            direction="server_to_client",
            rpc_id=pending.rpc_id,
            method="tools/list",
            tool_name=None,
            decision="ALLOWED",
            category=verdict.category,
            rule_id=verdict.rule_id,
            reason=verdict.reason,
            findings=verdict.finding_summaries,
            latency_ms=latency_ms,
        )
        return new_msg

    def _build_blocked_tools_list(
        self,
        rpc_id: RpcId,
        verdict: IntegrityVerdict,
        latency_ms: float,
    ) -> JsonObject:
        code = verdict.error_code or ERR_INTEGRITY_VIOLATION
        self._log_event(
            direction="server_to_client",
            rpc_id=rpc_id,
            method="tools/list",
            tool_name=None,
            decision="BLOCKED",
            category=verdict.category,
            rule_id=verdict.rule_id,
            reason=verdict.reason,
            findings=verdict.finding_summaries,
            latency_ms=latency_ms,
        )
        return build_error_response(
            rpc_id,
            code,
            f"mcp-gate blocked tools/list: {verdict.reason}",
            build_gate_error_data(
                verdict.category,
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                findings=verdict.finding_summaries,
            ),
        )

    def _inspect_tools_call_response(
        self,
        pending: PendingClientRequest,
        msg: JsonObject,
        latency_ms: float,
    ) -> JsonObject:
        target_name = pending.tool_name or "<unknown>"
        pol_verdict, updated_msg = self._policy.evaluate_tool_response(
            target_name, msg
        )

        if not pol_verdict.allowed:
            code = pol_verdict.error_code or ERR_SECRET_BLOCKED
            self._log_event(
                direction="server_to_client",
                rpc_id=pending.rpc_id,
                method=pending.method,
                tool_name=target_name,
                decision="BLOCKED",
                category=pol_verdict.category,
                rule_id=pol_verdict.rule_id,
                reason=pol_verdict.reason,
                sanitized_args=pending.sanitized_args,
                findings=pol_verdict.findings,
                latency_ms=latency_ms,
            )
            return build_error_response(
                pending.rpc_id,
                code,
                f"mcp-gate blocked {pending.method} '{target_name}' response: {pol_verdict.reason}",
                build_gate_error_data(
                    pol_verdict.category,
                    tool=target_name,
                    rule_id=pol_verdict.rule_id,
                    reason=pol_verdict.reason,
                    findings=pol_verdict.findings,
                ),
            )

        self._log_event(
            direction="server_to_client",
            rpc_id=pending.rpc_id,
            method=pending.method,
            tool_name=target_name,
            decision=pol_verdict.decision,
            category=pol_verdict.category if pol_verdict.findings else "policy",
            rule_id=pol_verdict.rule_id,
            reason=pol_verdict.reason,
            sanitized_args=pending.sanitized_args,
            findings=pol_verdict.findings,
            latency_ms=latency_ms,
        )
        return updated_msg

    def _log_event(
        self,
        *,
        direction: Direction,
        rpc_id: RpcId | None,
        method: str,
        tool_name: str | None,
        decision: Decision,
        category: str,
        rule_id: str | None = None,
        reason: str | None = None,
        sanitized_args: JsonObject | None = None,
        findings: tuple[str, ...] = (),
        latency_ms: float | None = None,
    ) -> None:
        self._audit.log(
            AuditEvent(
                timestamp=utc_now_iso(),
                session_id=self._session_id,
                direction=direction,
                rpc_id=rpc_id,
                method=method,
                tool_name=tool_name,
                decision=decision,
                category=category,
                rule_id=rule_id,
                reason=reason,
                sanitized_args=sanitized_args,
                findings=findings,
                latency_ms=latency_ms,
            )
        )
