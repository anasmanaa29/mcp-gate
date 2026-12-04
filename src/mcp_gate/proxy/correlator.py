"""Typed JSON-RPC 2.0 request/response correlation, batch aggregation, and probe IDs."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import TypeAlias

from mcp_gate.types import JsonObject, RpcId

INTERNAL_ID_PREFIX = "__mcpgate_"
PREFLIGHT_ID_PREFIX = "__mcpgate_preflight_"

CorrelationKey: TypeAlias = tuple[str, str | int]


def make_correlation_key(rpc_id: RpcId) -> CorrelationKey:
    """Create a type-tagged key so JSON `1` (int) and `"1"` (str) never collide."""
    if isinstance(rpc_id, str):
        return ("str", rpc_id)
    return ("int", int(rpc_id))


def is_reserved_internal_id(rpc_id: RpcId) -> bool:
    """Return True if rpc_id uses mcp-gate's private internal ID namespace."""
    return isinstance(rpc_id, str) and rpc_id.startswith(INTERNAL_ID_PREFIX)


@dataclass(frozen=True, slots=True)
class PendingClientRequest:
    """Metadata tracked for an in-flight client-to-server JSON-RPC request."""

    rpc_id: RpcId
    method: str
    tool_name: str | None
    sanitized_args: JsonObject | None
    started_monotonic: float


@dataclass(slots=True)
class _PendingBatch:
    """Tracks ordered response slots for a client JSON-RPC batch request."""

    slots: list[JsonObject | None]
    key_to_slot: dict[CorrelationKey, int]
    remaining_keys: set[CorrelationKey] = field(default_factory=set)

    def resolve_slot(
        self, key: CorrelationKey, response: JsonObject
    ) -> list[JsonObject] | None:
        slot_idx = self.key_to_slot.get(key)
        if slot_idx is None or key not in self.remaining_keys:
            return None
        self.slots[slot_idx] = response
        self.remaining_keys.remove(key)
        if not self.remaining_keys:
            return [item for item in self.slots if item is not None]
        return None


class RequestCorrelator:
    """Correlates multiplexed JSON-RPC responses with client requests and internal probes."""

    def __init__(self) -> None:
        self._pending_requests: dict[CorrelationKey, PendingClientRequest] = {}
        self._key_to_batch: dict[CorrelationKey, _PendingBatch] = {}
        self._internal_probes: dict[str, asyncio.Future[JsonObject]] = {}
        self._preflight_counter = 0

    @property
    def pending_client_count(self) -> int:
        return len(self._pending_requests)

    def next_preflight_id(self) -> str:
        """Generate a unique namespaced ID for internal pre-flight tools/list probes."""
        self._preflight_counter += 1
        return f"{PREFLIGHT_ID_PREFIX}{self._preflight_counter}"

    def register_internal_probe(
        self, loop: asyncio.AbstractEventLoop
    ) -> tuple[str, asyncio.Future[JsonObject]]:
        probe_id = self.next_preflight_id()
        fut: asyncio.Future[JsonObject] = loop.create_future()
        self._internal_probes[probe_id] = fut
        return probe_id, fut

    def resolve_internal_probe(self, rpc_id: RpcId, message: JsonObject) -> bool:
        """Fulfill a pending internal probe if rpc_id matches; return True if consumed."""
        if not isinstance(rpc_id, str):
            return False
        fut = self._internal_probes.pop(rpc_id, None)
        if fut is None:
            return False
        if not fut.done():
            fut.set_result(message)
        return True

    def fail_all_internal_probes(self, exc: Exception) -> None:
        """Fail any in-flight internal probes on upstream EOF or transport failure."""
        probes = list(self._internal_probes.values())
        self._internal_probes.clear()
        for fut in probes:
            if not fut.done():
                fut.set_exception(exc)

    def has_pending_client_request(self, rpc_id: RpcId) -> bool:
        """Return True if an in-flight client request already owns rpc_id."""
        return make_correlation_key(rpc_id) in self._pending_requests

    def register_client_request(self, req: PendingClientRequest) -> CorrelationKey:
        key = make_correlation_key(req.rpc_id)
        if key in self._pending_requests:
            raise ValueError(f"Duplicate in-flight client request ID: {req.rpc_id!r}")
        self._pending_requests[key] = req
        return key

    def pop_client_request(self, rpc_id: RpcId) -> PendingClientRequest | None:
        key = make_correlation_key(rpc_id)
        return self._pending_requests.pop(key, None)

    def register_batch(
        self,
        ordered_slots: list[JsonObject | CorrelationKey],
    ) -> None:
        """Register a batch containing immediate local errors and pending forwarded keys."""
        slots: list[JsonObject | None] = []
        key_to_slot: dict[CorrelationKey, int] = {}
        remaining: set[CorrelationKey] = set()

        for idx, entry in enumerate(ordered_slots):
            if isinstance(entry, tuple):
                slots.append(None)
                key_to_slot[entry] = idx
                remaining.add(entry)
            else:
                slots.append(entry)

        batch = _PendingBatch(
            slots=slots,
            key_to_slot=key_to_slot,
            remaining_keys=remaining,
        )
        for key in remaining:
            self._key_to_batch[key] = batch

    def is_in_batch(self, rpc_id: RpcId) -> bool:
        return make_correlation_key(rpc_id) in self._key_to_batch

    def fulfill_batch_slot(
        self, rpc_id: RpcId, response: JsonObject
    ) -> list[JsonObject] | None:
        """Record a server response into its batch slot; return full batch when complete."""
        key = make_correlation_key(rpc_id)
        batch = self._key_to_batch.pop(key, None)
        if batch is None:
            return None
        return batch.resolve_slot(key, response)
