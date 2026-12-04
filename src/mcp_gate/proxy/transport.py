"""Async stdio JSON-RPC 2.0 framing and Windows-safe subprocess/stream bridges."""

from __future__ import annotations

import asyncio
import json
import queue
import sys
import threading
from collections.abc import Mapping, Sequence
from contextlib import suppress
from typing import BinaryIO, Protocol

from mcp_gate.errors import TransportError
from mcp_gate.types import JsonObject, JsonValue

DEFAULT_MAX_FRAME_BYTES: int = 10 * 1024 * 1024  # 10 MiB
_READ_CHUNK_SIZE: int = 65536


class FrameTooLargeError(TransportError):
    """Raised when a single JSON-RPC line exceeds max_frame_bytes."""


def serialize_jsonrpc_frame(payload: JsonObject | list[JsonValue]) -> bytes:
    """Serialize a JSON-RPC message or batch into a single UTF-8 newline-delimited frame."""
    encoded = json.dumps(
        payload,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    if b"\n" in encoded or b"\r" in encoded:
        raise TransportError("Serialized JSON-RPC frame must not contain raw newlines.")
    return encoded + b"\n"


class AsyncLineSource(Protocol):
    """Protocol for asynchronous newline-delimited byte frame readers."""

    async def read_line(self) -> bytes | None: ...

    async def aclose(self) -> None: ...


class AsyncLineSink(Protocol):
    """Protocol for asynchronous newline-delimited JSON-RPC frame writers."""

    async def write_frame(self, payload: JsonObject | list[JsonValue]) -> None: ...

    async def aclose(self) -> None: ...


class _IncrementalLineFramer:
    """Bounded-memory byte-chunk splitter enforcing max_frame_bytes per line."""

    def __init__(self, max_frame_bytes: int) -> None:
        self._max_frame_bytes = max_frame_bytes
        self._buf = bytearray()
        self._discarding_oversized = False

    def feed_eof(self) -> list[bytes | FrameTooLargeError]:
        events: list[bytes | FrameTooLargeError] = []
        if self._discarding_oversized:
            self._discarding_oversized = False
            self._buf.clear()
            events.append(
                FrameTooLargeError(
                    f"JSON-RPC frame exceeded {self._max_frame_bytes} bytes."
                )
            )
            return events

        if self._buf:
            trailing = bytes(self._buf).rstrip(b"\r")
            self._buf.clear()
            if len(trailing) > self._max_frame_bytes:
                events.append(
                    FrameTooLargeError(
                        f"JSON-RPC frame exceeded {self._max_frame_bytes} bytes."
                    )
                )
            elif trailing:
                events.append(trailing)
        return events

    def feed_chunk(self, chunk: bytes) -> list[bytes | FrameTooLargeError]:
        events: list[bytes | FrameTooLargeError] = []
        offset = 0
        chunk_len = len(chunk)

        while offset < chunk_len:
            nl_pos = chunk.find(b"\n", offset)
            if nl_pos == -1:
                remaining = chunk[offset:]
                if not self._discarding_oversized:
                    self._buf.extend(remaining)
                    if len(self._buf) > self._max_frame_bytes:
                        self._buf.clear()
                        self._discarding_oversized = True
                break

            segment = chunk[offset:nl_pos]
            offset = nl_pos + 1

            if self._discarding_oversized:
                self._discarding_oversized = False
                self._buf.clear()
                events.append(
                    FrameTooLargeError(
                        f"JSON-RPC frame exceeded {self._max_frame_bytes} bytes."
                    )
                )
                continue

            if len(self._buf) + len(segment) > self._max_frame_bytes:
                self._buf.clear()
                events.append(
                    FrameTooLargeError(
                        f"JSON-RPC frame exceeded {self._max_frame_bytes} bytes."
                    )
                )
                continue

            self._buf.extend(segment)
            line = bytes(self._buf).rstrip(b"\r")
            self._buf.clear()
            if line:
                events.append(line)

        return events


class ThreadedBinaryLineSource:
    """Windows-safe daemon-thread bridge reading byte lines from blocking BinaryIO.

    Avoids `loop.connect_read_pipe(sys.stdin.buffer)` (unsupported on Windows
    ProactorEventLoop console/anonymous pipes) and avoids `asyncio.to_thread`
    (whose default executor shutdown hangs if stdin stays open when the proxy exits).
    """

    def __init__(
        self,
        stream: BinaryIO,
        *,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        self._stream = stream
        self._max_frame_bytes = max_frame_bytes
        self._loop = loop or asyncio.get_running_loop()
        self._queue: asyncio.Queue[bytes | Exception | None] = asyncio.Queue()
        self._slots = threading.Semaphore(128)
        self._stop = threading.Event()
        self._started = False
        self._thread = threading.Thread(
            target=self._reader_worker,
            name="mcpgate-stdin-reader",
            daemon=True,
        )

    def _start_if_needed(self) -> None:
        if not self._started:
            self._started = True
            self._thread.start()

    def _enqueue(self, item: bytes | Exception | None) -> bool:
        while not self._stop.is_set():
            if self._slots.acquire(timeout=0.05):
                try:
                    self._loop.call_soon_threadsafe(self._queue.put_nowait, item)
                except RuntimeError:
                    self._slots.release()
                    return False
                return True
        return False

    def _read_available(self) -> bytes:
        read1 = getattr(self._stream, "read1", None)
        if callable(read1):
            data = read1(_READ_CHUNK_SIZE)
            if isinstance(data, bytes):
                return data
        return self._stream.readline(self._max_frame_bytes + 1)

    def _reader_worker(self) -> None:
        framer = _IncrementalLineFramer(self._max_frame_bytes)
        try:
            while not self._stop.is_set():
                chunk = self._read_available()
                if not chunk:
                    for item in framer.feed_eof():
                        if not self._enqueue(item):
                            return
                    self._enqueue(None)
                    return

                for item in framer.feed_chunk(chunk):
                    if not self._enqueue(item):
                        return
        except Exception as exc:
            self._enqueue(TransportError(f"Error reading input stream: {exc}"))
            self._enqueue(None)

    async def read_line(self) -> bytes | None:
        self._start_if_needed()
        item = await self._queue.get()
        self._slots.release()
        if item is None:
            return None
        if isinstance(item, Exception):
            raise item
        return item

    async def aclose(self) -> None:
        self._stop.set()


class ThreadedBinaryLineSink:
    """Windows-safe daemon-thread bridge writing serialized frames to blocking BinaryIO."""

    def __init__(
        self,
        stream: BinaryIO,
        *,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        self._stream = stream
        self._loop = loop or asyncio.get_running_loop()
        self._lock = asyncio.Lock()
        self._work: queue.Queue[tuple[bytes, asyncio.Future[None]] | None] = (
            queue.Queue()
        )
        self._closed = False
        self._thread = threading.Thread(
            target=self._writer_worker,
            name="mcpgate-stdout-writer",
            daemon=True,
        )
        self._thread.start()

    def _writer_worker(self) -> None:
        while True:
            task = self._work.get()
            if task is None:
                return
            frame_bytes, fut = task
            try:
                self._stream.write(frame_bytes)
                self._stream.flush()
            except Exception as exc:
                with suppress(RuntimeError):
                    self._loop.call_soon_threadsafe(
                        self._set_future_exc,
                        fut,
                        TransportError(f"Error writing output stream: {exc}"),
                    )
            else:
                with suppress(RuntimeError):
                    self._loop.call_soon_threadsafe(self._set_future_ok, fut)

    @staticmethod
    def _set_future_ok(fut: asyncio.Future[None]) -> None:
        if not fut.done():
            fut.set_result(None)

    @staticmethod
    def _set_future_exc(fut: asyncio.Future[None], exc: Exception) -> None:
        if not fut.done():
            fut.set_exception(exc)

    async def write_frame(self, payload: JsonObject | list[JsonValue]) -> None:
        raw = serialize_jsonrpc_frame(payload)
        async with self._lock:
            if self._closed:
                raise TransportError("Cannot write to closed output sink.")
            fut: asyncio.Future[None] = self._loop.create_future()
            self._work.put((raw, fut))
            await fut

    async def aclose(self) -> None:
        async with self._lock:
            if not self._closed:
                self._closed = True
                self._work.put(None)


class SubprocessStdioTransport:
    """Manages an MCP child server subprocess over piped UTF-8 stdio."""

    def __init__(
        self,
        process: asyncio.subprocess.Process,
        *,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
        stderr_sink: BinaryIO | None = None,
    ) -> None:
        if (
            process.stdin is None
            or process.stdout is None
            or process.stderr is None
        ):
            raise TransportError("Child MCP process must have piped stdin/stdout/stderr.")
        self._proc = process
        self._stdin = process.stdin
        self._stdout = process.stdout
        self._stderr = process.stderr
        self._framer = _IncrementalLineFramer(max_frame_bytes)
        self._pending_frames: queue.SimpleQueue[bytes | FrameTooLargeError] = (
            queue.SimpleQueue()
        )
        self._stdout_eof = False
        self._write_lock = asyncio.Lock()
        self._stdin_closed = False
        self._closed = False
        self._stderr_sink = stderr_sink if stderr_sink is not None else sys.stderr.buffer
        self._stderr_task = asyncio.create_task(self._forward_stderr())

    @classmethod
    async def spawn(
        cls,
        command: Sequence[str],
        *,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
        stderr_sink: BinaryIO | None = None,
        env: Mapping[str, str] | None = None,
    ) -> SubprocessStdioTransport:
        """Spawn the child MCP server safely via create_subprocess_exec (no shell)."""
        if not command:
            raise TransportError("Server command cannot be empty.")
        try:
            proc = await asyncio.create_subprocess_exec(
                command[0],
                *command[1:],
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
        except OSError as exc:
            raise TransportError(
                f"Failed to launch MCP server {list(command)!r}: {exc}"
            ) from exc

        return cls(
            proc,
            max_frame_bytes=max_frame_bytes,
            stderr_sink=stderr_sink,
        )

    @property
    def returncode(self) -> int | None:
        return self._proc.returncode

    async def _forward_stderr(self) -> None:
        try:
            while True:
                chunk = await self._stderr.read(4096)
                if not chunk:
                    return
                with suppress(OSError, ValueError):
                    self._stderr_sink.write(chunk)
                    self._stderr_sink.flush()
        except asyncio.CancelledError:
            return

    async def read_line(self) -> bytes | None:
        """Read the next newline-delimited frame from child stdout."""
        while True:
            if not self._pending_frames.empty():
                item = self._pending_frames.get_nowait()
                if isinstance(item, FrameTooLargeError):
                    raise item
                return item

            if self._stdout_eof:
                return None

            chunk = await self._stdout.read(_READ_CHUNK_SIZE)
            if not chunk:
                self._stdout_eof = True
                for end_item in self._framer.feed_eof():
                    self._pending_frames.put_nowait(end_item)
                continue

            for parsed_item in self._framer.feed_chunk(chunk):
                self._pending_frames.put_nowait(parsed_item)

    async def write_frame(self, payload: JsonObject | list[JsonValue]) -> None:
        """Serialize and write a JSON-RPC payload to child stdin."""
        raw = serialize_jsonrpc_frame(payload)
        async with self._write_lock:
            if self._stdin_closed or self._closed:
                raise TransportError("Child MCP server stdin is closed.")
            try:
                self._stdin.write(raw)
                await self._stdin.drain()
            except (BrokenPipeError, ConnectionResetError, OSError) as exc:
                raise TransportError(
                    f"Failed writing to child MCP server stdin: {exc}"
                ) from exc

    async def close_stdin(self) -> None:
        """Half-close child stdin so the child can finish in-flight work and exit."""
        async with self._write_lock:
            if self._stdin_closed:
                return
            self._stdin_closed = True
            with suppress(Exception):
                self._stdin.close()
            with suppress(Exception):
                await asyncio.wait_for(self._stdin.wait_closed(), timeout=0.5)

    async def aclose(self) -> None:
        """Deterministically terminate the child process and close Windows pipe handles."""
        if self._closed:
            return
        self._closed = True

        await self.close_stdin()

        if self._proc.returncode is None:
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=1.5)
            except TimeoutError:
                with suppress(ProcessLookupError, OSError):
                    self._proc.terminate()
                try:
                    await asyncio.wait_for(self._proc.wait(), timeout=1.0)
                except TimeoutError:
                    with suppress(ProcessLookupError, OSError):
                        self._proc.kill()
                    with suppress(TimeoutError):
                        await asyncio.wait_for(self._proc.wait(), timeout=1.0)

        if not self._stderr_task.done():
            self._stderr_task.cancel()
        with suppress(asyncio.CancelledError, Exception):
            await self._stderr_task

        # Explicitly close _WindowsSubprocessTransport pipes to prevent pytest warnings
        raw_transport = getattr(self._proc, "_transport", None)
        if raw_transport is not None:
            close_fn = getattr(raw_transport, "close", None)
            if callable(close_fn):
                with suppress(Exception):
                    close_fn()
