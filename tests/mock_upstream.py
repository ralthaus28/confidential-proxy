"""Mock Anthropic upstream (T-04).

A real HTTP server (uvicorn in a background thread) that records every request
it receives and replays scripted replies: JSON bodies, error statuses, and SSE
streams that can pause at a gate, then continue or drop the connection.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import socket
import threading
import time
from collections import deque
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import anyio.to_thread
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from starlette.routing import Route


@dataclass(frozen=True)
class Recorded:
    method: str
    path: str
    query: str
    headers: list[tuple[str, str]]
    body: bytes

    def header(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k == name]


@dataclass
class JsonReply:
    body: Any = field(default_factory=dict)
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    gzip: bool = False
    delay_s: float = 0.0


class Gate:
    """Pauses an SSE stream until ``open()`` is called by the test."""

    def __init__(self) -> None:
        self._event = threading.Event()

    def open(self) -> None:
        self._event.set()

    def wait(self, timeout: float = 10.0) -> bool:
        return self._event.wait(timeout)


class Disconnect:
    """Abort the connection at this point of an SSE stream."""


SseStep = bytes | Gate | Disconnect


@dataclass
class SseReply:
    steps: list[SseStep]
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    closed: threading.Event = field(default_factory=threading.Event)
    """Set when the mock's stream generator has finished or was cancelled."""


Reply = JsonReply | SseReply


def sse(event: str, data: dict[str, Any]) -> bytes:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n".encode()


class _Abort(Exception):
    pass


class MockUpstream:
    def __init__(self) -> None:
        self.received: list[Recorded] = []
        self.replies: deque[Reply] = deque()
        self.app = Starlette(
            routes=[
                Route(
                    "/{path:path}",
                    self._handle,
                    methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                )
            ]
        )

    def enqueue(self, *replies: Reply) -> None:
        self.replies.extend(replies)

    async def _handle(self, request: Request) -> Response:
        self.received.append(
            Recorded(
                method=request.method,
                path=request.url.path,
                query=request.url.query,
                headers=[(k.decode(), v.decode()) for k, v in request.headers.raw],
                body=await request.body(),
            )
        )
        reply = self.replies.popleft() if self.replies else JsonReply()
        if isinstance(reply, JsonReply):
            if reply.delay_s:
                await asyncio.sleep(reply.delay_s)
            body = json.dumps(reply.body).encode()
            headers = {"content-type": "application/json", **reply.headers}
            if reply.gzip:
                body = gzip.compress(body)
                headers["content-encoding"] = "gzip"
            return Response(body, status_code=reply.status, headers=headers)
        return StreamingResponse(
            self._stream(reply),
            status_code=reply.status,
            headers={"content-type": "text/event-stream", **reply.headers},
        )

    @staticmethod
    async def _stream(reply: SseReply) -> AsyncIterator[bytes]:
        try:
            for step in reply.steps:
                if isinstance(step, Gate):
                    await anyio.to_thread.run_sync(step.wait, abandon_on_cancel=True)
                elif isinstance(step, Disconnect):
                    raise _Abort  # uvicorn drops the connection without a final chunk
                else:
                    yield step
        finally:
            reply.closed.set()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def serve_in_thread(app: Any) -> Iterator[str]:
    """Run an ASGI app on a free loopback port; yields its base URL."""
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            raise RuntimeError("test server did not start")
        time.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
