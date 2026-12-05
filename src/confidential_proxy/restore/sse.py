"""Server-sent events framing for the streaming relay.

The parser splits an upstream byte stream into complete events and keeps each
event's exact bytes (``raw``), so events that need no change are relayed
byte-identical (FR-R-08). Events are emitted as soon as their terminating blank
line arrives; nothing waits for the end of the stream (FR-P-12).

Line terminators follow the SSE spec: ``\\r\\n``, ``\\n`` or ``\\r``. A ``\\r``
at the end of a chunk is held until the next byte shows whether ``\\n`` follows.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SseEvent:
    raw: bytes
    """Exact bytes of the event including its terminating blank line."""
    event: str | None
    """Value of the ``event:`` field, if any."""
    data: str
    """``data:`` lines joined with ``\\n`` (decoded leniently; ``raw`` is authoritative)."""


class SseParser:
    def __init__(self) -> None:
        self._buf = b""
        self._pos = 0  # start of the next unparsed line within _buf
        self._event: str | None = None
        self._data: list[str] = []

    def feed(self, chunk: bytes) -> list[SseEvent]:
        self._buf += chunk
        events: list[SseEvent] = []
        while (line := self._next_line()) is not None:
            content, next_start = line
            if content:
                self._field(content)
                self._pos = next_start
                continue
            events.append(
                SseEvent(raw=self._buf[:next_start], event=self._event, data="\n".join(self._data))
            )
            self._buf = self._buf[next_start:]
            self._pos = 0
            self._event = None
            self._data = []
        return events

    def pending(self) -> bytes:
        """Bytes of the incomplete event at the tail (empty if none)."""
        return self._buf

    def _next_line(self) -> tuple[bytes, int] | None:
        buf, pos = self._buf, self._pos
        lf = buf.find(b"\n", pos)
        cr = buf.find(b"\r", pos)
        if cr != -1 and (lf == -1 or cr < lf):
            if cr + 1 == len(buf):
                return None  # cannot tell "\r" from "\r\n" yet
            end = cr + 2 if buf[cr + 1 : cr + 2] == b"\n" else cr + 1
            return buf[pos:cr], end
        if lf != -1:
            return buf[pos:lf], lf + 1
        return None

    def _field(self, line: bytes) -> None:
        text = line.decode("utf-8", errors="replace")
        if text.startswith(":"):
            return  # comment
        name, sep, value = text.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if name == "event":
            self._event = value
        elif name == "data":
            self._data.append(value)
