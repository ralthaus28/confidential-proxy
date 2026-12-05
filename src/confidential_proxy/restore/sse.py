"""Server-sent events framing for the streaming relay.

The parser splits an upstream byte stream into complete events and keeps each
event's exact bytes (``raw``), so events that need no change are relayed
byte-identical (FR-R-08). Events are emitted as soon as their terminating blank
line arrives; nothing waits for the end of the stream (FR-P-12).

Line terminators follow the SSE spec: ``\\r\\n``, ``\\n`` or ``\\r``. A ``\\r``
at the end of a chunk is held until the next byte shows whether ``\\n`` follows.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

from confidential_proxy.restore.json import THINKING_TYPES, restore_value
from confidential_proxy.restore.text import StreamingTextRestorer, unknown_pseudonyms
from confidential_proxy.vault.matcher import VaultMatcher

log = logging.getLogger(__name__)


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


def encode_event(name: str | None, data: dict[str, Any]) -> bytes:
    head = f"event: {name}\n" if name else ""
    body = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return f"{head}data: {body}\n\n".encode()


class SseRestorer:
    """Per-stream restore state machine (FR-R-05, FR-R-08).

    - ``text_delta``: restored through a hold-back buffer; the remainder is
      flushed as one more ``text_delta`` right before ``content_block_stop``.
    - ``input_json_delta``: buffered per block, parsed, restored and emitted
      as a single delta right before ``content_block_stop``.
    - thinking/signature deltas, pings, message events, errors and unknown
      events pass through unchanged and immediately.
    Event order and block indices are never changed.
    """

    def __init__(self, matcher: VaultMatcher) -> None:
        self._m = matcher
        self._text: dict[int, StreamingTextRestorer] = {}
        self._json: dict[int, list[str]] = {}
        self._seen: dict[int, list[str]] = {}
        self.unknown: list[str] = []
        """FR-R-07: pseudonym-shaped tokens not issued by the vault, per stream."""

    def process(self, event: SseEvent) -> list[bytes]:
        if not event.data:
            return [event.raw]
        try:
            data = json.loads(event.data)
        except ValueError:
            return [event.raw]
        if not isinstance(data, dict):
            return [event.raw]
        etype = data.get("type")
        index = data.get("index")
        if etype == "content_block_start" and isinstance(index, int):
            return self._start(event, data, index)
        if etype == "content_block_delta" and isinstance(index, int):
            return self._delta(event, data, index)
        if etype == "content_block_stop" and isinstance(index, int):
            return [*self._finish(event.event, index), event.raw]
        return [event.raw]

    def _start(self, event: SseEvent, data: dict[str, Any], index: int) -> list[bytes]:
        block = data.get("content_block")
        if not isinstance(block, dict) or block.get("type") in THINKING_TYPES:
            return [event.raw]
        if block.get("type") == "text":
            self._text[index] = StreamingTextRestorer(self._m)
        elif "input" in block:
            self._json[index] = []
        restored = restore_value(block, self._m)
        if restored == block:
            return [event.raw]
        return [encode_event(event.event, {**data, "content_block": restored})]

    def _delta(self, event: SseEvent, data: dict[str, Any], index: int) -> list[bytes]:
        delta = data.get("delta")
        if not isinstance(delta, dict):
            return [event.raw]
        dtype = delta.get("type")
        if dtype == "text_delta" and index in self._text and isinstance(delta.get("text"), str):
            out = self._text[index].feed(delta["text"])
            self._seen.setdefault(index, []).append(out)
            if not out:
                return []
            return [encode_event(event.event, {**data, "delta": {**delta, "text": out}})]
        if dtype == "input_json_delta" and index in self._json:
            self._json[index].append(str(delta.get("partial_json", "")))
            return []
        if dtype in ("thinking_delta", "signature_delta"):
            return [event.raw]
        restored = restore_value(delta, self._m)
        if restored == delta:
            return [event.raw]
        return [encode_event(event.event, {**data, "delta": restored})]

    def _finish(self, name: str | None, index: int) -> list[bytes]:
        out: list[bytes] = []
        delta_name = "content_block_delta" if name else None
        if index in self._text:
            rest = self._text.pop(index).flush()
            self.unknown += unknown_pseudonyms("".join(self._seen.pop(index, [])) + rest, self._m)
            if rest:
                out.append(encode_event(delta_name, {
                    "type": "content_block_delta", "index": index,
                    "delta": {"type": "text_delta", "text": rest},
                }))  # fmt: skip
        if index in self._json:
            raw = "".join(self._json.pop(index))
            try:
                self.unknown += unknown_pseudonyms(raw, self._m)
                parsed = json.loads(raw) if raw.strip() else {}
                partial = json.dumps(restore_value(parsed, self._m), ensure_ascii=False)
            except ValueError:
                log.warning("tool input JSON not parseable; forwarded without restoration")
                partial = raw
            out.append(encode_event(delta_name, {
                "type": "content_block_delta", "index": index,
                "delta": {"type": "input_json_delta", "partial_json": partial},
            }))  # fmt: skip
        return out
