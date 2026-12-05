"""SSE restore == JSON restore for any split of deltas (T-02, FR-R-05)."""

from __future__ import annotations

import itertools
import json
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from confidential_proxy.restore.json import restore_message
from confidential_proxy.restore.sse import SseParser, SseRestorer
from tests.property.test_roundtrip import FILLER, PSEUDO_SPELLINGS, SEP, M, _join


def ev(name: str, data: dict[str, Any]) -> bytes:
    return f"event: {name}\ndata: {json.dumps(data)}\n\n".encode()


def split(s: str, cuts: list[int]) -> list[str]:
    bounds = [0, *sorted(c for c in cuts if c <= len(s)), len(s)]
    return [s[a:b] for a, b in itertools.pairwise(bounds)]


texts = st.lists(st.tuples(FILLER, st.sampled_from(PSEUDO_SPELLINGS), SEP), max_size=6).map(_join)


@settings(max_examples=200, deadline=None)
@given(
    texts,
    texts,
    st.lists(st.integers(0, 300), max_size=10),
    st.lists(st.integers(0, 300), max_size=10),
)
def test_stream_equals_json(
    text: str, value: str, text_cuts: list[int], json_cuts: list[int]
) -> None:
    message = {
        "content": [
            {"type": "text", "text": text},
            {
                "type": "tool_use",
                "id": "t",
                "name": "run",
                "input": {"arg": value, value or "k": 1},
            },
        ]
    }
    expected = restore_message(message, M)

    frames = [
        ev(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""},
            },
        )
    ]
    frames += [
        ev(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": part},
            },
        )
        for part in split(text, text_cuts)
    ]
    frames.append(ev("content_block_stop", {"type": "content_block_stop", "index": 0}))
    frames.append(
        ev(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 1,
                "content_block": {"type": "tool_use", "id": "t", "name": "run", "input": {}},
            },
        )
    )
    frames += [
        ev(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": part},
            },
        )
        for part in split(json.dumps(message["content"][1]["input"]), json_cuts)
    ]
    frames.append(ev("content_block_stop", {"type": "content_block_stop", "index": 1}))

    parser, restorer = SseParser(), SseRestorer(M)
    out = b"".join(b"".join(restorer.process(e)) for f in frames for e in parser.feed(f))
    events = [json.loads(e.data) for e in SseParser().feed(out)]
    got_text = "".join(
        e["delta"]["text"]
        for e in events
        if e.get("type") == "content_block_delta" and e["index"] == 0
    )
    got_json = "".join(
        e["delta"]["partial_json"]
        for e in events
        if e.get("type") == "content_block_delta" and e["index"] == 1
    )
    assert got_text == expected["content"][0]["text"]
    assert json.loads(got_json) == expected["content"][1]["input"]
