"""Response restoration: JSON and SSE (FR-R-02, FR-R-04, FR-R-05, FR-R-08)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from confidential_proxy.restore.json import restore_message
from confidential_proxy.restore.sse import SseParser, SseRestorer
from confidential_proxy.vault.matcher import VaultMatcher
from confidential_proxy.vault.store import Vault
from tests.vault_helpers import new_vault


@pytest.fixture
def vault(tmp_path: Path) -> Vault:
    v = new_vault(tmp_path)
    v.add("hostname", "dc01.example-canary.lan")
    v.add("ad_account", "EXAMPLE-CANARY\\J.Doe")
    v.add("ipv4", "10.77.12.44")
    return v


@pytest.fixture
def m(vault: Vault) -> VaultMatcher:
    return VaultMatcher(vault.entries())


def ps(vault: Vault, etype: str, value: str) -> str:
    e = vault.lookup(etype, value)  # type: ignore[arg-type]
    assert e is not None
    return e.pseudonym


def ev(name: str, data: dict[str, Any]) -> bytes:
    return f"event: {name}\ndata: {json.dumps(data)}\n\n".encode()


def run_sse(m: VaultMatcher, frames: list[bytes]) -> list[tuple[str | None, dict[str, Any]]]:
    parser = SseParser()
    restorer = SseRestorer(m)
    out = b""
    for f in frames:
        for e in parser.feed(f):
            out += b"".join(restorer.process(e))
    return [(e.event, json.loads(e.data)) for e in SseParser().feed(out)]


def test_json_restore_everywhere_except_thinking(vault: Vault, m: VaultMatcher) -> None:
    host = ps(vault, "hostname", "dc01.example-canary.lan")
    ad = ps(vault, "ad_account", "EXAMPLE-CANARY\\J.Doe")
    msg = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-x",
        "content": [
            {"type": "thinking", "thinking": f"about {host}", "signature": "s"},
            {
                "type": "text",
                "text": f"Login {ad} on {host}",
                "citations": [{"type": "char_location", "cited_text": host}],
            },
            {"type": "tool_use", "id": "toolu_1", "name": "run", "input": {host: [ad], "n": 1}},
        ],
        "stop_reason": "tool_use",
        "usage": {"input_tokens": 5},
    }
    out = restore_message(msg, m)
    assert out["content"][0] == msg["content"][0]  # FR-R-02 exception
    assert out["content"][1]["text"] == "Login EXAMPLE-CANARY\\J.Doe on dc01.example-canary.lan"
    assert out["content"][1]["citations"][0]["cited_text"] == "dc01.example-canary.lan"
    assert out["content"][2]["input"] == {
        "dc01.example-canary.lan": ["EXAMPLE-CANARY\\J.Doe"],
        "n": 1,
    }
    assert out["id"] == "msg_1" and out["usage"] == {"input_tokens": 5}


def test_sse_text_split_pseudonym_restored(vault: Vault, m: VaultMatcher) -> None:
    host = ps(vault, "hostname", "dc01.example-canary.lan")
    text = f"ping {host} done"
    frames = [
        ev("message_start", {"type": "message_start", "message": {"id": "m", "content": []}}),
        ev(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""},
            },
        ),
    ]
    for i in range(0, len(text), 4):
        frames.append(
            ev(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": text[i : i + 4]},
                },
            )
        )
        frames.append(ev("ping", {"type": "ping"}))
    frames += [
        ev("content_block_stop", {"type": "content_block_stop", "index": 0}),
        ev("message_stop", {"type": "message_stop"}),
    ]
    events = run_sse(m, frames)
    deltas = "".join(d["delta"]["text"] for n, d in events if n == "content_block_delta")
    assert deltas == "ping dc01.example-canary.lan done"
    names = [n for n, _ in events]
    assert names[0] == "message_start" and names[-1] == "message_stop"
    assert names[-2] == "content_block_stop"
    assert names.count("ping") == sum(1 for f in frames if f.startswith(b"event: ping"))


def test_sse_tool_input_buffered_and_escaped(vault: Vault, m: VaultMatcher) -> None:  # FR-R-05
    ad = ps(vault, "ad_account", "EXAMPLE-CANARY\\J.Doe")
    partial = json.dumps({"user": ad, "host": "x"})
    frames = [
        ev(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 1,
                "content_block": {"type": "tool_use", "id": "t", "name": "run", "input": {}},
            },
        ),
    ]
    for i in range(0, len(partial), 5):
        frames.append(
            ev(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": {"type": "input_json_delta", "partial_json": partial[i : i + 5]},
                },
            )
        )
    frames += [
        ev("ping", {"type": "ping"}),
        ev("content_block_stop", {"type": "content_block_stop", "index": 1}),
    ]
    events = run_sse(m, frames)
    deltas = [d for n, d in events if n == "content_block_delta"]
    assert len(deltas) == 1
    assert json.loads(deltas[0]["delta"]["partial_json"]) == {
        "user": "EXAMPLE-CANARY\\J.Doe",
        "host": "x",
    }
    assert [n for n, _ in events] == [
        "content_block_start",
        "ping",
        "content_block_delta",
        "content_block_stop",
    ]
    assert all(d.get("index") == 1 for n, d in events if n != "ping")  # FR-R-08


def test_sse_thinking_and_unknown_pass_through(vault: Vault, m: VaultMatcher) -> None:
    host = ps(vault, "hostname", "dc01.example-canary.lan")
    frames = [
        ev(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "thinking", "thinking": ""},
            },
        ),
        ev(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "thinking_delta", "thinking": host},
            },
        ),
        ev(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "signature_delta", "signature": "abc"},
            },
        ),
        ev("content_block_stop", {"type": "content_block_stop", "index": 0}),
        b'event: future_event\ndata: {"x": 1}\n\n',
        b": comment\n\n",
    ]
    parser = SseParser()
    restorer = SseRestorer(m)
    out = b"".join(b"".join(restorer.process(e)) for f in frames for e in parser.feed(f))
    assert out == b"".join(frames)


def test_sse_unparseable_tool_json_passed_through(vault: Vault, m: VaultMatcher) -> None:
    frames = [
        ev(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "tool_use", "id": "t", "name": "run", "input": {}},
            },
        ),
        ev(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "input_json_delta", "partial_json": '{"a": '},
            },
        ),
        ev("content_block_stop", {"type": "content_block_stop", "index": 0}),
    ]
    events = run_sse(m, frames)
    deltas = [d for n, d in events if n == "content_block_delta"]
    assert deltas[0]["delta"]["partial_json"] == '{"a": '


def test_sse_collects_unknown_pseudonyms(vault: Vault, m: VaultMatcher) -> None:  # FR-R-07
    frames = [
        ev(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""},
            },
        ),
        ev(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": "see h9999.org"},
            },
        ),
        ev(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": "77.invalid now"},
            },
        ),
        ev("content_block_stop", {"type": "content_block_stop", "index": 0}),
    ]
    parser, restorer = SseParser(), SseRestorer(m)
    for f in frames:
        for e in parser.feed(f):
            restorer.process(e)
    assert restorer.unknown == ["h9999.org77.invalid"]
