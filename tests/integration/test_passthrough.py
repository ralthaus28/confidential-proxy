"""Proxy against the mock upstream (FR-P-*, FR-E-01..04, FR-C-06, T-04, T-07)."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from confidential_proxy.app import create_app
from confidential_proxy.config import Config
from confidential_proxy.engagement import Engagements
from confidential_proxy.sanitize.pipeline import Sanitizer
from confidential_proxy.vault.keys import KdfParams
from tests.mock_upstream import (
    Disconnect,
    Gate,
    JsonReply,
    MockUpstream,
    SseReply,
    serve_in_thread,
    sse,
)

ENGAGEMENT = {"x-cp-engagement": "demo"}
BODY = (
    b'{"model":"claude-x","max_tokens":5,"system":[{"type":"text","text":"a"}],'
    b'"messages":[{"role":"user","content":"hi"}],"stream":true}'
)

ProxyFactory = Callable[..., httpx.Client]


@pytest.fixture
def upstream() -> Iterator[tuple[MockUpstream, str]]:
    mock = MockUpstream()
    with serve_in_thread(mock.app) as url:
        yield mock, url


PASS = "integration test passphrase"


@pytest.fixture
def make_proxy(
    upstream: tuple[MockUpstream, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[ProxyFactory]:
    """Start a proxy against the mock upstream; returns an httpx client bound to it.

    Engagement ``demo`` exists (passphrase vault, empty unless seeded via ``seed``).
    """
    import confidential_proxy.vault.store as store_mod

    monkeypatch.setattr(store_mod, "DEFAULT_KDF", KdfParams(n=2**10))
    stack: list[Any] = []

    def factory(
        sanitizer: Sanitizer | None = None,
        seed: list[tuple[str, str]] | None = None,
        passphrases: dict[str, str] | None = None,
        **overrides: Any,
    ) -> httpx.Client:
        data: dict[str, Any] = {
            "upstream": {"base_url": upstream[1], "timeout_s": 5},
            "vault": {"data_dir": str(tmp_path / "data")},
            "policies": {"model_notice": False},
        }
        for key, value in overrides.items():
            data[key] = {**data[key], **value} if isinstance(data.get(key), dict) else value
        cfg = Config(**data)
        setup = Engagements(cfg, passphrases={"demo": PASS})
        if not setup.exists("demo"):
            setup.create("demo", passphrase=PASS)
        vault = setup.open("demo")
        for etype, value in seed or []:
            vault.add(etype, value)  # type: ignore[arg-type]
        setup.close()
        engagements = Engagements(
            cfg, passphrases={"demo": PASS} if passphrases is None else passphrases
        )
        cm = serve_in_thread(create_app(cfg, engagements=engagements, sanitizer=sanitizer))
        url = cm.__enter__()
        stack.append(cm)
        client = httpx.Client(base_url=url, timeout=10)
        stack.append(client)
        return client

    yield factory
    for item in reversed(stack):
        if isinstance(item, httpx.Client):
            item.close()
        else:
            item.__exit__(None, None, None)


@pytest.fixture
def proxy(make_proxy: ProxyFactory) -> httpx.Client:
    return make_proxy()


def mock(upstream: tuple[MockUpstream, str]) -> MockUpstream:
    return upstream[0]


# --- non-streaming -------------------------------------------------------------------------


def test_messages_forwarded_without_findings_unchanged(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str]
) -> None:  # FR-P-01, FR-P-06, FR-P-07, FR-P-08, FR-P-10
    mock(upstream).enqueue(
        JsonReply(
            {"id": "msg_1", "content": []},
            headers={
                "request-id": "req_SYNTH",
                "anthropic-ratelimit-unified-status": "allowed",
                "x-should-retry": "false",
            },
        )
    )
    resp = proxy.post(
        "/v1/messages?beta=true",
        content=BODY,
        headers={
            **ENGAGEMENT,
            "content-type": "application/json",
            "authorization": "Bearer sk-ant-oat01-SYNTHETIC",
            "anthropic-beta": "oauth-2025-04-20,future-beta-2099",
            "anthropic-version": "2023-06-01",
            "x-claude-code-session-id": "s1",
            "x-unknown": "v",
        },
    )
    assert resp.status_code == 200
    assert resp.json() == {"id": "msg_1", "content": []}
    assert resp.headers["request-id"] == "req_SYNTH"
    assert resp.headers["anthropic-ratelimit-unified-status"] == "allowed"
    assert resp.headers["x-should-retry"] == "false"
    assert resp.headers["x-cp-request-id"].startswith("cp_")

    [rec] = mock(upstream).received
    assert (rec.method, rec.path, rec.query) == ("POST", "/v1/messages", "beta=true")
    assert json.loads(rec.body) == json.loads(BODY)  # nothing to replace, notice disabled
    assert rec.header("authorization") == ["Bearer sk-ant-oat01-SYNTHETIC"]
    assert rec.header("anthropic-beta") == ["oauth-2025-04-20,future-beta-2099"]
    assert rec.header("anthropic-version") == ["2023-06-01"]
    assert rec.header("x-cp-engagement") == []
    assert rec.header("x-claude-code-session-id") == []
    assert rec.header("x-unknown") == []


def test_count_tokens_forwarded(proxy: httpx.Client, upstream: tuple[MockUpstream, str]) -> None:
    mock(upstream).enqueue(JsonReply({"input_tokens": 7}))
    resp = proxy.post("/v1/messages/count_tokens?beta=true", content=BODY, headers=ENGAGEMENT)
    assert resp.json() == {"input_tokens": 7}
    assert mock(upstream).received[0].path == "/v1/messages/count_tokens"


def test_count_tokens_reject_policy(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str]
) -> None:  # FR-P-02, D-26
    client = make_proxy(policies={"count_tokens": "reject"})
    resp = client.post("/v1/messages/count_tokens", content=BODY, headers=ENGAGEMENT)
    assert resp.status_code == 404
    assert resp.json()["error"]["type"] == "not_found_error"
    assert mock(upstream).received == []


def test_models_pass_through_without_engagement(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str]
) -> None:  # FR-P-03
    mock(upstream).enqueue(JsonReply({"data": [{"id": "claude-x"}]}))
    resp = proxy.get("/v1/models?limit=5", headers={"x-api-key": "sk-ant-api03-SYNTHETIC"})
    assert resp.json() == {"data": [{"id": "claude-x"}]}
    [rec] = mock(upstream).received
    assert (rec.method, rec.path, rec.query) == ("GET", "/v1/models", "limit=5")
    assert rec.header("x-api-key") == ["sk-ant-api03-SYNTHETIC"]


def test_api_hello_answered_locally(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str]
) -> None:  # FR-P-04
    assert proxy.head("/api/hello").status_code == 200
    assert mock(upstream).received == []


@pytest.mark.parametrize(("method", "path"), [("POST", "/v1/complete"), ("GET", "/v1/files")])
def test_unknown_paths_not_forwarded(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str], method: str, path: str
) -> None:  # FR-P-05
    assert proxy.request(method, path).status_code == 404
    assert mock(upstream).received == []


def test_configured_passthrough_path(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str]
) -> None:  # FR-P-05
    client = make_proxy(passthrough_paths=["/v1/extra"])
    assert client.get("/v1/extra?x=1").status_code == 200
    assert mock(upstream).received[0].query == "x=1"


@pytest.mark.parametrize("status", [400, 401, 429, 500, 529])
def test_upstream_errors_forwarded_verbatim(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str], status: int
) -> None:  # FR-P-11
    body = {"type": "error", "error": {"type": "x", "message": "thinking not supported"}}
    mock(upstream).enqueue(JsonReply(body, status=status, headers={"retry-after": "2"}))
    resp = proxy.post("/v1/messages", content=BODY, headers=ENGAGEMENT)
    assert resp.status_code == status
    assert resp.json() == body
    assert resp.headers["retry-after"] == "2"


def test_gzip_upstream_body_is_decoded(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str]
) -> None:  # D-25
    mock(upstream).enqueue(JsonReply({"ok": True}, gzip=True))
    resp = proxy.post("/v1/messages", content=BODY, headers=ENGAGEMENT)
    assert resp.json() == {"ok": True}
    assert "content-encoding" not in resp.headers


# --- fail closed / request validation ------------------------------------------------------


def test_unsafe_passthrough_flag_is_gone(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str], monkeypatch: pytest.MonkeyPatch
) -> None:  # D-31
    monkeypatch.setenv("CPROXY_UNSAFE_PASSTHROUGH", "1")
    client = make_proxy(seed=[("hostname", "dc01.example-canary.lan")])
    body = json.dumps({"messages": [{"role": "user", "content": "dc01.example-canary.lan"}]})
    client.post("/v1/messages", content=body, headers=ENGAGEMENT)
    assert b"dc01" not in mock(upstream).received[0].body


def test_unknown_engagement_rejected(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str]
) -> None:  # FR-E-03
    resp = proxy.post("/v1/messages", content=BODY, headers={"x-cp-engagement": "nope"})
    assert resp.status_code == 400
    assert resp.json()["error"]["message"].endswith("unknown_engagement")
    assert mock(upstream).received == []


def test_locked_vault_rejected(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str]
) -> None:  # FR-E-04, T-07
    client = make_proxy(passphrases={}, vault={"unlock": "lazy"})
    resp = client.post("/v1/messages", content=BODY, headers=ENGAGEMENT)
    assert resp.status_code == 503
    assert resp.json()["error"]["message"].endswith("vault_locked")
    assert mock(upstream).received == []


class _Raising:
    name = "raising"

    async def sanitize(self, body: bytes, ctx: object) -> bytes:
        raise RuntimeError("boom")


def test_sanitizer_exception_blocks(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str]
) -> None:  # FR-S-12, T-07
    client = make_proxy(sanitizer=_Raising())
    resp = client.post("/v1/messages", content=BODY, headers=ENGAGEMENT)
    assert resp.status_code == 422
    assert resp.json()["error"]["type"] == "invalid_request_error"
    assert mock(upstream).received == []


@pytest.mark.parametrize("body", [b"{not json", b"[1, 2]", b"\xff\xfe", b""])
def test_invalid_body_rejected_locally(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str], body: bytes
) -> None:  # FR-S-12, T-07
    resp = proxy.post("/v1/messages", content=body, headers=ENGAGEMENT)
    assert resp.status_code == 422
    assert resp.json()["error"]["type"] == "invalid_request_error"
    assert mock(upstream).received == []


@pytest.mark.parametrize("headers", [{}, {"x-cp-engagement": "../etc"}])
def test_engagement_required(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str], headers: dict[str, str]
) -> None:  # FR-E-02
    resp = proxy.post("/v1/messages", content=BODY, headers=headers)
    assert resp.status_code == 400
    assert "../etc" not in resp.text
    assert mock(upstream).received == []


def test_default_engagement_used(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str]
) -> None:
    client = make_proxy(default_engagement="demo")
    assert client.post("/v1/messages", content=BODY).status_code == 200


def test_shared_secret(make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str]) -> None:
    client = make_proxy(listen={"shared_secret": "local-test-token"})  # FR-C-06
    for token in (None, "wrong", "local-test-token-but-longer"):
        hdrs = {**ENGAGEMENT, **({"x-cp-token": token} if token else {})}
        resp = client.post("/v1/messages", content=BODY, headers=hdrs)
        assert resp.status_code == 401
        assert resp.json()["error"]["type"] == "authentication_error"
    assert client.get("/v1/models").status_code == 401
    assert mock(upstream).received == []
    # exempt: liveness and connection warming
    assert client.get("/healthz").status_code == 200
    assert client.head("/api/hello").status_code == 200

    hdrs = {**ENGAGEMENT, "x-cp-token": "local-test-token"}
    assert client.post("/v1/messages", content=BODY, headers=hdrs).status_code == 200
    assert mock(upstream).received[0].header("x-cp-token") == []


# --- upstream failures ---------------------------------------------------------------------


def test_upstream_unreachable_is_502(make_proxy: ProxyFactory) -> None:  # NFR-08
    client = make_proxy(upstream={"base_url": "http://127.0.0.1:9", "timeout_s": 5})
    resp = client.post("/v1/messages", content=BODY, headers=ENGAGEMENT)
    assert resp.status_code == 502
    assert resp.json()["error"]["type"] == "api_error"


def test_upstream_timeout_is_504(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str]
) -> None:
    client = make_proxy(upstream={"base_url": upstream[1], "timeout_s": 0.3})
    mock(upstream).enqueue(JsonReply({}, delay_s=2))
    resp = client.post("/v1/messages", content=BODY, headers=ENGAGEMENT)
    assert resp.status_code == 504


# --- streaming -----------------------------------------------------------------------------

STREAM = [
    sse("message_start", {"type": "message_start", "message": {"id": "msg_1"}}),
    sse("content_block_start", {"type": "content_block_start", "index": 0}),
    b'event: content_block_delta\r\ndata: {"type":"content_block_delta","index":0,'
    b'"delta":{"type":"text_delta","text":"Hel"}}\r\n\r\n',
    b'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,',
    b'"delta":{"type":"text_delta","text":"lo"}}\n\n: comment\n\n',
    sse("content_block_stop", {"type": "content_block_stop", "index": 0}),
    sse("message_stop", {"type": "message_stop"}),
]


def test_stream_relayed_byte_identical(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str]
) -> None:  # FR-P-12, FR-R-08
    mock(upstream).enqueue(SseReply(list(STREAM), headers={"request-id": "req_S"}))
    with proxy.stream("POST", "/v1/messages", content=BODY, headers=ENGAGEMENT) as resp:
        assert resp.headers["content-type"].startswith("text/event-stream")
        assert resp.headers["request-id"] == "req_S"
        data = b"".join(resp.iter_raw())
    assert data == b"".join(STREAM)


def _read_events(it: Iterator[bytes], buf: bytearray, count: int) -> list[str]:
    """Read from the stream until ``count`` complete events are buffered."""
    while buf.count(b"\n\n") < count:
        buf.extend(next(it))
    text = buf.decode()
    return [line for line in text.splitlines() if line.startswith("event:")]


def test_ping_forwarded_while_upstream_holds(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str]
) -> None:  # FR-P-12
    gate = Gate()
    steps: list[Any] = [
        sse("message_start", {"type": "message_start"}),
        sse("ping", {"type": "ping"}),
        gate,
        sse("message_stop", {"type": "message_stop"}),
    ]
    mock(upstream).enqueue(SseReply(steps))
    with proxy.stream("POST", "/v1/messages", content=BODY, headers=ENGAGEMENT) as resp:
        it = resp.iter_raw()
        buf = bytearray()
        # Both events must arrive while the upstream is still blocked at the gate.
        assert _read_events(it, buf, 2) == ["event: message_start", "event: ping"]
        gate.open()
        rest = b"".join(it)
    assert b"event: message_stop" in rest


def test_upstream_disconnect_becomes_error_event(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str]
) -> None:  # NFR-08
    steps: list[Any] = [
        sse("message_start", {"type": "message_start"}),
        b"event: content_block_delta\ndata: {partial",
        Disconnect(),
    ]
    mock(upstream).enqueue(SseReply(steps))
    with proxy.stream("POST", "/v1/messages", content=BODY, headers=ENGAGEMENT) as resp:
        data = b"".join(resp.iter_raw())
    events = data.split(b"\n\n")
    assert events[0].startswith(b"event: message_start")
    assert b"{partial" not in data  # incomplete event is not relayed
    assert events[1].startswith(b"event: error\n")
    payload = json.loads(events[1].split(b"data: ", 1)[1])
    assert payload["type"] == "error"
    assert payload["error"]["type"] == "api_error"


def test_client_disconnect_closes_upstream(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str]
) -> None:  # NFR-08
    gate = Gate()
    reply = SseReply([sse("message_start", {"type": "message_start"}), gate])
    mock(upstream).enqueue(reply)
    with proxy.stream("POST", "/v1/messages", content=BODY, headers=ENGAGEMENT) as resp:
        next(resp.iter_raw())
    try:
        assert reply.closed.wait(5), "upstream stream not closed after client disconnect"
    finally:
        gate.open()


def test_streamed_upstream_error_status_forwarded(
    proxy: httpx.Client, upstream: tuple[MockUpstream, str]
) -> None:  # FR-P-11
    body = {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}
    mock(upstream).enqueue(JsonReply(body, status=529))
    resp = proxy.post("/v1/messages", content=BODY, headers=ENGAGEMENT)
    assert resp.status_code == 529
    assert resp.json() == body


# --- M2: sanitize and restore end to end -----------------------------------------------------

SEEDS = [
    ("hostname", "dc01.example-canary.lan"),
    ("ipv4", "10.77.12.44"),
    ("ad_account", "EXAMPLE-CANARY\\J.Doe"),
]


def _pseudo(tmp_path: Path, value_type: str, value: str) -> str:
    cfg = Config(vault={"data_dir": str(tmp_path / "data")})
    eng = Engagements(cfg, passphrases={"demo": PASS})
    entry = eng.open("demo").lookup(value_type, value)  # type: ignore[arg-type]
    eng.close()
    assert entry is not None
    return entry.pseudonym


def test_request_sanitized_and_json_response_restored(
    make_proxy: ProxyFactory,
    upstream: tuple[MockUpstream, str],
    tmp_path: Path,
    canaries: list[str],
) -> None:  # FR-S-01, FR-R-04
    client = make_proxy(seed=SEEDS, policies={"model_notice": True})
    host = _pseudo(tmp_path, "hostname", "dc01.example-canary.lan")
    ad = _pseudo(tmp_path, "ad_account", "EXAMPLE-CANARY\\J.Doe")
    mock(upstream).enqueue(
        JsonReply(
            {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "content": [
                    {"type": "text", "text": f"{host} is up"},
                    {
                        "type": "tool_use",
                        "id": "t1",
                        "name": "Bash",
                        "input": {"command": f"ssh {ad}@{host}"},
                    },
                ],
                "usage": {"input_tokens": 3},
            }
        )
    )
    body = json.dumps(
        {
            "model": "claude-x",
            "system": [{"type": "text", "text": "cwd /work"}],
            "messages": [
                {"role": "user", "content": "check dc01.example-canary.lan and 10.77.12.44"}
            ],
        }
    )
    resp = client.post("/v1/messages", content=body, headers=ENGAGEMENT)
    assert resp.status_code == 200
    sent = mock(upstream).received[0].body
    for real in (b"dc01", b"example-canary", b"10.77.12.44"):
        assert real not in sent
    assert json.loads(sent)["system"][-1]["text"].startswith("Note from confidential-proxy")
    out = resp.json()
    assert out["content"][0]["text"] == "dc01.example-canary.lan is up"
    assert (
        out["content"][1]["input"]["command"] == "ssh EXAMPLE-CANARY\\J.Doe@dc01.example-canary.lan"
    )
    assert out["usage"] == {"input_tokens": 3}


def test_streamed_response_restored(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str], tmp_path: Path
) -> None:  # FR-R-05, T-04
    client = make_proxy(seed=SEEDS)
    host = _pseudo(tmp_path, "hostname", "dc01.example-canary.lan")
    ad = _pseudo(tmp_path, "ad_account", "EXAMPLE-CANARY\\J.Doe")
    gate = Gate()
    text = f"Host {host} found"
    tool_json = json.dumps({"user": ad})
    steps: list[Any] = [
        sse("message_start", {"type": "message_start", "message": {"id": "m", "content": []}}),
        sse(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""},
            },
        ),
        *[
            sse(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": text[i : i + 3]},
                },
            )
            for i in range(0, len(text), 3)
        ],
        sse("content_block_stop", {"type": "content_block_stop", "index": 0}),
        sse(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 1,
                "content_block": {"type": "tool_use", "id": "t", "name": "x", "input": {}},
            },
        ),
        sse(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": tool_json[:7]},
            },
        ),
        sse("ping", {"type": "ping"}),
        gate,
        sse(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": tool_json[7:]},
            },
        ),
        sse("content_block_stop", {"type": "content_block_stop", "index": 1}),
        sse("message_stop", {"type": "message_stop"}),
    ]
    mock(upstream).enqueue(SseReply(steps))
    with client.stream("POST", "/v1/messages", content=BODY, headers=ENGAGEMENT) as resp:
        it = resp.iter_raw()
        buf = bytearray()
        # ping arrives while the tool-call block is held back (FR-P-12)
        while b"event: ping" not in buf:
            buf.extend(next(it))
        gate.open()
        buf.extend(b"".join(it))
    events = [
        json.loads(e.split(b"data: ", 1)[1]) for e in bytes(buf).split(b"\n\n") if b"data: " in e
    ]
    text_out = "".join(
        e["delta"]["text"] for e in events if e["type"] == "content_block_delta" and e["index"] == 0
    )
    assert text_out == "Host dc01.example-canary.lan found"
    [tool] = [e for e in events if e["type"] == "content_block_delta" and e["index"] == 1]
    assert json.loads(tool["delta"]["partial_json"]) == {"user": "EXAMPLE-CANARY\\J.Doe"}


def test_error_and_count_tokens_responses_not_restored(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str], tmp_path: Path
) -> None:  # FR-P-11
    client = make_proxy(seed=SEEDS)
    host = _pseudo(tmp_path, "hostname", "dc01.example-canary.lan")
    err = {"type": "error", "error": {"type": "invalid_request_error", "message": host}}
    mock(upstream).enqueue(JsonReply(err, status=400), JsonReply({"input_tokens": 1, "x": host}))
    assert client.post("/v1/messages", content=BODY, headers=ENGAGEMENT).json() == err
    resp = client.post("/v1/messages/count_tokens", content=BODY, headers=ENGAGEMENT)
    assert resp.json() == {"input_tokens": 1, "x": host}
    sent = mock(upstream).received[1].body
    assert json.loads(sent)["messages"] == json.loads(BODY)["messages"]


def test_vault_changes_picked_up_without_restart(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str], tmp_path: Path
) -> None:  # FR-S-07
    client = make_proxy()
    body = json.dumps({"messages": [{"role": "user", "content": "k.vandersloot"}]})
    client.post("/v1/messages", content=body, headers=ENGAGEMENT)
    assert b"k.vandersloot" in mock(upstream).received[0].body
    cfg = Config(vault={"data_dir": str(tmp_path / "data")})
    eng = Engagements(cfg, passphrases={"demo": PASS})
    eng.open("demo").add("username", "k.vandersloot")
    eng.close()
    client.post("/v1/messages", content=body, headers=ENGAGEMENT)
    assert b"k.vandersloot" not in mock(upstream).received[1].body
