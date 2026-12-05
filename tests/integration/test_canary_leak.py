"""T-05 canary leak test (release gate): a scripted session through the proxy.

Every canary of tests/fixtures/canaries.tsv is embedded in prompts, system
blocks, tool definitions, tool results and (restored) assistant history.
``seed`` canaries are seeded first; ``detect`` canaries must be found by the
detectors. Afterwards no canary may appear in any byte sent upstream, in the
audit files, in the sanitized captures or in the logs.
"""

from __future__ import annotations

import gzip
import itertools
import json
import logging
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from confidential_proxy.app import create_app
from confidential_proxy.config import Config
from confidential_proxy.engagement import Engagements
from confidential_proxy.restore.sse import SseParser
from confidential_proxy.vault.keys import KdfParams
from tests.conftest import load_canary_rows
from tests.mock_upstream import JsonReply, MockUpstream, SseReply, serve_in_thread, sse

PASS = "canary session passphrase"
HEADERS = {"x-cp-engagement": "canary", "anthropic-version": "2023-06-01",
           "authorization": "Bearer sk-ant-oat01-SYNTHETIC"}  # fmt: skip

ROWS = load_canary_rows()
BY_TYPE: dict[str, list[str]] = defaultdict(list)
for _t, _m, _v in ROWS:
    BY_TYPE[f"{_t}:{_m}"].append(_v)
DETECT = defaultdict(
    list, {k.split(":")[0]: v for k, v in BY_TYPE.items() if k.endswith(":detect")}
)
SEED = [(t, v) for t, m, v in ROWS if m == "seed"]


def lines(*parts: str) -> str:
    return "\n".join(parts)


def tool_outputs() -> dict[str, str]:
    ips = itertools.cycle(DETECT["ipv4"])
    nmap = lines(*(f"Nmap scan report for {h} ({next(ips)})\n445/tcp open  microsoft-ds"
                   for h in DETECT["hostname"]))  # fmt: skip
    nmap += "\n" + lines(*(f"Nmap scan report for {ip}" for ip in DETECT["ipv4"]))
    secrets = itertools.cycle(DETECT["secret"])
    nxc = lines(*(f"SMB  {next(ips)}  445  DC01  [+] {ad}:{next(secrets)} (Pwn3d!)"
                  for ad in DETECT["ad_account"]))  # fmt: skip
    nxc += "\n" + lines(*(f"$ nxc smb {next(ips)} -u {u} -p 'x7Lq!'" for u in DETECT["username"]))
    dump = lines(*(f"{u}:{1100 + i}:aad3b435b51404eeaad3b435b51404ee:{h}:::"
                   for i, (u, h) in enumerate(zip(itertools.cycle(DETECT["username"]),
                                                  DETECT["hash"], strict=False))))  # fmt: skip
    config = lines(*(f'{i + 1:6}→DB_PASSWORD="{s}"' for i, s in enumerate(DETECT["secret"])))
    misc = lines(
        *(f"From: {e}" for e in DETECT["email"]),
        *(f"GET {u} HTTP/1.1" for u in DETECT["url"]),
        *(f"ether {m} brd ff:ff:ff:ff:ff:ff" for m in DETECT["mac"]),
        *(f"inet6 {a}/64 scope global" for a in DETECT["ipv6"]),
        *(f"in scope: {c}" for c in DETECT["ipv4_cidr"]),
        *(f"Domain: {d}" for d in DETECT["domain"]),
    )
    return {"nmap": nmap, "nxc": nxc, "dump": dump, "config": config, "misc": misc}


def seeded_prose() -> str:
    return " ".join(f"Please also consider {v}." for _, v in SEED)


def tool_def(org: str) -> dict[str, Any]:
    return {
        "name": "mcp__reptor__create_finding",
        "description": f"Creates a finding in the report for {org}",
        "input_schema": {"type": "object", "properties": {"title": {"type": "string"}}},
    }


def system(domain: str) -> list[dict[str, Any]]:
    return [
        {"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.337; cc_entrypoint=cli"},
        {"type": "text", "text": f"Working directory: /home/tester/engagements/{domain}\nPlatform: linux",
         "cache_control": {"type": "ephemeral"}},
    ]  # fmt: skip


@pytest.fixture
def session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[httpx.Client, MockUpstream, Engagements]]:
    import confidential_proxy.vault.store as store_mod

    monkeypatch.setattr(store_mod, "DEFAULT_KDF", KdfParams(n=2**10))
    mock = MockUpstream()
    with serve_in_thread(mock.app) as upstream_url:
        cfg = Config(
            upstream={"base_url": upstream_url, "timeout_s": 10},
            vault={"data_dir": str(tmp_path / "data")},
            audit={"dir": str(tmp_path / "state")},
        )
        eng = Engagements(cfg, passphrases={"canary": PASS})
        vault = eng.create("canary", passphrase=PASS)
        for etype, value in SEED:
            vault.add(etype, value)  # type: ignore[arg-type]
        vault.close()
        engagements = Engagements(cfg, passphrases={"canary": PASS})
        with (
            serve_in_thread(create_app(cfg, engagements=engagements)) as proxy_url,
            httpx.Client(base_url=proxy_url, timeout=30) as client,
        ):
            yield client, mock, Engagements(cfg, passphrases={"canary": PASS})


def pseudonym(eng: Engagements, etype: str, value: str) -> str:
    entry = eng.open("canary").lookup(etype, value)  # type: ignore[arg-type]
    assert entry is not None, f"canary of type {etype} not in vault"
    return entry.pseudonym


def assemble_sse(raw: bytes) -> list[dict[str, Any]]:
    blocks: dict[int, dict[str, Any]] = {}
    partial: dict[int, str] = defaultdict(str)
    for event in SseParser().feed(raw):
        data = json.loads(event.data) if event.data else {}
        if data.get("type") == "content_block_start":
            blocks[data["index"]] = dict(data["content_block"])
        elif data.get("type") == "content_block_delta":
            delta = data["delta"]
            if delta["type"] == "text_delta":
                blocks[data["index"]]["text"] += delta["text"]
            elif delta["type"] == "thinking_delta":
                blocks[data["index"]]["thinking"] += delta["thinking"]
            elif delta["type"] == "signature_delta":
                blocks[data["index"]]["signature"] = delta["signature"]
            elif delta["type"] == "input_json_delta":
                partial[data["index"]] += delta["partial_json"]
    for i, text in partial.items():
        blocks[i]["input"] = json.loads(text)
    return [blocks[i] for i in sorted(blocks)]


def test_no_canary_leaves_the_machine(
    session: tuple[httpx.Client, MockUpstream, Engagements],
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    client, mock, eng = session
    out = tool_outputs()
    org = next(v for t, v in SEED if t == "org")
    domain = DETECT["domain"][0]
    base = {"model": "claude-x", "max_tokens": 1024, "system": system(domain),
            "tools": [tool_def(org)], "stream": False}  # fmt: skip

    # Turn 1: user prompt with seeded values; model answers with a tool call.
    first_host = DETECT["hostname"][0]
    messages: list[dict[str, Any]] = [
        {"role": "user", "content": seeded_prose() + f" Start with {first_host}."}
    ]
    resp = client.post("/v1/messages", json={**base, "messages": messages}, headers=HEADERS)
    assert resp.status_code == 200, resp.text
    host_p = pseudonym(eng, "hostname", first_host)
    mock.enqueue(JsonReply({"id": "m2", "type": "message", "role": "assistant", "content": [
        {"type": "text", "text": f"I will scan {host_p}."},
        {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": f"nmap -sV {host_p}"}},
    ]}))  # fmt: skip
    resp = client.post("/v1/messages", json={**base, "messages": messages}, headers=HEADERS)
    reply = resp.json()
    assert reply["content"][1]["input"]["command"] == f"nmap -sV {first_host}"  # restored locally

    # Turn 2: tool results with scanner output; streamed answer with split pseudonyms.
    messages += [
        {"role": "assistant", "content": reply["content"]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                                      "content": out["nmap"] + "\n" + out["nxc"]}]},
    ]  # fmt: skip
    resp = client.post("/v1/messages", json={**base, "messages": messages}, headers=HEADERS)
    assert resp.status_code == 200, resp.text
    ad = DETECT["ad_account"][0]
    ip = DETECT["ipv4"][0]
    text = f"Owned {pseudonym(eng, 'ad_account', ad)} on {pseudonym(eng, 'ipv4', ip)}."
    tool_json = json.dumps({"file_path": f"/srv/{pseudonym(eng, 'hostname', first_host)}/app.env"})
    steps: list[Any] = [
        sse("message_start", {"type": "message_start", "message": {"id": "m3", "content": []}}),
        sse("content_block_start", {"type": "content_block_start", "index": 0,
                                    "content_block": {"type": "thinking", "thinking": ""}}),
        sse("content_block_delta", {"type": "content_block_delta", "index": 0,
                                    "delta": {"type": "thinking_delta", "thinking": "plan next"}}),
        sse("content_block_delta", {"type": "content_block_delta", "index": 0,
                                    "delta": {"type": "signature_delta", "signature": "c2ln"}}),
        sse("content_block_stop", {"type": "content_block_stop", "index": 0}),
        sse("content_block_start", {"type": "content_block_start", "index": 1,
                                    "content_block": {"type": "text", "text": ""}}),
        *[sse("content_block_delta", {"type": "content_block_delta", "index": 1,
                                      "delta": {"type": "text_delta", "text": text[i:i + 5]}})
          for i in range(0, len(text), 5)],
        sse("content_block_stop", {"type": "content_block_stop", "index": 1}),
        sse("content_block_start", {"type": "content_block_start", "index": 2,
                                    "content_block": {"type": "tool_use", "id": "t2", "name": "Read", "input": {}}}),
        sse("content_block_delta", {"type": "content_block_delta", "index": 2,
                                    "delta": {"type": "input_json_delta", "partial_json": tool_json}}),
        sse("content_block_stop", {"type": "content_block_stop", "index": 2}),
        sse("message_stop", {"type": "message_stop"}),
    ]  # fmt: skip
    mock.enqueue(SseReply(steps))
    with client.stream("POST", "/v1/messages", json={**base, "messages": messages, "stream": True},
                       headers=HEADERS) as stream:  # fmt: skip
        content = assemble_sse(b"".join(stream.iter_raw()))
    assert content[1]["text"] == f"Owned {ad} on {ip}."
    assert content[0]["thinking"] == "plan next"

    # Turn 3: file content, dumps, mail headers, URLs, MACs, IPv6, networks, domains.
    messages += [
        {"role": "assistant", "content": content},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t2", "content": [
            {"type": "text", "text": out["config"]},
            {"type": "text", "text": out["dump"] + "\n" + out["misc"]},
        ]}]},
    ]  # fmt: skip
    resp = client.post("/v1/messages", json={**base, "messages": messages}, headers=HEADERS)
    assert resp.status_code == 200, resp.text

    # Subagent and token counting see the same history.
    sub = {**base, "system": [{"type": "text", "text": f"You are a subagent for {org}."}],
           "messages": [{"role": "user", "content": out["misc"] + "\n" + seeded_prose()}]}  # fmt: skip
    assert client.post("/v1/messages", json=sub, headers=HEADERS).status_code == 200
    resp = client.post(
        "/v1/messages/count_tokens", json={**base, "messages": messages}, headers=HEADERS
    )
    assert resp.status_code == 200

    # --- assertions -------------------------------------------------------------------------
    canaries = [v.lower() for _, _, v in ROWS]

    def leaks(blob: str) -> list[str]:
        low = blob.lower()
        return [f"{t}/{m}" for (t, m, v), c in zip(ROWS, canaries, strict=True) if c in low]

    assert len(mock.received) == 7
    for rec in mock.received:
        decoded = json.dumps(json.loads(rec.body), ensure_ascii=False)
        strings = "\n".join(_strings(json.loads(rec.body)))
        assert leaks(rec.body.decode("utf-8", "replace") + decoded + strings) == [], rec.path
        assert "authorization" in {k for k, _ in rec.headers}
    state = tmp_path / "state"
    files = [p for p in state.rglob("*") if p.is_file()]
    assert any(p.suffix == ".gz" for p in files) and any(p.suffix == ".jsonl" for p in files)
    for p in files:
        data = gzip.decompress(p.read_bytes()) if p.suffix == ".gz" else p.read_bytes()
        assert leaks(data.decode("utf-8", "replace")) == [], p.name
    assert leaks(caplog.text) == []
    captured = capsys.readouterr()
    assert leaks(captured.out + captured.err) == []
    # every detect-mode canary was actually learned by the vault (not merely absent)
    vault = eng.open("canary")
    for etype, mode, value in ROWS:
        if mode == "detect" and etype != "url":
            assert vault.lookup(etype, value) is not None, f"{etype} canary not detected"  # type: ignore[arg-type]


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _strings(v)
