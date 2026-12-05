"""Deny-by-default request walker and block cache.

FR-S-02..05, FR-S-07, FR-S-11, FR-S-13, FR-P-13..15, D-28, D-29.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from confidential_proxy.sanitize.pipeline import PipelineBlocked
from confidential_proxy.sanitize.walker import (
    MODEL_NOTICE,
    BlockCache,
    RequestWalker,
)
from confidential_proxy.vault.matcher import VaultMatcher
from confidential_proxy.vault.store import Vault
from tests.vault_helpers import new_vault

HOST = "dc01.example-canary.lan"
IP = "10.77.12.44"


@pytest.fixture
def vault(tmp_path: Path) -> Vault:
    v = new_vault(tmp_path)
    v.add("hostname", HOST)
    v.add("ipv4", IP)
    v.add("org", "Example Canary AG")
    return v


def walker(vault: Vault, **kw: Any) -> RequestWalker:
    kw.setdefault("model_notice", False)
    return RequestWalker(
        VaultMatcher(vault.entries()),
        engagement="demo",
        version=vault.version,
        cache=kw.pop("cache", BlockCache()),
        **kw,
    )


def ps(vault: Vault, etype: str, value: str) -> str:
    e = vault.lookup(etype, value)  # type: ignore[arg-type]
    assert e is not None
    return e.pseudonym


def body(**extra: Any) -> dict[str, Any]:
    b: dict[str, Any] = {
        "model": "claude-x",
        "max_tokens": 10,
        "system": [
            {"type": "text", "text": "x-anthropic-billing-header: cc_version=1; " + HOST},
            {
                "type": "text",
                "text": f"cwd: /home/u/{HOST}",
                "cache_control": {"type": "ephemeral"},
            },
        ],
        "messages": [
            {"role": "user", "content": f"scan {IP}"},
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": f"user wants {IP}", "signature": "sig=="},
                    {"type": "redacted_thinking", "data": "opaque" + IP},
                    {"type": "text", "text": "ok"},
                    {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "mcp__example-canary__run",
                        "input": {"target": IP, HOST: {"id": HOST, "type": IP}},
                    },
                ],
            },
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_1",
                        "content": [{"type": "text", "text": f"open ports on {HOST}"}],
                    },
                    {
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": "image/png",
                            "data": "iVBOR" + IP,
                        },
                    },
                    {
                        "type": "document",
                        "source": {
                            "type": "text",
                            "media_type": "text/plain",
                            "data": f"report {HOST}",
                        },
                    },
                ],
            },
        ],
        "tools": [
            {
                "name": "mcp__example-canary__run",
                "description": f"Runs on {HOST}",
                "input_schema": {
                    "type": "object",
                    "properties": {HOST: {"type": "string", "description": IP}},
                    "required": [HOST],
                },
                "cache_control": {"type": "ephemeral"},
            }
        ],
        "tool_choice": {"type": "tool", "name": "mcp__example-canary__run"},
        "metadata": {"user_id": "abc", "note": IP},
        "brand_new_field": {"nested": [f"x {HOST}"], HOST: 1},
        "stream": True,
    }
    b.update(extra)
    return b


def test_no_real_value_survives(vault: Vault) -> None:  # FR-S-02, FR-S-03
    out = walker(vault).walk(body())
    tool_result, _image, document = out["messages"][2]["content"]  # image: see base64 test
    raw = json.dumps([tool_result, document]) + json.dumps(out["tools"])
    raw += json.dumps(out["metadata"]) + json.dumps(out["messages"][0])
    raw += json.dumps(out["brand_new_field"]) + json.dumps(out["system"][1])
    raw += json.dumps(out["messages"][1]["content"][3])
    assert HOST not in raw and IP not in raw and "dc01" not in raw


def test_positional_exemptions(vault: Vault) -> None:  # D-29
    out = walker(vault).walk(body())
    tool_use = out["messages"][1]["content"][3]
    assert tool_use["id"] == "toolu_1"
    assert tool_use["type"] == "tool_use"
    host_p = ps(vault, "hostname", HOST)
    # inside tool input, "id"/"type" keys are payload and must be sanitized
    assert tool_use["input"] == {
        "target": ps(vault, "ipv4", IP),
        host_p: {"id": host_p, "type": ps(vault, "ipv4", IP)},
    }
    assert out["messages"][2]["content"][0]["tool_use_id"] == "toolu_1"
    assert out["model"] == "claude-x" and out["stream"] is True
    assert out["system"][1]["cache_control"] == {"type": "ephemeral"}  # FR-P-15
    assert out["tools"][0]["cache_control"] == {"type": "ephemeral"}


def test_schema_keys_and_required_stay_consistent(vault: Vault) -> None:  # FR-S-03
    schema = walker(vault).walk(body())["tools"][0]["input_schema"]
    host_p = ps(vault, "hostname", HOST)
    assert list(schema["properties"]) == [host_p]
    assert schema["required"] == [host_p]


def test_thinking_blocks_untouched(vault: Vault) -> None:  # FR-S-05
    b = body()
    out = walker(vault).walk(b)
    assert out["messages"][1]["content"][0] == b["messages"][1]["content"][0]
    assert out["messages"][1]["content"][1] == b["messages"][1]["content"][1]


def test_base64_image_data_untouched_text_document_sanitized(vault: Vault) -> None:
    out = walker(vault).walk(body())
    assert out["messages"][2]["content"][1]["source"]["data"] == "iVBOR" + IP
    assert HOST not in out["messages"][2]["content"][2]["source"]["data"]


def test_tool_names_sanitized_and_valid(vault: Vault) -> None:  # D-28
    out = walker(vault).walk(body())
    netbios = ps(vault, "domain", "EXAMPLE-CANARY")
    name = out["tools"][0]["name"]
    assert name == f"mcp__{netbios.lower()}__run"
    assert out["messages"][1]["content"][3]["name"] == name
    assert out["tool_choice"]["name"] == name


def test_input_not_mutated(vault: Vault) -> None:
    b = body()
    before = copy.deepcopy(b)
    walker(vault).walk(b)
    assert b == before


def test_attribution_block_exempt_and_order_kept(vault: Vault) -> None:  # FR-S-04, FR-P-14
    b = body()
    out = walker(vault, attribution_pattern=r"^x-anthropic-billing-header:").walk(b)
    assert out["system"][0] == b["system"][0]
    assert [blk["type"] for blk in out["system"]] == ["text", "text"]
    out2 = walker(vault, attribution_pattern=None).walk(b)
    assert HOST not in out2["system"][0]["text"]


def test_model_notice_appended_last(vault: Vault) -> None:  # FR-S-13
    out = walker(vault, model_notice=True).walk(body())
    assert out["system"][-1] == {"type": "text", "text": MODEL_NOTICE}
    assert len(out["system"]) == 3
    s = walker(vault, model_notice=True).walk(body(system="plain"))
    assert s["system"] == "plain\n\n" + MODEL_NOTICE
    n = walker(vault, model_notice=True).walk({k: v for k, v in body().items() if k != "system"})
    assert n["system"] == [{"type": "text", "text": MODEL_NOTICE}]


def test_key_collision_blocks(vault: Vault) -> None:
    host_p = ps(vault, "hostname", HOST)
    b = body(metadata={HOST: 1, host_p: 2})
    with pytest.raises(PipelineBlocked, match="key_collision"):
        walker(vault).walk(b)


def test_tool_name_too_long_blocks(vault: Vault) -> None:
    long_name = "x" * 58 + "_dc01_"  # 64 chars; "dc01" -> "h0001" adds one
    b = body(
        tools=[{"name": long_name, "input_schema": {"type": "object"}}],
        tool_choice={"type": "auto"},
    )
    with pytest.raises(PipelineBlocked, match="tool_name"):
        walker(vault).walk(b)


def test_cache_hits_for_unchanged_blocks(vault: Vault) -> None:  # FR-S-07
    cache = BlockCache()
    w = walker(vault, cache=cache)
    first = w.walk(body())
    misses = cache.misses
    second = walker(vault, cache=cache).walk(body())
    assert first == second
    assert cache.misses == misses
    assert cache.hits > 0


def test_cache_invalidated_by_vault_version(vault: Vault) -> None:  # FR-S-07
    cache = BlockCache()
    walker(vault, cache=cache).walk(body())
    vault.add("username", "k.vandersloot")
    out = walker(vault, cache=cache).walk(
        body(messages=[{"role": "user", "content": "k.vandersloot"}])
    )
    assert "k.vandersloot" not in json.dumps(out)


def test_encode_json_matches_json_dumps(vault: Vault) -> None:
    from confidential_proxy.sanitize.walker import encode_json

    cache = BlockCache()
    for _ in range(2):  # second round reuses cached encodings
        w = walker(vault, cache=cache)
        out = w.walk(body())
        assert encode_json(out, w.encoded) == json.dumps(
            out, ensure_ascii=False, separators=(",", ":")
        )
