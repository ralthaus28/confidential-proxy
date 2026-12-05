"""T-07 fail-closed paths through the real proxy: nothing may reach the upstream."""

from __future__ import annotations

import json

import pytest

from confidential_proxy.detectors.regex import RegexDetector
from confidential_proxy.sanitize.pipeline import VaultSanitizer
from tests.integration.conftest import ENGAGEMENT, ProxyFactory, mock
from tests.mock_upstream import MockUpstream

BODY = json.dumps({"messages": [{"role": "user", "content": "scan 10.44.9.1"}]})


def _boom(self: RegexDetector, text: str) -> list[object]:
    raise RuntimeError("detector crashed")


def test_detector_exception_blocks(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(RegexDetector, "detect_sync", _boom)
    client = make_proxy()
    resp = client.post("/v1/messages", content=BODY, headers=ENGAGEMENT)
    assert resp.status_code == 422
    assert resp.json()["error"]["message"].endswith("internal_error")
    assert mock(upstream).received == []


def test_post_check_hit_blocks(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(VaultSanitizer, "_allocate", lambda self, ctx, m, f: [])
    client = make_proxy()
    resp = client.post("/v1/messages", content=BODY, headers=ENGAGEMENT)
    assert resp.status_code == 422
    assert resp.json()["error"]["message"].endswith("post_check")
    assert mock(upstream).received == []


def test_invalid_engagement_config_blocks(
    make_proxy: ProxyFactory, upstream: tuple[MockUpstream, str], tmp_path: object
) -> None:
    from pathlib import Path

    client = make_proxy()
    (Path(str(tmp_path)) / "data" / "demo" / "engagement.yaml").write_text("nope: 1\n")
    resp = client.post("/v1/messages", content=BODY, headers=ENGAGEMENT)
    assert resp.status_code == 422
    assert mock(upstream).received == []
