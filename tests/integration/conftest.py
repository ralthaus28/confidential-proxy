"""Shared fixtures for integration tests: mock upstream + proxy in threads (T-04)."""

from __future__ import annotations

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
from tests.mock_upstream import MockUpstream, serve_in_thread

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
