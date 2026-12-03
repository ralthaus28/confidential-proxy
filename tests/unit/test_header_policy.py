"""Request/response header policy (FR-P-06..FR-P-10, D-24, D-25)."""

from __future__ import annotations

import pytest

from confidential_proxy.config import Config, ConfigError
from confidential_proxy.upstream import request_headers, response_headers
from tests.unit.test_config import load_config_from

H = list[tuple[bytes, bytes]]


def names(headers: H) -> list[bytes]:
    return [k for k, _ in headers]


CLAUDE_CODE_LIKE: H = [
    (b"host", b"127.0.0.1:8787"),
    (b"content-length", b"123"),
    (b"connection", b"keep-alive"),
    (b"accept-encoding", b"gzip, br"),
    (b"content-type", b"application/json"),
    (b"accept", b"application/json"),
    (b"user-agent", b"claude-cli/2.1.300 (external, cli)"),
    (b"authorization", b"Bearer sk-ant-oat01-SYNTHETIC"),
    (b"x-api-key", b"sk-ant-api03-SYNTHETIC"),
    (b"anthropic-version", b"2023-06-01"),
    (b"anthropic-beta", b"oauth-2025-04-20,some-future-beta-2027-01-01"),
    (b"anthropic-beta", b"second-header-instance"),
    (b"anthropic-dangerous-direct-browser-access", b"true"),
    (b"x-app", b"cli"),
    (b"x-stainless-os", b"Linux"),
    (b"x-stainless-retry-count", b"0"),
    (b"x-client-request-id", b"7b0c"),
    (b"x-cp-engagement", b"demo"),
    (b"x-cp-token", b"local-secret"),
    (b"x-claude-code-session-id", b"abc"),
    (b"x-custom-team-header", b"value"),
]


def test_forwarded_verbatim_in_order() -> None:  # FR-P-06, FR-P-07
    out, dropped = request_headers(CLAUDE_CODE_LIKE, Config())
    assert out == [
        (b"content-type", b"application/json"),
        (b"accept", b"application/json"),
        (b"user-agent", b"claude-cli/2.1.300 (external, cli)"),
        (b"authorization", b"Bearer sk-ant-oat01-SYNTHETIC"),
        (b"x-api-key", b"sk-ant-api03-SYNTHETIC"),
        (b"anthropic-version", b"2023-06-01"),
        (b"anthropic-beta", b"oauth-2025-04-20,some-future-beta-2027-01-01"),
        (b"anthropic-beta", b"second-header-instance"),
        (b"anthropic-dangerous-direct-browser-access", b"true"),
        (b"x-app", b"cli"),
        (b"x-stainless-os", b"Linux"),
        (b"x-stainless-retry-count", b"0"),
        (b"x-client-request-id", b"7b0c"),
    ]
    # Consumed/transport headers are not "dropped" findings; unknown ones are.
    assert dropped == ["x-claude-code-session-id", "x-custom-team-header"]


def test_proxy_headers_never_forwarded() -> None:  # FR-P-08
    out, _ = request_headers(CLAUDE_CODE_LIKE, Config())
    assert not any(k.startswith(b"x-cp-") for k in names(out))


def test_hint_headers_forwarded_only_when_enabled() -> None:  # FR-P-09
    cfg = Config(policies={"forward_hint_headers": True})
    out, dropped = request_headers(CLAUDE_CODE_LIKE, cfg)
    assert (b"x-claude-code-session-id", b"abc") in out
    assert dropped == ["x-custom-team-header"]


def test_extra_request_headers_config() -> None:  # D-24
    cfg = Config(upstream={"extra_request_headers": ["X-Custom-Team-Header"]})
    out, dropped = request_headers(CLAUDE_CODE_LIKE, cfg)
    assert (b"x-custom-team-header", b"value") in out
    assert dropped == ["x-claude-code-session-id"]


@pytest.mark.parametrize(
    "name", ["x-cp-token", "host", "content-length", "connection", "transfer-encoding", "a b", ""]
)
def test_extra_request_headers_rejects_unsafe_names(name: str) -> None:
    with pytest.raises(ConfigError, match="extra_request_headers"):
        load_config_from({"upstream": {"extra_request_headers": [name]}})


def test_header_names_case_insensitive() -> None:
    out, _ = request_headers([(b"Anthropic-Beta", b"X"), (b"X-CP-Token", b"t")], Config())
    assert out == [(b"anthropic-beta", b"X")]


def test_response_headers_drop_hop_by_hop_and_encoding() -> None:  # FR-P-10, D-25
    upstream = [
        (b"content-type", b"text/event-stream; charset=utf-8"),
        (b"retry-after", b"3"),
        (b"x-should-retry", b"true"),
        (b"request-id", b"req_011SYNTHETIC"),
        (b"anthropic-ratelimit-unified-status", b"allowed"),
        (b"anthropic-ratelimit-tokens-remaining", b"1000"),
        (b"cf-ray", b"abc"),
        (b"content-encoding", b"gzip"),
        (b"content-length", b"55"),
        (b"transfer-encoding", b"chunked"),
        (b"connection", b"keep-alive"),
        (b"keep-alive", b"timeout=5"),
        (b"date", b"Thu, 03 Dec 2026 00:00:00 GMT"),
        (b"server", b"cloudflare"),
    ]
    assert response_headers(upstream) == [
        (b"content-type", b"text/event-stream; charset=utf-8"),
        (b"retry-after", b"3"),
        (b"x-should-retry", b"true"),
        (b"request-id", b"req_011SYNTHETIC"),
        (b"anthropic-ratelimit-unified-status", b"allowed"),
        (b"anthropic-ratelimit-tokens-remaining", b"1000"),
        (b"cf-ray", b"abc"),
    ]
