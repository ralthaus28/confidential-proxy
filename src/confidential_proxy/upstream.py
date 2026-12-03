"""Upstream HTTP client and header policy (FR-P-06..FR-P-10, FR-P-17, D-24, D-25)."""

from __future__ import annotations

from collections.abc import Iterable

import httpx

from confidential_proxy.config import TRANSPORT_HEADERS, Config

Headers = list[tuple[bytes, bytes]]

# D-24: request headers forwarded besides anthropic-* (FR-P-06).
FORWARD_REQUEST_HEADERS = frozenset(
    {
        "authorization",  # FR-P-07: API key or OAuth token, verbatim
        "x-api-key",  # FR-P-07
        "content-type",
        "accept",
        "user-agent",
        "x-app",
        "x-client-request-id",
    }
)
FORWARD_REQUEST_PREFIXES = ("anthropic-", "x-stainless-")
PROXY_PREFIX = "x-cp-"  # FR-P-08: consumed, never forwarded
HINT_PREFIX = "x-claude-code-"  # FR-P-09

# D-25: response headers not passed back to the client.
RESPONSE_DROP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",  # body is re-framed locally
        "content-encoding",  # httpx decodes; we send identity
        "date",  # set by the local server
        "server",
    }
)


def request_headers(
    headers: Iterable[tuple[bytes, bytes]], config: Config
) -> tuple[Headers, list[str]]:
    """Return (headers to forward, names of headers dropped by policy).

    Values are forwarded byte-for-byte in their original order, including
    repeated headers. Names are lowercased.
    """
    extra = set(config.upstream.extra_request_headers)
    hints = config.policies.forward_hint_headers
    out: Headers = []
    dropped: list[str] = []
    for raw_name, value in headers:
        name = raw_name.decode("latin-1").lower()
        if name in TRANSPORT_HEADERS or name.startswith(PROXY_PREFIX):
            continue
        if (
            name in FORWARD_REQUEST_HEADERS
            or name.startswith(FORWARD_REQUEST_PREFIXES)
            or name in extra
            or (hints and name.startswith(HINT_PREFIX))
        ):
            out.append((name.encode("latin-1"), value))
        elif name not in dropped:
            dropped.append(name)
    return out, dropped


def response_headers(headers: Iterable[tuple[bytes, bytes]]) -> Headers:
    out: Headers = []
    for raw_name, value in headers:
        name = raw_name.lower()
        if name.decode("latin-1") not in RESPONSE_DROP:
            out.append((name, value))
    return out


def create_client(config: Config) -> httpx.AsyncClient:
    """Upstream client. TLS verification is always on (FR-P-17).

    ``trust_env`` honours ``HTTPS_PROXY``/``NO_PROXY`` and ``SSL_CERT_FILE``/
    ``SSL_CERT_DIR`` for custom CA bundles. Redirects are never followed, so a
    request body can only reach the configured upstream (FR-P-18).
    """
    return httpx.AsyncClient(
        timeout=httpx.Timeout(
            config.upstream.timeout_s, connect=min(30.0, config.upstream.timeout_s)
        ),
        follow_redirects=False,
        trust_env=True,
        http2=False,
    )
