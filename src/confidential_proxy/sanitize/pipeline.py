"""Sanitizer seam and fail-closed wrapper (FR-S-01, FR-S-11, FR-S-12).

M1 has no real sanitizer yet. Content-bearing requests fail closed unless the
developer explicitly opts into the unsafe identity pass-through with
``CPROXY_UNSAFE_PASSTHROUGH=1`` (D-23). M2 replaces the pass-through with the
real pipeline; the flag is removed in M3.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, Protocol

log = logging.getLogger(__name__)

UNSAFE_PASSTHROUGH_ENV = "CPROXY_UNSAFE_PASSTHROUGH"

Endpoint = Literal["messages", "count_tokens"]


@dataclass(frozen=True, slots=True)
class RequestContext:
    request_id: str
    engagement: str
    endpoint: Endpoint


class PipelineBlocked(Exception):
    """The request must not be sent upstream.

    ``reason`` is a fixed code (e.g. ``post_check``), never request content.
    """

    def __init__(self, reason: str, status: int = 422) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


class Sanitizer(Protocol):
    name: str

    async def sanitize(self, body: bytes, ctx: RequestContext) -> bytes: ...


class UnavailableSanitizer:
    """Default in M1: refuse every content-bearing request."""

    name = "unavailable"

    async def sanitize(self, body: bytes, ctx: RequestContext) -> bytes:
        raise PipelineBlocked("no_sanitizer", status=503)


class UnsafePassthroughSanitizer:
    """Identity transform for protocol testing with synthetic data only (M1)."""

    name = "unsafe-passthrough"

    async def sanitize(self, body: bytes, ctx: RequestContext) -> bytes:
        return body


def select_sanitizer(env: Mapping[str, str]) -> Sanitizer:
    if env.get(UNSAFE_PASSTHROUGH_ENV) == "1":
        log.warning(
            "UNSAFE PASS-THROUGH ENABLED (%s=1): request bodies are forwarded WITHOUT "
            "sanitization. Use synthetic data only.",
            UNSAFE_PASSTHROUGH_ENV,
        )
        return UnsafePassthroughSanitizer()
    return UnavailableSanitizer()


async def sanitize_or_block(sanitizer: Sanitizer, body: bytes, ctx: RequestContext) -> bytes:
    """Run the sanitizer; any failure becomes ``PipelineBlocked`` (fail closed)."""
    try:
        out = await sanitizer.sanitize(body, ctx)
    except PipelineBlocked:
        raise
    except Exception as exc:
        # Type only: exception messages may contain request content (FR-A-02).
        log.error(
            "request %s blocked: sanitizer %s raised %s",
            ctx.request_id,
            sanitizer.name,
            type(exc).__name__,
        )
        raise PipelineBlocked("internal_error") from None
    if not isinstance(out, bytes):
        log.error(
            "request %s blocked: sanitizer %s returned non-bytes", ctx.request_id, sanitizer.name
        )
        raise PipelineBlocked("internal_error")
    return out
