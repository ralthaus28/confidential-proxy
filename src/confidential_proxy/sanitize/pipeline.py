"""Request sanitization pipeline and its fail-closed wrapper (FR-S-01, FR-S-11, FR-S-12).

M2 pipeline: decode -> deny-by-default walk with the vault-exact detector
(cached per block) -> per-string post-check -> model notice -> encode.
Any failure blocks the request; nothing is sent upstream.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Protocol

if TYPE_CHECKING:
    from confidential_proxy.config import Config
    from confidential_proxy.engagement import Engagements
    from confidential_proxy.vault.matcher import VaultMatcher

log = logging.getLogger(__name__)

Endpoint = Literal["messages", "count_tokens"]


@dataclass(frozen=True, slots=True)
class RequestContext:
    request_id: str
    engagement: str
    endpoint: Endpoint


@dataclass(frozen=True, slots=True)
class Sanitized:
    body: bytes
    matcher: VaultMatcher | None
    """Matcher for restoring the response; None means do not restore."""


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

    async def sanitize(self, body: bytes, ctx: RequestContext) -> Sanitized: ...


class VaultSanitizer:
    name = "vault"

    def __init__(self, config: Config, engagements: Engagements) -> None:
        from confidential_proxy.sanitize.walker import BlockCache

        self._config = config
        self._engagements = engagements
        self._cache = BlockCache()

    async def sanitize(self, body: bytes, ctx: RequestContext) -> Sanitized:
        from confidential_proxy.sanitize.walker import RequestWalker

        snapshot = self._engagements.snapshot(ctx.engagement)
        try:
            parsed = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise PipelineBlocked("decode_error") from None
        if not isinstance(parsed, dict):
            raise PipelineBlocked("decode_error")
        walker = RequestWalker(
            snapshot.matcher,
            engagement=ctx.engagement,
            version=snapshot.version,
            cache=self._cache,
            model_notice=self._config.policies.model_notice,
            attribution_pattern=self._config.policies.attribution_pattern,
        )
        out = walker.walk(parsed)
        data = json.dumps(out, ensure_ascii=False, separators=(",", ":")).encode()
        return Sanitized(data, snapshot.matcher)


async def sanitize_or_block(sanitizer: Sanitizer, body: bytes, ctx: RequestContext) -> Sanitized:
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
    if not isinstance(out, Sanitized) or not isinstance(out.body, bytes):
        log.error(
            "request %s blocked: sanitizer %s returned bad result", ctx.request_id, sanitizer.name
        )
        raise PipelineBlocked("internal_error")
    return out
