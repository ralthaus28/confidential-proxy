"""Request sanitization pipeline and its fail-closed wrapper (FR-S-01, FR-S-11, FR-S-12).

M2 pipeline: decode -> deny-by-default walk with the vault-exact detector
(cached per block) -> per-string post-check -> model notice -> encode.
Any failure blocks the request; nothing is sent upstream.
"""

from __future__ import annotations

import json
import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal, Protocol

if TYPE_CHECKING:
    from collections.abc import Mapping

    from confidential_proxy.config import Config, EngagementOverrides, PseudonymsConfig
    from confidential_proxy.detectors.regex import RegexDetector
    from confidential_proxy.engagement import Engagements
    from confidential_proxy.sanitize.spans import Span
    from confidential_proxy.vault.matcher import VaultMatcher

log = logging.getLogger(__name__)

Endpoint = Literal["messages", "count_tokens"]

MAX_DETECT_ROUNDS = 10


@dataclass(frozen=True, slots=True)
class RequestContext:
    request_id: str
    engagement: str
    endpoint: Endpoint


@dataclass
class SanitizeReport:
    """Audit facts about one request (FR-A-01). Never contains real values."""

    new_entries: list[dict[str, str]] = field(default_factory=list)
    replacements: dict[str, int] = field(default_factory=dict)
    cache_hits: int = 0
    cache_misses: int = 0
    durations_ms: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Sanitized:
    body: bytes
    matcher: VaultMatcher | None
    """Matcher for restoring the response; None means do not restore."""
    report: SanitizeReport = field(default_factory=SanitizeReport)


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
    """Two-pass pipeline (D-41): detect + allocate, then replace + post-check."""

    name = "vault"

    def __init__(self, config: Config, engagements: Engagements) -> None:
        from confidential_proxy.sanitize.walker import BlockCache

        self._config = config
        self._engagements = engagements
        self._cache = BlockCache()

    def _detector(self, engagement: str, matcher: VaultMatcher) -> RegexDetector | None:
        return build_regex_detector(
            self._config,
            self._engagements.overrides(engagement),
            matcher,
            self._engagements.open(engagement).pseudonyms,
        )

    async def sanitize(self, body: bytes, ctx: RequestContext) -> Sanitized:
        from confidential_proxy.sanitize.walker import DetectWalker, RequestWalker, encode_json

        report = SanitizeReport()
        hits0, misses0 = self._cache.hits, self._cache.misses
        t0 = time.monotonic()
        snapshot = self._engagements.snapshot(ctx.engagement)
        try:
            parsed = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise PipelineBlocked("decode_error") from None
        if not isinstance(parsed, dict):
            raise PipelineBlocked("decode_error")
        from confidential_proxy.sanitize.text import MemoDetector

        attribution = self._config.policies.attribution_pattern
        digests: dict[int, str] = {}
        raw = self._detector(ctx.engagement, snapshot.matcher)
        fingerprint = raw.fingerprint if raw is not None else ""
        detector = MemoDetector(raw) if raw is not None else None
        # New entries can teach the detector new domains, which can reveal more findings in
        # text it has already seen. Repeat until its knowledge no longer changes (D-48).
        for _ in range(MAX_DETECT_ROUNDS):
            if detector is None:
                break
            scan = DetectWalker(
                snapshot.matcher, engagement=ctx.engagement, version=snapshot.version,
                cache=self._cache, detector=detector, digests=digests,
                attribution_pattern=attribution, fingerprint=fingerprint,
            )  # fmt: skip
            scan.walk(parsed)
            new = self._allocate(ctx, snapshot.matcher, scan.findings)
            scan.commit()
            if not new:
                break
            report.new_entries += new
            snapshot = self._engagements.snapshot(ctx.engagement)
            raw = self._detector(ctx.engagement, snapshot.matcher)
            if raw is None or raw.fingerprint == fingerprint:
                break
            fingerprint, detector = raw.fingerprint, MemoDetector(raw)
        else:
            raise PipelineBlocked("detection_unstable")
        t1 = time.monotonic()
        stats: Counter[tuple[str, str]] = Counter()
        walker = RequestWalker(
            snapshot.matcher,
            engagement=ctx.engagement,
            version=snapshot.version,
            cache=self._cache,
            model_notice=self._config.policies.model_notice,
            attribution_pattern=attribution,
            detector=detector,
            stats=stats,
            digests=digests,
            fingerprint=fingerprint,
        )
        out = walker.walk(parsed)
        data = encode_json(out, walker.encoded).encode()
        t2 = time.monotonic()
        report.replacements = {f"{t}:{d}": n for (t, d), n in sorted(stats.items())}
        report.cache_hits = self._cache.hits - hits0
        report.cache_misses = self._cache.misses - misses0
        report.durations_ms = {"detect": (t1 - t0) * 1000, "sanitize": (t2 - t1) * 1000}
        return Sanitized(data, snapshot.matcher, report)

    def _allocate(
        self, ctx: RequestContext, matcher: VaultMatcher, findings: Mapping[tuple[str, str], Span]
    ) -> list[dict[str, str]]:
        """FR-D-15 / D-03: store new findings; a collision blocks the request (FR-V-07)."""
        from confidential_proxy.vault.normalize import normalize
        from confidential_proxy.vault.store import VaultCollision, VaultFull

        vault = self._engagements.open(ctx.engagement)
        new: list[dict[str, str]] = []
        for (etype, value), span in sorted(findings.items(), key=lambda kv: kv[1].start):
            try:
                norm = normalize(etype, value)  # type: ignore[arg-type]
            except ValueError:
                continue
            if norm in matcher.by_normalized or norm.lower() in matcher.allowlisted:
                continue
            before = vault.version
            try:
                entry = vault.add(
                    etype,  # type: ignore[arg-type]
                    value,
                    source=f"detector:{span.detector}",
                    confidence=span.confidence,
                    request_id=ctx.request_id,
                )
            except VaultCollision:
                raise PipelineBlocked("vault_collision") from None
            except VaultFull:
                raise PipelineBlocked("vault_full") from None
            except ValueError:
                continue
            if vault.version != before:
                new.append({"pseudonym": entry.pseudonym, "type": entry.type,
                            "detector": span.detector})  # fmt: skip
        return new


def build_regex_detector(
    config: Config,
    overrides: EngagementOverrides,
    matcher: VaultMatcher,
    pseudonyms: PseudonymsConfig,
) -> RegexDetector | None:
    """The engagement's regex detector, or None when disabled (FR-C-03)."""
    from confidential_proxy.config import AllowlistConfig
    from confidential_proxy.detectors.allowlist import Allowlist
    from confidential_proxy.detectors.regex import RegexDetector

    cfg = config.detectors.regex
    if not cfg.enabled:
        return None
    allow = Allowlist(
        config.allowlist,
        extra=[overrides.allowlist, AllowlistConfig(values=sorted(matcher.allowlisted))],
    )
    return RegexDetector(
        allow,
        known_domains=frozenset(matcher.known_domains),
        extra_patterns=[*cfg.extra_patterns, *overrides.extra_patterns],
        domain_suffix=pseudonyms.domain_suffix,
        ipv4_pool=pseudonyms.ipv4_pool,
    )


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
