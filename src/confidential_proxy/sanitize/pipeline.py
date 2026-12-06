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

from confidential_proxy.sanitize.spans import Span

if TYPE_CHECKING:
    from collections.abc import Mapping

    from confidential_proxy.config import Config, EngagementOverrides, PseudonymsConfig
    from confidential_proxy.detectors.allowlist import Allowlist
    from confidential_proxy.detectors.ner import NerDetector
    from confidential_proxy.detectors.regex import RegexDetector
    from confidential_proxy.engagement import Engagements, VaultSnapshot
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
    ignored: list[dict[str, object]] = field(default_factory=list)
    """Findings below the threshold as type, keyed hash and score (FR-D-16)."""
    degraded: list[str] = field(default_factory=list)
    """Detector stages that failed and were skipped (``on_error: degrade``)."""
    ner_chunks: dict[str, int] = field(default_factory=dict)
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

    def __init__(
        self, config: Config, engagements: Engagements, ner: NerDetector | None = None
    ) -> None:
        from confidential_proxy.sanitize.walker import BlockCache

        self._config = config
        self._engagements = engagements
        self._cache = BlockCache()
        self._ner = ner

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
        self._engagements.snapshot(ctx.engagement)  # unknown or locked: fail before any work
        try:
            parsed = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            raise PipelineBlocked("decode_error") from None
        if not isinstance(parsed, dict):
            raise PipelineBlocked("decode_error")
        from confidential_proxy.sanitize.text import MemoDetector

        names = await self._scan_names(ctx, parsed, report)
        # No await below this line: other requests must not change the vault between
        # detection and replacement.
        tn = time.monotonic()
        snapshot = self._engagements.snapshot(ctx.engagement)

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
        named = self._allocate(ctx, snapshot.matcher, self._new_names(ctx, names, snapshot, raw))
        if named:
            report.new_entries += named
            snapshot = self._engagements.snapshot(ctx.engagement)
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
        report.durations_ms = {
            "ner": (tn - t0) * 1000,
            "detect": (t1 - tn) * 1000,
            "sanitize": (t2 - t1) * 1000,
        }
        return Sanitized(data, snapshot.matcher, report)

    async def _scan_names(
        self, ctx: RequestContext, parsed: dict[str, object], report: SanitizeReport
    ) -> Mapping[tuple[str, str], float]:
        """NER stage (FR-D-05). Fails closed unless ``on_error: degrade`` (D-47)."""
        if self._ner is None:
            return {}
        from confidential_proxy.detectors.ner import NerError
        from confidential_proxy.detectors.prose import prose_strings

        vault = self._engagements.open(ctx.engagement)
        texts = list(prose_strings(parsed))
        try:
            result = await self._ner.scan(texts, vault)
        except (NerError, TimeoutError) as exc:
            timeout = isinstance(exc, TimeoutError)
            log.warning("request %s: NER %s", ctx.request_id, "timed out" if timeout else exc)
            if self._config.detectors.ner.on_error == "block":
                # 503 makes Claude Code retry; the retry continues with the stored results.
                if timeout:
                    raise PipelineBlocked("ner_timeout", status=503) from None
                raise PipelineBlocked("ner_error") from None
            report.degraded.append("ner")
            result = await self._ner.scan(texts, vault, cached_only=True)
        report.ner_chunks = {"scanned": result.scanned_chunks, "cached": result.cached_chunks}
        report.ignored = [
            {"type": t, "hash": vault.value_hash(v), "score": s} for t, v, s in result.ignored
        ]
        return result.findings

    def _new_names(
        self,
        ctx: RequestContext,
        names: Mapping[tuple[str, str], float],
        snapshot: VaultSnapshot,
        detector: RegexDetector | None,
    ) -> dict[tuple[str, str], Span]:
        if not names:
            return {}
        overrides = self._engagements.overrides(ctx.engagement)
        allow = build_allowlist(self._config, overrides, snapshot.matcher)
        return {
            key: Span(0, len(key[1]), key[0], score, "ner")
            for key, score in names.items()
            if is_new_name(key[0], key[1], snapshot.matcher, detector, allow)
        }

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


def build_allowlist(
    config: Config, overrides: EngagementOverrides, matcher: VaultMatcher
) -> Allowlist:
    from confidential_proxy.config import AllowlistConfig
    from confidential_proxy.detectors.allowlist import Allowlist

    vault_values = AllowlistConfig(values=sorted(matcher.allowlisted))
    return Allowlist(config.allowlist, extra=[overrides.allowlist, vault_values])


def is_new_name(
    etype: str,
    value: str,
    matcher: VaultMatcher,
    detector: RegexDetector | None,
    allow: Allowlist,
) -> bool:
    """Whether an NER finding adds something to the earlier stages (FR-D-01, FR-D-14)."""
    from confidential_proxy.detectors.regex import PSEUDONYM_TOKEN
    from confidential_proxy.sanitize.text import find_spans

    if allow.allowed(etype, value) or PSEUDONYM_TOKEN.search(value):
        return False
    if matcher.find_pseudonyms(value) or matcher.find_allowlisted(value):
        return False
    spans, unmapped = find_spans(value, matcher, detector)
    return not any(s.start == 0 and s.end == len(value) for s in spans + unmapped)


def build_regex_detector(
    config: Config,
    overrides: EngagementOverrides,
    matcher: VaultMatcher,
    pseudonyms: PseudonymsConfig,
) -> RegexDetector | None:
    """The engagement's regex detector, or None when disabled (FR-C-03)."""
    from confidential_proxy.detectors.regex import RegexDetector

    cfg = config.detectors.regex
    if not cfg.enabled:
        return None
    return RegexDetector(
        build_allowlist(config, overrides, matcher),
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
