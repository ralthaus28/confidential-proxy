"""Sanitize one string: detect, merge, replace (FR-S-08, FR-S-09, FR-S-11, D-27).

Spans come from the vault-exact matcher and, optionally, the regex detector.
Regex spans are mapped to their vault entry through the normalized value; the
pipeline allocates entries for new findings before this runs (D-41).
"""

from __future__ import annotations

from collections import Counter
from typing import Protocol

from confidential_proxy.sanitize.spans import Span, merge_spans
from confidential_proxy.vault.matcher import Hit, VaultMatcher
from confidential_proxy.vault.normalize import apply_shape, normalize, shape_of
from confidential_proxy.vault.store import Entry


class TextDetector(Protocol):
    name: str

    def detect_sync(self, text: str) -> list[Span]: ...


class UnmappedFinding(Exception):
    """A detector finding has no vault entry, so it cannot be replaced (FR-S-11)."""


class MemoDetector:
    """Per-request memo of detector results: each distinct string is scanned once.

    Pass 2 reuses pass-1 results, and the post-check of an unchanged string is free.
    """

    def __init__(self, inner: TextDetector) -> None:
        self.inner = inner
        self.name = inner.name
        self._memo: dict[str, list[Span]] = {}

    def detect_sync(self, text: str) -> list[Span]:
        spans = self._memo.get(text)
        if spans is None:
            spans = self.inner.detect_sync(text)
            self._memo[text] = spans
        return spans


def pseudonym_for(entry: Entry, occurrence: str) -> str:
    """Pseudonym spelling for one occurrence of a real value (D-27)."""
    if not entry.case_insensitive:
        return entry.pseudonym
    display = entry.real.reveal()
    if occurrence == display:
        return apply_shape(shape_of(display), entry.pseudonym)
    shape = shape_of(occurrence)
    if shape != "mixed":
        return apply_shape(shape, entry.pseudonym)
    return apply_shape(shape_of(display), entry.pseudonym)


def _overlaps(start: int, end: int, others: list[Hit]) -> bool:
    return any(start < o.end and o.start < end for o in others)


def _entry_for(matcher: VaultMatcher, span: Span, text: str) -> Entry | None:
    try:
        norm = normalize(span.type, text[span.start : span.end])  # type: ignore[arg-type]
    except ValueError:
        return None
    entry = matcher.by_normalized.get(norm)
    return entry if entry is not None and entry.status == "active" else None


def find_spans(
    text: str, matcher: VaultMatcher, detector: TextDetector | None = None
) -> tuple[list[Span], list[Span]]:
    """(replaceable spans, detector spans without a vault entry).

    Text that already is an issued pseudonym is excluded (FR-S-09).
    """
    # Issued pseudonyms (FR-S-09) and allowlisted values (FR-S-10) mask other matches.
    pseudo = [h for h, _ in matcher.find_pseudonyms(text)] + matcher.find_allowlisted(text)
    spans = [
        Span(h.start, h.end, h.entry.type, 1.0, "vault", ref=h.entry)
        for h in matcher.find_reals(text)
        if not _overlaps(h.start, h.end, pseudo)
    ]
    unmapped: list[Span] = []
    if detector is not None:
        for s in detector.detect_sync(text):
            if s.type == "url" or _overlaps(s.start, s.end, pseudo):
                continue  # a URL is stored and replaced through its host (D-33)
            entry = _entry_for(matcher, s, text)
            if entry is None:
                unmapped.append(s)
            else:
                spans.append(Span(s.start, s.end, s.type, s.confidence, s.detector, ref=entry))
    return spans, unmapped


def sanitize_text(
    text: str,
    matcher: VaultMatcher,
    detector: TextDetector | None = None,
    stats: Counter[tuple[str, str]] | None = None,
) -> str:
    """Replace all findings. Raises ``UnmappedFinding`` if one cannot be replaced.

    This check runs on the original text: after replacement, a fresh pseudonym next to the
    leftover of a finding would hide it from the post-check (D-48).
    """
    spans, unmapped = find_spans(text, matcher, detector)
    chosen = merge_spans(spans)
    if any(not any(c.start <= u.start and u.end <= c.end for c in chosen) for u in unmapped):
        raise UnmappedFinding
    if not chosen:
        return text
    out = []
    pos = 0
    for s in chosen:
        entry = s.ref
        if not isinstance(entry, Entry):  # pragma: no cover - set by find_spans
            raise TypeError("span without vault entry")
        out.append(text[pos : s.start])
        out.append(pseudonym_for(entry, text[s.start : s.end]))
        pos = s.end
        if stats is not None:
            stats[(s.type, s.detector)] += 1
    out.append(text[pos:])
    return "".join(out)


def post_check(
    text: str, matcher: VaultMatcher, detector: TextDetector | None = None
) -> list[Span]:
    """Real values or detector findings still present after replacement (FR-S-11)."""
    spans, unmapped = find_spans(text, matcher, detector)
    return merge_spans(spans + unmapped)
