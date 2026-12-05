"""Sanitize one string: detect, merge, replace (FR-S-08, FR-S-09, FR-S-11, D-27)."""

from __future__ import annotations

from confidential_proxy.sanitize.spans import Span, merge_spans
from confidential_proxy.vault.matcher import Hit, VaultMatcher
from confidential_proxy.vault.normalize import apply_shape, shape_of
from confidential_proxy.vault.store import Entry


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


def _overlaps(a: Hit, others: list[Hit]) -> bool:
    return any(a.start < o.end and o.start < a.end for o in others)


def vault_spans(text: str, matcher: VaultMatcher) -> list[Span]:
    """Real-value spans, excluding text that is already an issued pseudonym (FR-S-09)."""
    pseudo = [h for h, _ in matcher.find_pseudonyms(text)]
    return [
        Span(h.start, h.end, h.entry.type, 1.0, "vault", ref=h.entry)
        for h in matcher.find_reals(text)
        if not _overlaps(h, pseudo)
    ]


def sanitize_text(text: str, matcher: VaultMatcher) -> str:
    spans = merge_spans(vault_spans(text, matcher))
    if not spans:
        return text
    out = []
    pos = 0
    for s in spans:
        entry = s.ref
        assert isinstance(entry, Entry)  # noqa: S101 - set by vault_spans
        out.append(text[pos : s.start])
        out.append(pseudonym_for(entry, text[s.start : s.end]))
        pos = s.end
    out.append(text[pos:])
    return "".join(out)


def post_check(text: str, matcher: VaultMatcher) -> list[Span]:
    """Real values still present after replacement (FR-S-11). Empty means clean."""
    return merge_spans(vault_spans(text, matcher))
