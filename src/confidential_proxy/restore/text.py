"""Restore pseudonyms in text, batch and streaming (FR-R-01, FR-R-03, FR-R-05, D-27)."""

from __future__ import annotations

import re

from confidential_proxy.sanitize.spans import Span, merge_spans
from confidential_proxy.vault.matcher import Hit, VaultMatcher
from confidential_proxy.vault.normalize import apply_shape, shape_of
from confidential_proxy.vault.store import Entry


def real_for(entry: Entry, occurrence: str) -> str:
    display = entry.real.reveal()
    if not entry.case_insensitive:
        return display
    if occurrence == apply_shape(shape_of(display), entry.pseudonym):
        return display
    shape = shape_of(occurrence)
    if shape == "upper":
        return display.upper()
    if shape == "lower":
        return display.lower()
    return display


def _replace(text: str, hits: list[Hit], matcher: VaultMatcher) -> str:
    spans = merge_spans(
        [Span(h.start, h.end, h.entry.type, 1.0, "pseudo", ref=h.entry) for h in hits]
    )
    out = []
    pos = 0
    for s in spans:
        entry = s.ref
        assert isinstance(entry, Entry)  # noqa: S101
        occurrence = text[s.start : s.end]
        out.append(text[pos : s.start])
        out.append(real_for(entry, occurrence) if matcher.restorable(entry) else occurrence)
        pos = s.end
    out.append(text[pos:])
    return "".join(out)


def restore_text(text: str, matcher: VaultMatcher) -> str:
    hits = [h for h, _ in matcher.find_pseudonyms(text)]
    return _replace(text, hits, matcher) if hits else text


class StreamingTextRestorer:
    """Restores a text stream delta by delta (FR-R-05).

    Holds back the tail that could still be the start of a pseudonym, so a
    pseudonym split across deltas is restored as a whole. The output equals
    ``restore_text`` of the concatenated input.
    """

    def __init__(self, matcher: VaultMatcher) -> None:
        self._m = matcher
        self._buf = ""
        self._before = ""

    def feed(self, delta: str) -> str:
        self._buf += delta
        return self._emit(final=False)

    def flush(self) -> str:
        return self._emit(final=True)

    def _emit(self, *, final: bool) -> str:
        buf = self._buf
        if not buf:
            return ""
        found = self._m.find_pseudonyms(buf, before=self._before, final=final)
        cut = len(buf) if final else max(0, len(buf) - max(self._m.max_pseudonym_len - 1, 0))
        moved = True
        while moved:
            moved = False
            for h, _ in found:
                if h.start < cut < h.end:
                    cut = h.start
                    moved = True
        hits = [
            h for h, tentative in found if h.end <= cut and not (tentative and h.end == len(buf))
        ]
        out = _replace(buf[:cut], hits, self._m)
        if cut:
            self._before = buf[cut - 1]
        self._buf = buf[cut:]
        return out


_PSEUDONYM_SHAPES = re.compile(
    r"(?i)(?<![\w.-])(?:h\d{4,}\.)*org\d{2,}\.[a-z0-9-]+(?![\w-])|(?<![\w.])240(?:\.\d{1,3}){3}(?![\w.])"
    r"|\buser\d{4,}\b|\b(?:SECRET|HASH|BLOB|PERSON|LOC|CP|ORG)-\d{2,}\b"
)


def unknown_pseudonyms(text: str, matcher: VaultMatcher, suffix: str = "invalid") -> list[str]:
    """FR-R-07: pseudonym-shaped tokens that this vault never issued (left as they are).

    Pseudonyms are not secret, so the tokens may be logged.
    """
    out = []
    for m in _PSEUDONYM_SHAPES.finditer(text):
        token = m.group(0)
        if "." in token and not token[0].isdigit() and not token.lower().endswith("." + suffix):
            continue
        hits = [h for h, _ in matcher.find_pseudonyms(token)]
        if not any(h.start == 0 and h.end == len(token) for h in hits):
            out.append(token)
    return out
