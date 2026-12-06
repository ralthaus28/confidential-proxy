"""Aho-Corasick matching over real values and pseudonyms (FR-D-02, FR-R-01).

Case-insensitive types match on a length-preserving lowercase of the text.
A match needs a word boundary (non-alphanumeric neighbour) at each edge whose
own character is alphanumeric; secrets, hashes and blobs match anywhere.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import ahocorasick

from confidential_proxy.config import EntityType
from confidential_proxy.vault.allocator import GENERIC_LABELS, MIN_ALIAS_LEN
from confidential_proxy.vault.normalize import (
    lower_preserving_length,
    normalize,
    registrable_domain,
)
from confidential_proxy.vault.store import Entry

_FLATTEN = str.maketrans("\n\t\u00a0", "   ")
_NAME_TYPES = frozenset({"person", "org", "location"})
NO_BOUNDARY_TYPES = frozenset({"secret", "hash", "blob"})


@dataclass(frozen=True, slots=True)
class Hit:
    start: int
    end: int
    entry: Entry


def _boundary_ok(text: str, start: int, end: int, before: str, final: bool) -> tuple[bool, bool]:
    """(valid, tentative). Tentative: the end touches the text end and more may follow."""
    if text[start].isalnum():
        prev = text[start - 1] if start > 0 else before[-1:] or " "
        if prev.isalnum():
            return False, False
    if text[end - 1].isalnum():
        if end == len(text):
            return True, not final
        if text[end].isalnum():
            return False, False
    return True, False


class _Automaton:
    def __init__(self) -> None:
        self._a = ahocorasick.Automaton()
        self._keys: set[str] = set()
        self.max_len = 0

    def add(self, key: str, entry: Entry) -> None:
        if key and key not in self._keys:
            self._keys.add(key)
            self._a.add_word(key, (len(key), entry))
            self.max_len = max(self.max_len, len(key))

    def build(self) -> None:
        if self._keys:
            self._a.make_automaton()

    def iter(self, text: str) -> list[tuple[int, int, Entry]]:
        if not self._keys:
            return []
        return [(end - n + 1, end + 1, e) for end, (n, e) in self._a.iter(text)]


class VaultMatcher:
    def __init__(
        self, entries: list[Entry], restores: Callable[[EntityType], bool] = lambda _t: True
    ) -> None:
        self._ci = _Automaton()
        self._cs = _Automaton()
        self._pseudo = _Automaton()
        self._allowed = _Automaton()
        self._restores = restores
        self.by_normalized: dict[str, Entry] = {}
        """Normalized real value -> active entry, for mapping detector spans (FR-S pipeline)."""
        self.allowlisted: set[str] = set()
        """Normalized values with status ``allowlisted`` (FR-S-10)."""
        self.known_domains: set[str] = set()
        """Registrable domains and NetBIOS names in the vault (D-37)."""
        for e in entries:
            self._pseudo.add(e.pseudonym.lower(), e)
            display = e.real.reveal()
            try:
                norm = normalize(e.type, display)
            except ValueError:
                norm = display
            if e.type in ("domain", "hostname"):
                registrable = registrable_domain(norm) if "." in norm else norm
                # The NetBIOS-style name counts as known even if another entry (such as an
                # organisation of the same name) kept it from becoming an alias.
                self.known_domains.add(registrable)
                first = registrable.split(".")[0]
                if len(first) >= MIN_ALIAS_LEN and first not in GENERIC_LABELS:
                    self.known_domains.add(first)
            if e.status == "allowlisted":
                self.allowlisted.add(norm.lower())
                for form in {display, norm}:
                    self._allowed.add(lower_preserving_length(form), e)
                continue
            self.by_normalized.setdefault(norm, e)
            if e.status != "active" or not e.matchable:
                continue
            forms = {display, norm}
            if not e.case_insensitive and e.type in _NAME_TYPES:
                forms = {display, display.capitalize(), display.upper()}  # ambiguous name (D-49)
            for form in forms:
                if e.case_insensitive:
                    self._ci.add(lower_preserving_length(form), e)
                else:
                    self._cs.add(form, e)
        for a in (self._ci, self._cs, self._pseudo, self._allowed):
            a.build()
        self.max_pseudonym_len = self._pseudo.max_len

    def __repr__(self) -> str:
        return f"VaultMatcher(pseudonyms={len(self._pseudo._keys)})"

    def restorable(self, entry: Entry) -> bool:
        return entry.matchable and entry.status == "active" and self._restores(entry.type)

    def find_reals(self, text: str) -> list[Hit]:
        # A name wrapped onto the next line is still the same name (D-49).
        flat = text.translate(_FLATTEN)
        raw = self._ci.iter(lower_preserving_length(flat)) + self._cs.iter(text)
        hits = []
        for start, end, entry in raw:
            if entry.type in NO_BOUNDARY_TYPES or _boundary_ok(text, start, end, "", True)[0]:
                hits.append(Hit(start, end, entry))
        return hits

    def find_allowlisted(self, text: str) -> list[Hit]:
        """Occurrences of allowlisted values; they mask other matches (FR-S-10)."""
        return [
            Hit(start, end, entry)
            for start, end, entry in self._allowed.iter(lower_preserving_length(text))
            if _boundary_ok(text, start, end, "", True)[0]
        ]

    def find_pseudonyms(
        self, text: str, *, before: str = "", final: bool = True
    ) -> list[tuple[Hit, bool]]:
        """Issued pseudonyms in ``text`` as (hit, tentative)."""
        out = []
        for start, end, entry in self._pseudo.iter(
            text.lower() if text.isascii() else lower_preserving_length(text)
        ):
            if entry.type in NO_BOUNDARY_TYPES:
                valid, tentative = True, (end == len(text) and not final)
            else:
                valid, tentative = _boundary_ok(text, start, end, before, final)
            if valid:
                out.append((Hit(start, end, entry), tentative))
        return out
