"""Span model and overlap resolution (FR-S-08)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

# Higher priority first; used only to break ties between equal-length spans.
DEFAULT_PRIORITY: tuple[str, ...] = (
    "secret", "hash", "blob", "email", "upn", "ad_account", "url", "hostname", "domain",
    "ipv4_cidr", "ipv4", "ipv6", "mac", "person", "org", "location",
    "username", "generic",
)  # fmt: skip


@dataclass(frozen=True, slots=True)
class Span:
    start: int
    end: int
    type: str
    confidence: float
    detector: str
    ref: object = field(default=None, compare=False, repr=False)
    """Detector-specific payload (e.g. the vault entry). Never printed."""

    @property
    def length(self) -> int:
        return self.end - self.start


def merge_spans(spans: Sequence[Span], priority: Sequence[str] = DEFAULT_PRIORITY) -> list[Span]:
    """Pick non-overlapping spans: longest first, then higher-priority type, then leftmost."""
    rank = {t: i for i, t in enumerate(priority)}
    ordered = sorted(spans, key=lambda s: (-s.length, rank.get(s.type, len(rank)), s.start))
    chosen: list[Span] = []
    for s in ordered:
        if all(s.end <= c.start or s.start >= c.end for c in chosen):
            chosen.append(s)
    return sorted(chosen, key=lambda s: s.start)
