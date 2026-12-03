"""Engagement resolution from the x-cp-engagement header (FR-E-01, FR-E-02)."""

from __future__ import annotations

import pytest

from confidential_proxy.config import Config
from confidential_proxy.engagement import EngagementError, resolve_engagement


def test_header_wins_over_default() -> None:
    cfg = Config(default_engagement="fallback")
    assert resolve_engagement("acme-2026", cfg) == "acme-2026"


def test_missing_header_uses_default() -> None:
    assert resolve_engagement(None, Config(default_engagement="fallback")) == "fallback"


@pytest.mark.parametrize("value", [None, ""])
def test_missing_header_without_default_rejected(value: str | None) -> None:
    with pytest.raises(EngagementError, match="missing"):
        resolve_engagement(value, Config())


@pytest.mark.parametrize("value", ["../x", "Acme", "a b", "a" * 65])
def test_invalid_name_rejected_without_echo(value: str) -> None:
    with pytest.raises(EngagementError) as info:
        resolve_engagement(value, Config(default_engagement="fallback"))
    assert value not in str(info.value)


def test_surrounding_whitespace_tolerated() -> None:
    assert resolve_engagement("  demo ", Config()) == "demo"
