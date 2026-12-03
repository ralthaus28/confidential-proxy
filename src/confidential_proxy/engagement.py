"""Engagement resolution (FR-E-01, FR-E-02).

M1 validates the name only. Existence checks (FR-E-03) and vault unlocking
(FR-E-04) arrive with the vault in M2.
"""

from __future__ import annotations

from confidential_proxy.config import Config, validate_engagement_name

ENGAGEMENT_HEADER = "x-cp-engagement"


class EngagementError(Exception):
    """Message is safe to return to the client; it never contains the header value."""


def resolve_engagement(header_value: str | None, config: Config) -> str:
    value = (header_value or "").strip()
    if not value:
        if config.default_engagement is None:
            raise EngagementError(
                f"missing {ENGAGEMENT_HEADER} header and no default_engagement configured"
            )
        return config.default_engagement
    try:
        return validate_engagement_name(value)
    except ValueError:
        raise EngagementError(f"invalid {ENGAGEMENT_HEADER} header value") from None
