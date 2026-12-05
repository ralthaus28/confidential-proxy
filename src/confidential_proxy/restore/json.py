"""Restore a non-streaming Messages API response (FR-R-02, FR-R-04).

Strings and object keys are restored everywhere except thinking blocks and
fields that carry protocol identifiers or accounting.
"""

from __future__ import annotations

from typing import Any

from confidential_proxy.restore.text import restore_text
from confidential_proxy.vault.matcher import VaultMatcher

THINKING_TYPES = frozenset({"thinking", "redacted_thinking"})
SKIP_KEYS = frozenset(
    {"id", "type", "signature", "model", "role", "stop_reason", "tool_use_id", "usage"}
)

Json = Any


def restore_value(value: Json, m: VaultMatcher) -> Json:
    if isinstance(value, str):
        return restore_text(value, m)
    if isinstance(value, list):
        return [restore_value(v, m) for v in value]
    if isinstance(value, dict):
        if value.get("type") in THINKING_TYPES:
            return value
        return {
            (k if k in SKIP_KEYS else restore_text(k, m)): (
                v if k in SKIP_KEYS else restore_value(v, m)
            )
            for k, v in value.items()
        }
    return value


def restore_message(message: dict[str, Json], m: VaultMatcher) -> dict[str, Json]:
    return restore_value(message, m)  # type: ignore[no-any-return]
