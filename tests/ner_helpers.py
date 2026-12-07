"""A fake NER backend, so that tests need neither torch nor a model."""

from __future__ import annotations

import time
from collections.abc import Sequence

from confidential_proxy.vault.store import Finding


class FakeNer:
    """Reports the given names wherever they occur, and records what it was shown."""

    def __init__(self, names: dict[str, tuple[str, float]], fingerprint: str = "fake:1") -> None:
        self.names = names
        self.fingerprint = fingerprint
        self.seen: list[str] = []
        self.delay_s = 0.0
        self.error: Exception | None = None

    def predict(self, texts: Sequence[str]) -> list[list[Finding]]:
        if self.error is not None:
            raise self.error
        time.sleep(self.delay_s)
        self.seen += texts
        return [[(t, n, s) for n, (t, s) in self.names.items() if n in text] for text in texts]
