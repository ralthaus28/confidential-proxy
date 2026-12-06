"""GLiNER with the real model. Skipped unless the [ner] extra and CPROXY_TEST_NER_DIR exist.

CPROXY_VAULT__DATA_DIR=/some/dir uv run --extra ner cproxy ner download
CPROXY_TEST_NER_DIR=/some/dir uv run --extra ner pytest tests/e2e/test_ner_model.py
"""

from __future__ import annotations

import os
import socket

import pytest

from confidential_proxy.config import Config
from confidential_proxy.detectors.ner import GlinerBackend, model_dir

DATA_DIR = os.environ.get("CPROXY_TEST_NER_DIR")
pytestmark = pytest.mark.skipif(not DATA_DIR, reason="CPROXY_TEST_NER_DIR not set")


def test_loads_and_predicts_without_network(monkeypatch: pytest.MonkeyPatch) -> None:  # FR-P-18
    pytest.importorskip("gliner")

    def no_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("network access")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(socket.socket, "connect", no_network)
    cfg = Config(vault={"data_dir": DATA_DIR})
    backend = GlinerBackend(model_dir(cfg), cfg.detectors.ner)
    [en, de, none] = backend.predict(
        [
            "Yesterday Quirin Faulk from Hofmatt Versicherung called about the report.",
            "Laut Svea Kobalt wurde das Kennwort von der Brunnacker Logistik AG gesetzt.",
            "The tests pass now and the build is green.",
        ]
    )
    assert {(t, v) for t, v, s in en if s > 0.8} == {
        ("person", "Quirin Faulk"), ("org", "Hofmatt Versicherung"),
    }  # fmt: skip
    assert {"Svea Kobalt", "Brunnacker Logistik AG"} <= {v for _, v, s in de if s > 0.8}
    assert [f for f in none if f[2] > 0.6] == []
