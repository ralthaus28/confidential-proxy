"""NER detector: filtering, thresholds, caching, timeouts, offline loading (FR-D-05, FR-D-16)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from confidential_proxy.config import Config, NerDetectorConfig
from confidential_proxy.detectors.ner import (
    GlinerBackend,
    NerDetector,
    NerError,
    NerResult,
    build_ner_detector,
    clean_value,
    model_dir,
)
from confidential_proxy.vault.store import Vault
from tests.ner_helpers import FakeNer
from tests.vault_helpers import new_vault

TEXT = "Yesterday Quirin Faulk from Hofmatt Versicherung called about the report."
NAMES = {"Quirin Faulk": ("person", 0.95), "Hofmatt Versicherung": ("org", 0.9)}


@pytest.fixture
def vault(tmp_path: Path) -> Vault:
    return new_vault(tmp_path)


def scan(
    backend: FakeNer, vault: Vault, *texts: str, cached: bool = False, **cfg: Any
) -> NerResult:
    det = NerDetector(NerDetectorConfig(**cfg), backend)
    try:
        return asyncio.run(det.scan(texts, vault, cached_only=cached))
    finally:
        det.close()


@pytest.mark.parametrize(
    ("etype", "value", "expected"),
    [
        ("person", "Herr Beat Zumstein", "Beat Zumstein"),
        ("person", "Dr. Svea Kobalt's", "Svea Kobalt"),
        ("person", "Prof. Dr. Svea Kobalt,", "Svea Kobalt"),
        ("org", "Faulk & Söhne AG", "Faulk & Söhne AG"),
        ("person", "administrator", None),
        ("person", "Claude", None),
        ("org", "Microsoft Defender", None),
        ("org", "Active Directory", None),
        ("org", "Kunde", None),
        ("person", "Der Angreifer", None),
        ("person", "An attacker", None),
        ("org", "Die Hofmatt", "Hofmatt"),
        ("org", "The Faulk Group", "Faulk Group"),
        ("org", "Konstruktionsabteilung", None),
        ("person", "Dipl.-Ing. Svea Kobalt", "Svea Kobalt"),
        ("person", "Al", None),
        ("person", "user_01@x", None),
        ("org", "2024", None),
    ],
)
def test_clean_value(etype: str, value: str, expected: str | None) -> None:
    assert clean_value(etype, value) == expected


def test_findings_and_types(vault: Vault) -> None:
    backend = FakeNer({**NAMES, "report": ("location", 0.99)})
    found = scan(backend, vault, TEXT).findings
    assert found == {
        ("person", "Quirin Faulk"): 0.95,
        ("person", "Faulk"): 0.95,
        ("org", "Hofmatt Versicherung"): 0.9,
    }


def test_surname_follows_full_name(vault: Vault) -> None:  # D-49
    names = {n: ("person", 0.9) for n in ("Vera Lindmoser", "Tom Stein", "Anna Li")}
    text = "We met Vera Lindmoser, Tom Stein and Anna Li at noon."
    values = {v for _, v in scan(FakeNer(names), vault, text).findings}
    assert values == {*names, "Lindmoser"}  # not "Stein" (a word) and not "Li" (too short)


def test_default_org_threshold_is_stricter() -> None:
    cfg = NerDetectorConfig()
    assert (cfg.threshold_for("person"), cfg.threshold_for("org")) == (0.6, 0.8)
    assert NerDetectorConfig(thresholds={"person": 0.9}).threshold_for("org") == 0.8


def test_thresholds_per_type(vault: Vault) -> None:  # FR-D-16
    backend = FakeNer({"Quirin Faulk": ("person", 0.65), "Hofmatt Versicherung": ("org", 0.65)})
    result = scan(backend, vault, TEXT, threshold=0.6, thresholds={"org": 0.7})
    assert set(result.findings) == {("person", "Quirin Faulk"), ("person", "Faulk")}
    assert result.ignored == [("org", "Hofmatt Versicherung", 0.65)]
    # a lower threshold takes effect without running the model again
    backend.seen.clear()
    result = scan(backend, vault, TEXT, thresholds={"org": 0.6})
    assert ("org", "Hofmatt Versicherung") in result.findings
    assert backend.seen == [] and result.ignored == []


def test_wrapped_and_marked_up_spellings(vault: Vault) -> None:  # D-49
    text = "The contact person is Quirin\n    Faulk for now.\n\nPlease ask **Quirin** Faulk again."
    found = scan(FakeNer(NAMES), vault, text).findings
    assert {v for _, v in found} == {
        "Quirin Faulk", "Faulk", "Quirin\n    Faulk", "Quirin** Faulk",
    }  # fmt: skip


def test_each_chunk_is_scanned_once(vault: Vault) -> None:  # FR-D-13
    backend = FakeNer(NAMES)
    scan(backend, vault, TEXT, TEXT)
    assert len(backend.seen) == 1
    result = scan(backend, vault, TEXT + "\n\nA new paragraph was added at the end.")
    assert len(backend.seen) == 2
    assert (result.scanned_chunks, result.cached_chunks) == (1, 1)


def test_timeout_keeps_finished_work(vault: Vault) -> None:
    text = "\n\n".join(
        f"Paragraph {w} mentions Quirin Faulk again." for w in "abcdefghijklmnopqrst"
    )
    text = text.replace("Paragraph ", "Paragraph number ").replace(" mentions", " here mentions")
    backend = FakeNer(NAMES)
    backend.delay_s = 0.2
    with pytest.raises(TimeoutError):
        scan(backend, vault, text, timeout_s=0.3)
    done = len(backend.seen)
    assert 0 < done < 20
    partial = scan(backend, vault, text, cached=True)
    assert partial.findings and partial.cached_chunks >= 8
    backend.delay_s = 0.0
    scan(backend, vault, text)
    assert len(backend.seen) <= 20 + 8  # at most the interrupted batch runs twice


def test_model_failure_hides_details(vault: Vault) -> None:  # FR-A-02
    backend = FakeNer(NAMES)
    backend.error = RuntimeError(TEXT)
    with pytest.raises(NerError) as info:
        scan(backend, vault, TEXT)
    assert "Quirin" not in str(info.value) and info.value.__suppress_context__


def test_missing_model_never_reaches_the_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # FR-P-18, D-43
    import socket

    def no_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("network access")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    cfg = Config(vault={"data_dir": str(tmp_path)}, detectors={"ner": {"enabled": True}})
    with pytest.raises(NerError, match="cproxy ner download"):
        build_ner_detector(cfg)
    with pytest.raises(NerError):
        GlinerBackend(model_dir(cfg), cfg.detectors.ner)
    assert build_ner_detector(Config()) is None


def test_model_dir_cannot_be_an_engagement(tmp_path: Path) -> None:
    from confidential_proxy.config import validate_engagement_name

    path = model_dir(Config(vault={"data_dir": str(tmp_path)}))
    assert path.name == "urchade--gliner_multi_pii-v1"
    with pytest.raises(ValueError, match="engagement name"):
        validate_engagement_name(path.parent.name)
