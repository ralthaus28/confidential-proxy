"""NER stage of the request pipeline (FR-D-01, FR-D-05, FR-D-15, FR-S-10, FR-S-12, D-47)."""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Any

import pytest

from confidential_proxy.config import Config
from confidential_proxy.detectors.ner import NerDetector
from confidential_proxy.engagement import Engagements
from confidential_proxy.sanitize.pipeline import (
    PipelineBlocked,
    RequestContext,
    Sanitized,
    VaultSanitizer,
)
from tests.ner_helpers import FakeNer

PASS = "ner pipeline passphrase"
NAMES = {
    "Quirin Faulk": ("person", 0.95),
    "Hofmatt Versicherung": ("org", 0.9),
    "Brunnacker": ("org", 0.65),
    "Svea Kobalt": ("person", 0.4),
}


class Setup:
    def __init__(self, tmp_path: Path, **ner: Any) -> None:
        self.cfg = Config(
            vault={"data_dir": str(tmp_path / "data")},
            policies={"model_notice": False},
            detectors={"ner": {"enabled": True, **ner}},
        )
        self.eng = Engagements(self.cfg, passphrases={"demo": PASS})
        if not self.eng.exists("demo"):
            self.eng.create("demo", passphrase=PASS).close()
        self.backend = FakeNer(dict(NAMES))
        self.ner = NerDetector(self.cfg.detectors.ner, self.backend)
        self.san = VaultSanitizer(self.cfg, self.eng, ner=self.ner)

    def run(self, *texts: str, rid: str = "cp_1") -> Sanitized:
        body = {"messages": [{"role": "user", "content": t} for t in texts]}
        ctx = RequestContext(rid, "demo", "messages")
        return asyncio.run(self.san.sanitize(json.dumps(body).encode(), ctx))


@pytest.fixture(autouse=True)
def _fast_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    import confidential_proxy.vault.store as store_mod
    from confidential_proxy.vault.keys import KdfParams

    monkeypatch.setattr(store_mod, "DEFAULT_KDF", KdfParams(n=2**10))


def test_names_are_stored_and_replaced_everywhere(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    out = s.run("owner='Quirin Faulk';", "Please tell Quirin Faulk at Hofmatt Versicherung today.")
    sent = out.body.decode()
    assert "Quirin" not in sent and "Hofmatt" not in sent  # also in the code line NER skips
    assert {(e["type"], e["detector"]) for e in out.report.new_entries} == {
        ("person", "ner"), ("org", "ner"),
    }  # fmt: skip
    entry = s.eng.open("demo").lookup("person", "quirin faulk")
    assert entry is not None and entry.source == "detector:ner" and entry.confidence == 0.95


def test_restart_does_not_rescan(tmp_path: Path) -> None:  # D-46
    text = "Please tell Quirin Faulk at Hofmatt Versicherung today."
    first = Setup(tmp_path)
    sent = first.run(text).body
    first.eng.close()
    second = Setup(tmp_path)
    assert second.run(text).body == sent
    assert second.backend.seen == []


def test_allowlist_applies(tmp_path: Path) -> None:  # FR-S-10
    s = Setup(tmp_path)
    s.eng.open("demo").allowlist("org", "Hofmatt Versicherung")
    out = s.run("Please tell Quirin Faulk at Hofmatt Versicherung today.")
    assert "Hofmatt Versicherung" in out.body.decode()
    assert [e["type"] for e in out.report.new_entries] == ["person"]


def test_domain_of_the_same_name_keeps_accounts_protected(tmp_path: Path) -> None:
    s = Setup(tmp_path)
    out = s.run(
        "We met the team of Brunnacker today.", "srv1.brunnacker.local", "brunnacker\\bob.k"
    )
    assert "bob.k" not in out.body.decode() and "runnacker" not in out.body.decode()


def test_below_threshold_is_reported_as_hash_only(tmp_path: Path) -> None:  # FR-D-16
    out = Setup(tmp_path).run("Please also tell Svea Kobalt about it.")
    [ignored] = out.report.ignored
    assert ignored["type"] == "person" and ignored["score"] == 0.4
    assert "Svea" not in json.dumps(out.report.__dict__)


def test_model_error_blocks(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:  # FR-S-12
    s = Setup(tmp_path)
    s.backend.error = RuntimeError("Quirin Faulk")
    with pytest.raises(PipelineBlocked, match="ner_error"):
        s.run("Please tell Quirin Faulk today.")
    assert "Quirin" not in caplog.text


def test_timeout_blocks_retryably_and_the_retry_continues(tmp_path: Path) -> None:
    s = Setup(tmp_path, timeout_s=0.3)
    s.backend.delay_s = 0.2
    letters = "abcdefghijklmnop"
    text = "\n\n".join(f"Section {c * 3} says that Quirin Faulk agreed." for c in letters)
    with pytest.raises(PipelineBlocked, match="ner_timeout") as info:
        s.run(text)
    assert info.value.status == 503
    for _ in range(6):
        with contextlib.suppress(PipelineBlocked):
            sent = s.run(text).body.decode()
            break
    assert "Quirin" not in sent


def test_degrade_continues_with_what_is_known(tmp_path: Path) -> None:  # D-47
    s = Setup(tmp_path, on_error="degrade")
    s.run("Please tell Quirin Faulk today.")
    s.backend.error = RuntimeError("x")
    out = s.run("Please tell Quirin Faulk today.", "Also ask Hofmatt Versicherung now.", rid="cp_2")
    assert out.report.degraded == ["ner"]
    assert "Quirin" not in out.body.decode() and "Hofmatt" in out.body.decode()


def test_vault_change_while_the_model_runs(tmp_path: Path) -> None:
    """Another request may store entries while this one waits for the model."""
    s = Setup(tmp_path)
    s.backend.delay_s = 0.2

    async def both() -> Sanitized:
        body = {
            "messages": [{"role": "user", "content": "Tell Quirin Faulk about racecorp\\bob.k"}]
        }
        task = asyncio.create_task(
            s.san.sanitize(json.dumps(body).encode(), RequestContext("a", "demo", "messages"))
        )
        await asyncio.sleep(0.05)
        s.eng.open("demo").add("domain", "racecorp.local")
        return await task

    sent = asyncio.run(both()).body.decode()
    assert "bob.k" not in sent and "racecorp" not in sent and "Quirin" not in sent
