"""Two-pass pipeline with regex detection.

FR-S-01, FR-S-11, FR-D-15, FR-S-10, FR-C-02, D-41, T-07.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from confidential_proxy.config import Config
from confidential_proxy.engagement import Engagements
from confidential_proxy.sanitize.pipeline import (
    PipelineBlocked,
    RequestContext,
    Sanitized,
    VaultSanitizer,
)

PASS = "pipeline test passphrase"


@pytest.fixture
def engagements(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Engagements:
    import confidential_proxy.vault.store as store_mod
    from confidential_proxy.vault.keys import KdfParams

    monkeypatch.setattr(store_mod, "DEFAULT_KDF", KdfParams(n=2**10))
    cfg = Config(vault={"data_dir": str(tmp_path / "data")}, policies={"model_notice": False})
    eng = Engagements(cfg, passphrases={"demo": PASS})
    eng.create("demo", passphrase=PASS).close()
    return eng


def run(
    eng: Engagements, body: dict[str, Any], rid: str = "cp_1", san: VaultSanitizer | None = None
) -> Sanitized:
    san = san or VaultSanitizer(eng.config, eng)
    return asyncio.run(
        san.sanitize(json.dumps(body).encode(), RequestContext(rid, "demo", "messages"))
    )


def msgs(*texts: str) -> dict[str, Any]:
    return {"model": "m", "messages": [{"role": "user", "content": t} for t in texts]}


def test_new_findings_allocated_and_replaced(engagements: Engagements) -> None:  # FR-D-15
    out = run(engagements, msgs("scan 10.44.1.7 and srv9.newcorp-canary.local"))
    sent = out.body.decode()
    assert "10.44.1.7" not in sent and "newcorp" not in sent and "srv9" not in sent
    types = {e["type"] for e in out.report.new_entries}
    assert {"ipv4", "hostname"} <= types
    assert all(e["detector"] == "regex" for e in out.report.new_entries)
    vault = engagements.open("demo")
    entry = vault.lookup("ipv4", "10.44.1.7")
    assert entry is not None and entry.source == "detector:regex" and entry.request_id == "cp_1"


def test_value_first_seen_late_is_replaced_earlier(engagements: Engagements) -> None:  # D-41
    out = run(engagements, msgs("is fs07 reachable?", "tool: fs07.newcorp-canary.local up"))
    assert "fs07" not in out.body.decode()


def test_other_spelling_mapped_to_entry(engagements: Engagements) -> None:
    out = run(engagements, msgs("mac 00-1A-2B-3C-4D-5F seen"))
    assert "00-1A" not in out.body.decode()


def test_second_request_reuses_entries_and_cache(engagements: Engagements) -> None:
    body = msgs("scan 10.44.1.7")
    san = VaultSanitizer(engagements.config, engagements)
    first = run(engagements, body, san=san)
    second = run(engagements, body, rid="cp_2", san=san)
    assert second.report.new_entries == []
    assert second.body == first.body
    assert second.report.cache_hits > 0


def test_allowlisted_entry_passes(engagements: Engagements) -> None:  # FR-S-10
    engagements.open("demo").allowlist("ipv4", "10.44.1.8")
    out = run(engagements, msgs("gw 10.44.1.8"))
    assert "10.44.1.8" in out.body.decode()


def test_engagement_overrides(engagements: Engagements, tmp_path: Path) -> None:  # FR-C-02
    (tmp_path / "data" / "demo" / "engagement.yaml").write_text(
        "allowlist: { values: ['10.44.1.9'] }\n"
        "extra_patterns: [{ pattern: 'PRJ-\\d{4}', type: generic }]\n",
        encoding="utf-8",
    )
    sent = run(engagements, msgs("gw 10.44.1.9 ticket PRJ-1234")).body.decode()
    assert "10.44.1.9" in sent
    assert "PRJ-1234" not in sent


def test_invalid_engagement_yaml_blocks(engagements: Engagements, tmp_path: Path) -> None:
    (tmp_path / "data" / "demo" / "engagement.yaml").write_text("bogus: 1\n", encoding="utf-8")
    with pytest.raises(PipelineBlocked, match="engagement_config"):
        run(engagements, msgs("x"))


def test_issued_pseudonym_in_text_is_not_a_finding(engagements: Engagements) -> None:  # FR-S-09
    vault = engagements.open("demo")
    issued = vault.add("secret", "Canary!Secret9").pseudonym  # e.g. SECRET-0001
    out = run(engagements, msgs(f"nxc smb h -u k.canary -p {issued}", "pw SECRET-0999"))
    assert out.report.new_entries == [
        {
            "pseudonym": out.report.new_entries[0]["pseudonym"],
            "type": "username",
            "detector": "regex",
        }
    ]
    assert issued in out.body.decode() and "SECRET-0999" in out.body.decode()


def test_pseudonym_namespace_text_passes_unchanged(engagements: Engagements) -> None:  # D-41
    out = run(engagements, msgs("nmap 240.0.0.0/3 and h0099.org77.invalid"))
    assert out.report.new_entries == []
    assert "240.0.0.0/3" in out.body.decode()


def test_post_check_blocks_unallocated_finding(
    engagements: Engagements, monkeypatch: pytest.MonkeyPatch
) -> None:  # FR-S-11, T-07
    monkeypatch.setattr(VaultSanitizer, "_allocate", lambda self, ctx, m, f: [])
    with pytest.raises(PipelineBlocked, match="post_check"):
        run(engagements, msgs("scan 10.44.1.10"))


def test_regex_disabled(engagements: Engagements) -> None:
    cfg = engagements.config.model_copy(
        update={
            "detectors": engagements.config.detectors.model_copy(
                update={
                    "regex": engagements.config.detectors.regex.model_copy(
                        update={"enabled": False}
                    )
                }
            )
        }
    )
    eng = Engagements(cfg, passphrases={"demo": PASS})
    assert "10.44.1.11" in run(eng, msgs("scan 10.44.1.11")).body.decode()


def test_report_has_no_real_values(engagements: Engagements) -> None:  # FR-A-02
    out = run(engagements, msgs("scan 10.44.1.12 on srv3.newcorp-canary.local"))
    dumped = json.dumps(out.report.__dict__)
    assert "10.44.1.12" not in dumped and "newcorp" not in dumped


# --- detection must be complete for the domains known at replacement time (FR-S-01, D-48) ---


def test_domain_learned_in_same_request_completes_detection(engagements: Engagements) -> None:
    san = VaultSanitizer(engagements.config, engagements)
    body = msgs("login as latecorp-canary\\bob.k", "host srv9.latecorp-canary.local is up")
    for rid in ("cp_1", "cp_2"):  # a retry must not reuse an incomplete scan either
        sent = run(engagements, body, rid=rid, san=san).body.decode()
        assert "bob.k" not in sent and "latecorp" not in sent


def test_domain_learned_later_rescans_old_blocks(engagements: Engagements) -> None:
    san = VaultSanitizer(engagements.config, engagements)
    old = "see wiki7.latecorp-canary.info"  # .info: only detected once the domain is known
    run(engagements, msgs(old), san=san)
    engagements.open("demo").add("domain", "latecorp-canary.info")
    sent = run(engagements, msgs(old), rid="cp_2", san=san).body.decode()
    assert "wiki7" not in sent and "latecorp" not in sent


def test_pattern_added_later_rescans_old_blocks(engagements: Engagements, tmp_path: Path) -> None:
    san = VaultSanitizer(engagements.config, engagements)
    run(engagements, msgs("ticket PRJ-4321"), san=san)
    (tmp_path / "data" / "demo" / "engagement.yaml").write_text(
        "extra_patterns: [{ pattern: 'PRJ-\\d{4}', type: generic }]\n", encoding="utf-8"
    )
    assert "PRJ-4321" not in run(engagements, msgs("ticket PRJ-4321"), san=san).body.decode()


def test_finding_without_entry_blocks_even_next_to_a_pseudonym(
    engagements: Engagements, monkeypatch: pytest.MonkeyPatch
) -> None:  # FR-S-11: the fresh pseudonym must not mask the leftover
    engagements.open("demo").add("domain", "latecorp-canary.local")
    monkeypatch.setattr(VaultSanitizer, "_allocate", lambda self, ctx, m, f: [])
    with pytest.raises(PipelineBlocked, match="post_check"):
        run(engagements, msgs("login as LATECORP-CANARY\\bob.k"))
