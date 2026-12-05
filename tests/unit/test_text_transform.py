"""Text sanitize/restore with vault-exact matching.

FR-D-02, FR-S-08, FR-S-09, FR-R-01, FR-R-03, D-27.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from confidential_proxy.restore.text import StreamingTextRestorer, restore_text, unknown_pseudonyms
from confidential_proxy.sanitize.spans import Span, merge_spans
from confidential_proxy.sanitize.text import post_check, sanitize_text
from confidential_proxy.vault.matcher import VaultMatcher
from confidential_proxy.vault.store import Vault
from tests.vault_helpers import new_vault


@pytest.fixture
def vault(tmp_path: Path) -> Vault:
    v = new_vault(tmp_path)
    v.add("hostname", "dc01.example-canary.lan")
    v.add("ipv4", "10.77.12.44")
    v.add("ad_account", "EXAMPLE-CANARY\\J.Doe")
    v.add("org", "Example Canary AG")
    v.add("secret", "Wint3r!Canary")
    v.add("ad_account", "EXAMPLE-CANARY\\administrator")
    return v


@pytest.fixture
def m(vault: Vault) -> VaultMatcher:
    return VaultMatcher(vault.entries())


def p(vault: Vault, etype: str, value: str) -> str:
    entry = vault.lookup(etype, value)  # type: ignore[arg-type]
    assert entry is not None
    return entry.pseudonym


def test_replaces_and_restores(vault: Vault, m: VaultMatcher) -> None:
    text = "ssh J.Doe@dc01.example-canary.lan # 10.77.12.44, Example Canary AG"
    out = sanitize_text(text, m)
    host = p(vault, "hostname", "dc01.example-canary.lan")
    assert host in out
    assert p(vault, "ipv4", "10.77.12.44") in out
    assert "dc01" not in out and "10.77.12.44" not in out and "Example Canary" not in out
    assert restore_text(out, m) == text


def test_word_boundaries(vault: Vault, m: VaultMatcher) -> None:
    for text in ("110.77.12.44", "10.77.12.445", "dc01x", "xdc01"):
        assert sanitize_text(text, m) == text
    # A different host under a known domain: the domain part is still replaced.
    assert sanitize_text("xdc01.example-canary.lan", m) == "xdc01." + p(
        vault, "domain", "example-canary.lan"
    )


def test_lowercase_spelling_restores_up_to_case(vault: Vault, m: VaultMatcher) -> None:  # D-27
    out = sanitize_text("j.doe", m)
    assert restore_text(out, m).lower() == "j.doe"


def test_subdomain_of_known_host_keeps_hierarchy(vault: Vault, m: VaultMatcher) -> None:
    out = sanitize_text("www.dc01.example-canary.lan", m)
    assert out == "www." + p(vault, "hostname", "dc01.example-canary.lan")


def test_longest_match_wins(vault: Vault, m: VaultMatcher) -> None:  # FR-S-08
    out = sanitize_text("EXAMPLE-CANARY\\J.Doe", m)
    assert out == p(vault, "ad_account", "EXAMPLE-CANARY\\J.Doe")


def test_case_shapes(vault: Vault, m: VaultMatcher) -> None:  # D-27, FR-R-03
    host = p(vault, "hostname", "dc01.example-canary.lan")
    assert sanitize_text("DC01.EXAMPLE-CANARY.LAN", m) == host.upper()
    assert restore_text(host.upper(), m) == "DC01.EXAMPLE-CANARY.LAN"
    assert restore_text(host, m) == "dc01.example-canary.lan"
    assert restore_text("H" + host[1:], m) == "dc01.example-canary.lan"  # odd case -> canonical
    ad = p(vault, "ad_account", "EXAMPLE-CANARY\\J.Doe")
    assert ad == ad.split("\\")[0].upper() + "\\" + ad.split("\\")[1].lower()
    assert restore_text(ad, m) == "EXAMPLE-CANARY\\J.Doe"
    assert restore_text(ad.lower(), m) == "example-canary\\j.doe"


def test_case_sensitive_secret(vault: Vault, m: VaultMatcher) -> None:
    assert sanitize_text("wint3r!canary", m) == "wint3r!canary"
    assert sanitize_text("pw=Wint3r!Canary", m) == "pw=" + p(vault, "secret", "Wint3r!Canary")


def test_idempotent(m: VaultMatcher) -> None:  # FR-S-09
    once = sanitize_text("dc01 and dc01.example-canary.lan", m)
    assert sanitize_text(once, m) == once


def test_non_matchable_entries(vault: Vault, m: VaultMatcher) -> None:
    assert sanitize_text("administrator", m) == "administrator"
    admin = p(vault, "username", "administrator")
    assert restore_text(admin, m) == admin  # not restored bare, keeps round trip
    composite = p(vault, "ad_account", "EXAMPLE-CANARY\\administrator")
    assert restore_text(composite, m) == "EXAMPLE-CANARY\\administrator"


def test_restore_flag_per_type(vault: Vault) -> None:  # FR-V-10
    m = VaultMatcher(vault.entries(), restores=lambda t: t != "secret")
    secret = p(vault, "secret", "Wint3r!Canary")
    assert restore_text(secret, m) == secret
    assert sanitize_text("Wint3r!Canary", m) == secret


def test_unknown_pseudonym_left_alone(m: VaultMatcher) -> None:  # FR-R-07
    assert restore_text("h9999.org77.invalid", m) == "h9999.org77.invalid"


def test_post_check_finds_remaining_reals(m: VaultMatcher) -> None:  # FR-S-11
    assert post_check("nothing here", m) == []
    assert len(post_check("dc01.example-canary.lan", m)) == 1


def test_merge_spans_longest_then_priority() -> None:  # FR-S-08
    spans = [
        Span(0, 4, "username", 1.0, "vault"),
        Span(0, 10, "hostname", 1.0, "vault"),
        Span(12, 16, "username", 1.0, "vault"),
        Span(12, 16, "secret", 1.0, "vault"),
        Span(15, 20, "org", 1.0, "vault"),
    ]
    merged = merge_spans(spans)
    assert [(s.start, s.end, s.type) for s in merged] == [
        (0, 10, "hostname"),
        (15, 20, "org"),
    ]


def test_streaming_restore_holds_back_split_pseudonyms(vault: Vault, m: VaultMatcher) -> None:
    host = p(vault, "hostname", "dc01.example-canary.lan")
    text = f"connect to {host} now"
    r = StreamingTextRestorer(m)
    out = []
    for i in range(0, len(text), 3):
        out.append(r.feed(text[i : i + 3]))
    out.append(r.flush())
    assert "".join(out) == restore_text(text, m)
    # The short alias must not be emitted early as a partial of the full pseudonym.
    assert "dc01.org" not in "".join(out)


def test_reprs_do_not_leak(m: VaultMatcher, canaries: list[str]) -> None:
    assert "example-canary" not in repr(m)


def test_unknown_pseudonyms(vault: Vault, m: VaultMatcher) -> None:  # FR-R-07
    host = p(vault, "hostname", "dc01.example-canary.lan")
    text = f"{host} h9999.org77.invalid 240.9.9.9 user9999 SECRET-0999 main.py 10.0.0.1"
    assert unknown_pseudonyms(text, m) == [
        "h9999.org77.invalid",
        "240.9.9.9",
        "user9999",
        "SECRET-0999",
    ]
    assert restore_text("h9999.org77.invalid", m) == "h9999.org77.invalid"
