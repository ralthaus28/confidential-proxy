"""Vault support for NER: location type, ambiguous names, findings cache (D-44, D-46, D-49)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from confidential_proxy.restore.text import restore_text, unknown_pseudonyms
from confidential_proxy.sanitize.text import sanitize_text
from confidential_proxy.vault.matcher import VaultMatcher
from confidential_proxy.vault.store import Vault
from tests.vault_helpers import new_vault

NER = "detector:ner"


def test_location_type(tmp_path: Path) -> None:  # D-44
    vault = new_vault(tmp_path)
    assert vault.add("location", "Vexelburg").pseudonym == "LOC-0001"
    m = VaultMatcher(vault.entries())
    assert sanitize_text("offices in Vexelburg", m) == "offices in LOC-0001"
    assert restore_text("offices in LOC-0001", m) == "offices in Vexelburg"
    assert unknown_pseudonyms("LOC-0001 LOC-0099", m) == ["LOC-0099"]


def test_detected_name_that_is_a_common_word(tmp_path: Path) -> None:  # D-49
    vault = new_vault(tmp_path)
    vault.add("person", "Will", source=NER)
    m = VaultMatcher(vault.entries())
    assert sanitize_text("Will said it will work, ask WILL", m) == (
        "PERSON-0001 said it will work, ask PERSON-0001"
    )
    assert restore_text("person-0001", m) == "Will"


@pytest.mark.parametrize(
    ("name", "source"),
    [("Will", "seed"), ("Will Tannhauser", NER), ("Quirin", NER)],
)
def test_other_names_stay_case_insensitive(tmp_path: Path, name: str, source: str) -> None:
    vault = new_vault(tmp_path)
    vault.add("person", name, source=source)
    assert sanitize_text(f"ask {name.lower()}", VaultMatcher(vault.entries())) == "ask person-0001"


def test_org_seeded_before_domain_keeps_netbios_known(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    vault.add("org", "Brunnacker")  # takes the bare name before the domain's alias can
    vault.add("domain", "brunnacker.local")
    assert "brunnacker" in VaultMatcher(vault.entries()).known_domains


def test_findings_cache_round_trip_and_encryption(tmp_path: Path) -> None:  # FR-D-13, D-46
    vault = new_vault(tmp_path)
    version = vault.version
    texts = ["Quirin Faulk called.", "nothing here"]
    assert vault.cached_findings("fp1", texts) == {}
    vault.store_findings("fp1", {texts[0]: [("person", "Quirin Faulk", 0.97)], texts[1]: []})
    assert vault.version == version  # caching results is not a vault change
    path = vault.path
    vault.close()
    raw = b"".join(p.read_bytes() for p in path.parent.iterdir())
    assert b"Quirin" not in raw and b"nothing here" not in raw
    again = Vault.open(path, passphrase="correct horse battery staple")
    assert again.cached_findings("fp1", [*texts, "new"]) == {
        texts[0]: [("person", "Quirin Faulk", 0.97)],
        texts[1]: [],
    }
    assert again.cached_findings("fp2", texts) == {}  # other model or labels: scan again


def test_vault_created_before_m4_gets_the_cache_table(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    path = vault.path
    vault.close()
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE findings_cache")
    again = Vault.open(path, passphrase="correct horse battery staple")
    again.store_findings("fp", {"x": []})
    assert again.cached_findings("fp", ["x"]) == {"x": []}
