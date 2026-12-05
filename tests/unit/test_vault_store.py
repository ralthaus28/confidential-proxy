"""Vault storage, encryption and key handling (FR-V-02, FR-V-03, FR-V-09, NFR-04)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from confidential_proxy.config import PseudonymsConfig
from confidential_proxy.vault.keys import Secret, VaultKeyError
from confidential_proxy.vault.store import Vault
from tests.vault_helpers import FAST_KDF, new_vault, use_memory_keyring


def test_real_values_encrypted_at_rest(tmp_path: Path, canaries: list[str]) -> None:
    vault = new_vault(tmp_path)
    for value in canaries[:2]:
        vault.add("ipv4", value)
    vault.add("hostname", canaries[4])
    vault.close()
    raw = b"".join(p.read_bytes() for p in (tmp_path / "demo").iterdir())
    for value in (canaries[0], canaries[1], canaries[4], "zentrovax"):
        assert value.encode() not in raw


def test_files_are_private(tmp_path: Path) -> None:  # NFR-04
    vault = new_vault(tmp_path)
    vault.close()
    assert stat.S_IMODE(os.stat(tmp_path / "demo").st_mode) == 0o700
    assert stat.S_IMODE(os.stat(tmp_path / "demo" / "vault.db").st_mode) == 0o600


def test_reopen_with_passphrase(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    entry = vault.add("hostname", "dc01.example-canary.lan")
    vault.close()
    again = Vault.open(tmp_path / "demo" / "vault.db", passphrase="correct horse battery staple")
    found = again.lookup("hostname", "DC01.example-canary.lan")
    assert found is not None
    assert found.pseudonym == entry.pseudonym
    assert found.real.reveal() == "dc01.example-canary.lan"


def test_wrong_passphrase_rejected(tmp_path: Path) -> None:
    new_vault(tmp_path).close()
    with pytest.raises(VaultKeyError, match="unlock"):
        Vault.open(tmp_path / "demo" / "vault.db", passphrase="wrong")


def test_keyring_mode_round_trip(tmp_path: Path) -> None:
    backend = use_memory_keyring()
    vault = Vault.create(
        tmp_path / "kr" / "vault.db",
        name="kr",
        passphrase=None,
        kdf=FAST_KDF,
        pseudonyms=PseudonymsConfig(),
    )
    vault.add("username", "k.vandersloot")
    vault.close()
    assert len(backend.data) == 1
    again = Vault.open(tmp_path / "kr" / "vault.db", passphrase=None)
    assert again.lookup("username", "K.VanDerSloot") is not None
    Vault.forget_key(tmp_path / "kr" / "vault.db")
    assert backend.data == {}
    with pytest.raises(VaultKeyError):
        Vault.open(tmp_path / "kr" / "vault.db", passphrase=None)


def test_secret_masks_value() -> None:
    s = Secret("hunter2-canary")
    assert "hunter2" not in repr(s)
    assert "hunter2" not in str(s)
    assert "hunter2" not in f"{s}"
    assert s.reveal() == "hunter2-canary"


def test_entry_repr_masks_real_value(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    entry = vault.add("person", "Ilsabeth Example")
    assert "Ilsabeth" not in repr(entry)


def test_metadata_recorded(tmp_path: Path) -> None:  # FR-V-09
    vault = new_vault(tmp_path)
    entry = vault.add(
        "org", "Example Canary AG", source="detector:regex", confidence=0.8, request_id="cp_1"
    )
    assert entry.type == "org"
    assert entry.source == "detector:regex"
    assert entry.confidence == 0.8
    assert entry.request_id == "cp_1"
    assert entry.status == "active"
    assert entry.created_at > 0


def test_version_increments_only_on_change(tmp_path: Path) -> None:  # FR-S-07
    vault = new_vault(tmp_path)
    v0 = vault.version
    vault.add("username", "alpha.user")
    v1 = vault.version
    vault.add("username", "ALPHA.USER")  # same normalized value: no change
    assert v1 > v0
    assert vault.version == v1


def test_add_is_idempotent_and_bijective(tmp_path: Path) -> None:  # FR-V-02
    vault = new_vault(tmp_path)
    a = vault.add("hostname", "srv1.example-canary.lan")
    b = vault.add("hostname", "SRV1.example-canary.lan.")
    assert a.id == b.id
    pseudos = [e.pseudonym.lower() for e in vault.entries()]
    assert len(pseudos) == len(set(pseudos))
    reals = [e.real.reveal().lower() for e in vault.entries()]
    assert len(reals) == len(set(reals))


def test_secret_equality_and_hash() -> None:
    assert Secret("a") == Secret("a")
    assert Secret("a") != Secret("b")
    assert Secret("a") != "a"
    assert len({Secret("a"), Secret("a")}) == 1


def test_bad_data_key_rejected() -> None:
    from confidential_proxy.vault.keys import VaultKeys

    with pytest.raises(VaultKeyError, match="length"):
        VaultKeys(b"short")


def test_tampered_entry_fails_authentication(tmp_path: Path) -> None:
    import sqlite3

    vault = new_vault(tmp_path)
    vault.add("username", "k.vandersloot")
    vault.close()
    conn = sqlite3.connect(tmp_path / "demo" / "vault.db")
    (blob,) = conn.execute("SELECT real_enc FROM entries").fetchone()
    tampered = blob[:20] + bytes([blob[20] ^ 1]) + blob[21:]
    conn.execute("UPDATE entries SET real_enc = ?", (tampered,))
    conn.commit()
    conn.close()
    again = Vault.open(tmp_path / "demo" / "vault.db", passphrase="correct horse battery staple")
    with pytest.raises(VaultKeyError, match="authentication"):
        again.entries()


def test_keyring_unavailable(tmp_path: Path) -> None:
    import keyring
    from keyring.backends.fail import Keyring as FailKeyring

    keyring.set_keyring(FailKeyring())
    with pytest.raises(VaultKeyError, match="keyring unavailable"):
        Vault.create(
            tmp_path / "x" / "vault.db",
            name="x",
            passphrase=None,
            pseudonyms=PseudonymsConfig(),
            kdf=FAST_KDF,
        )
    use_memory_keyring()
    Vault.create(
        tmp_path / "y" / "vault.db",
        name="y",
        passphrase=None,
        pseudonyms=PseudonymsConfig(),
        kdf=FAST_KDF,
    ).close()
    keyring.set_keyring(FailKeyring())
    with pytest.raises(VaultKeyError, match="keyring unavailable"):
        Vault.open(tmp_path / "y" / "vault.db", passphrase=None)


def test_export_import_round_trip(tmp_path: Path) -> None:  # FR-V-11
    vault = new_vault(tmp_path)
    entry = vault.add("hostname", "dc01.export-canary.lan")
    out = tmp_path / "demo.cpvault"
    vault.export(out, passphrase="export passphrase", kdf=FAST_KDF)
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    assert b"export-canary" not in out.read_bytes()
    with pytest.raises(VaultKeyError):
        Vault.open(out, passphrase="correct horse battery staple")  # export key differs
    imported = Vault.import_file(
        out, tmp_path / "copy" / "vault.db", name="copy",
        import_passphrase="export passphrase", passphrase="new passphrase", kdf=FAST_KDF,
    )  # fmt: skip
    found = imported.lookup("hostname", "dc01.export-canary.lan")
    assert found is not None and found.pseudonym == entry.pseudonym
    assert imported.name == "copy" and imported.vault_id != vault.vault_id
    with pytest.raises(VaultKeyError):
        Vault.import_file(
            out,
            tmp_path / "x" / "vault.db",
            name="x",
            import_passphrase="wrong",
            passphrase="p",
            kdf=FAST_KDF,
        )


def test_allowlist_status(tmp_path: Path) -> None:  # FR-S-10
    vault = new_vault(tmp_path)
    v0 = vault.version
    entry = vault.allowlist("hostname", "build.allow-canary.lan")
    assert entry.status == "allowlisted"
    assert vault.version > v0
