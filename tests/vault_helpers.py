"""Shared helpers for vault tests: fast KDF parameters and an in-memory keyring."""

from __future__ import annotations

from pathlib import Path

import keyring
from keyring.backend import KeyringBackend

from confidential_proxy.config import PseudonymsConfig
from confidential_proxy.vault.keys import KdfParams
from confidential_proxy.vault.store import Vault

FAST_KDF = KdfParams(n=2**10, r=8, p=1)


class MemoryKeyring(KeyringBackend):
    priority = 1  # type: ignore[assignment]

    def __init__(self) -> None:
        super().__init__()
        self.data: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self.data.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.data[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        self.data.pop((service, username), None)


def new_vault(tmp_path: Path, name: str = "demo", **pseudo: object) -> Vault:
    return Vault.create(
        tmp_path / name / "vault.db",
        name=name,
        passphrase="correct horse battery staple",
        kdf=FAST_KDF,
        pseudonyms=PseudonymsConfig(**pseudo),  # type: ignore[arg-type]
    )


def use_memory_keyring() -> MemoryKeyring:
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    return backend
