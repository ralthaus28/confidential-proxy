"""Key material for a vault (FR-V-03, D-07).

Each vault has a random 256-bit data key. It lives either in the OS keyring
or wrapped (AES-256-GCM) with a key derived from a passphrase via scrypt.
Two subkeys are derived with HKDF: one encrypts real values field by field
(AES-256-GCM), the other computes the HMAC-SHA256 lookup index.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import os
from dataclasses import dataclass

import keyring
import keyring.errors
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEYRING_SERVICE = "confidential-proxy"
NONCE_LEN = 12


class VaultKeyError(Exception):
    """Key unavailable or wrong. Messages never contain key material."""


class Secret:
    """A real value. ``repr``/``str``/format never reveal it (golden rule 2)."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(***)"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return "Secret(***)"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and hmac.compare_digest(
            self._value.encode(), other._value.encode()
        )

    def __hash__(self) -> int:
        return hash(self._value)


@dataclass(frozen=True)
class KdfParams:
    n: int = 2**17
    r: int = 8
    p: int = 1


class VaultKeys:
    def __init__(self, data_key: bytes) -> None:
        if len(data_key) != 32:
            raise VaultKeyError("data key has the wrong length")
        self._aead = AESGCM(_hkdf(data_key, b"confidential-proxy/v1/encrypt"))
        self._mac_key = _hkdf(data_key, b"confidential-proxy/v1/index")

    def encrypt(self, plaintext: str, aad: bytes) -> bytes:
        nonce = os.urandom(NONCE_LEN)
        return nonce + self._aead.encrypt(nonce, plaintext.encode("utf-8"), aad)

    def decrypt(self, blob: bytes, aad: bytes) -> str:
        try:
            return self._aead.decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad).decode("utf-8")
        except InvalidTag:
            raise VaultKeyError("vault entry failed authentication") from None

    def index(self, normalized: str) -> bytes:
        return hmac.new(self._mac_key, normalized.encode("utf-8"), hashlib.sha256).digest()


def _hkdf(key: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(key)


def new_data_key() -> bytes:
    return os.urandom(32)


def _kek(passphrase: str, salt: bytes, kdf: KdfParams) -> bytes:
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=kdf.n,
        r=kdf.r,
        p=kdf.p,
        maxmem=256 * 1024 * 1024,
        dklen=32,
    )


def wrap_with_passphrase(data_key: bytes, passphrase: str, kdf: KdfParams) -> tuple[bytes, bytes]:
    salt = os.urandom(16)
    nonce = os.urandom(NONCE_LEN)
    wrapped = nonce + AESGCM(_kek(passphrase, salt, kdf)).encrypt(nonce, data_key, b"wrap")
    return salt, wrapped


def unwrap_with_passphrase(wrapped: bytes, passphrase: str, salt: bytes, kdf: KdfParams) -> bytes:
    try:
        return AESGCM(_kek(passphrase, salt, kdf)).decrypt(
            wrapped[:NONCE_LEN], wrapped[NONCE_LEN:], b"wrap"
        )
    except InvalidTag:
        raise VaultKeyError("cannot unlock vault: wrong passphrase") from None


def _keyring_user(vault_id: str) -> str:
    return f"vault:{vault_id}"


def keyring_store(vault_id: str, data_key: bytes) -> None:
    try:
        keyring.set_password(
            KEYRING_SERVICE, _keyring_user(vault_id), base64.b64encode(data_key).decode()
        )
    except keyring.errors.KeyringError as exc:
        raise VaultKeyError(f"OS keyring unavailable ({type(exc).__name__})") from None


def keyring_load(vault_id: str) -> bytes:
    try:
        stored = keyring.get_password(KEYRING_SERVICE, _keyring_user(vault_id))
    except keyring.errors.KeyringError as exc:
        raise VaultKeyError(
            f"cannot unlock vault: OS keyring unavailable ({type(exc).__name__})"
        ) from None
    if stored is None:
        raise VaultKeyError("cannot unlock vault: key not found in OS keyring")
    return base64.b64decode(stored)


def keyring_delete(vault_id: str) -> None:
    with contextlib.suppress(keyring.errors.KeyringError):
        keyring.delete_password(KEYRING_SERVICE, _keyring_user(vault_id))
