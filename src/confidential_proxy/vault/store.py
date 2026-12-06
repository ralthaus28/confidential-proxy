"""Encrypted per-engagement vault on SQLite (FR-V-01..FR-V-03, FR-V-07, FR-V-09).

Real values are stored only encrypted (AES-256-GCM, field level), bound to
their HMAC index as associated data. Lookups use the HMAC of the normalized
value. Pseudonyms are not secret and are stored in clear.

``version`` increases with every change, so caches keyed on it (FR-S-07) and
proxy processes holding an older snapshot notice changes made by the CLI.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
import uuid
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from confidential_proxy.config import EntityType, PseudonymsConfig
from confidential_proxy.vault.keys import (
    KdfParams,
    Secret,
    VaultKeyError,
    VaultKeys,
    keyring_delete,
    keyring_load,
    keyring_store,
    new_data_key,
    unwrap_with_passphrase,
    wrap_with_passphrase,
)
from confidential_proxy.vault.normalize import AMBIGUOUS_NAMES, CASE_INSENSITIVE, normalize

SCHEMA_VERSION = 1
CACHE_QUERY_SIZE = 500  # below SQLite's default limit of bound variables
DEFAULT_KDF = KdfParams()  # scrypt N=2^17; tests patch this for speed

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY,
    type TEXT NOT NULL,
    real_hmac BLOB NOT NULL UNIQUE,
    real_enc BLOB NOT NULL,
    pseudonym TEXT NOT NULL,
    pseudo_lc TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    matchable INTEGER NOT NULL DEFAULT 1,
    parent_id INTEGER REFERENCES entries(id),
    created_at REAL NOT NULL,
    request_id TEXT,
    confidence REAL NOT NULL DEFAULT 1.0
);
CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS maps (
    kind TEXT NOT NULL, key BLOB NOT NULL, value TEXT NOT NULL, PRIMARY KEY (kind, key)
);
"""


def _set_meta(conn: sqlite3.Connection, values: dict[str, bytes]) -> None:
    conn.executemany(
        "INSERT INTO meta (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        values.items(),
    )


# Detector results per text chunk (FR-D-13, D-46). Both columns are opaque without the key.
_CACHE_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings_cache (key BLOB PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;
"""

Finding = tuple[str, str, float]
"""(type, value, score) as reported by a detector, before thresholds and allowlists."""


class VaultError(Exception):
    """Base class; messages never contain real values."""


class VaultCollision(VaultError):
    """A real value equals an issued pseudonym or lies in a pseudonym pool (FR-V-07)."""


class VaultFull(VaultError):
    """A pseudonym pool is exhausted."""


@dataclass(frozen=True, slots=True)
class Entry:
    id: int
    type: EntityType
    real: Secret
    """Display spelling of the real value (D-27)."""
    pseudonym: str
    """Canonical pseudonym (template case)."""
    source: str
    status: str
    matchable: bool
    case_insensitive: bool
    created_at: float
    request_id: str | None
    confidence: float
    parent_id: int | None


def _private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


class Vault:
    def __init__(
        self,
        path: Path,
        conn: sqlite3.Connection,
        data_key: bytes,
        pseudonyms: PseudonymsConfig,
    ) -> None:
        self.path = path
        self._conn = conn
        self._data_key = data_key
        self._keys = VaultKeys(data_key)
        self.pseudonyms = pseudonyms
        self.name = self._meta_text("name")
        self.vault_id = self._meta_text("vault_id")

    # --- lifecycle -----------------------------------------------------------------------

    @classmethod
    def create(
        cls,
        path: Path,
        *,
        name: str,
        passphrase: str | None,
        pseudonyms: PseudonymsConfig,
        kdf: KdfParams | None = None,
    ) -> Vault:
        """Create a vault. ``passphrase=None`` stores the key in the OS keyring (D-07)."""
        if path.exists():
            raise VaultError("vault already exists")
        _private_dir(path.parent)
        vault_id = uuid.uuid4().hex
        data_key = new_data_key()
        meta: dict[str, bytes] = {
            "schema_version": str(SCHEMA_VERSION).encode(),
            "name": name.encode(),
            "vault_id": vault_id.encode(),
            "version": b"0",
            # Structure must stay stable for the vault's lifetime (FR-V-02).
            "pseudonyms": pseudonyms.model_dump_json(exclude={"restore"}).encode(),
        }
        if passphrase is None:
            keyring_store(vault_id, data_key)
            meta["key_source"] = b"keyring"
        else:
            kdf = kdf or DEFAULT_KDF
            salt, wrapped = wrap_with_passphrase(data_key, passphrase, kdf)
            meta |= {
                "key_source": b"passphrase",
                "kdf": json.dumps({"n": kdf.n, "r": kdf.r, "p": kdf.p}).encode(),
                "salt": salt,
                "wrapped_key": wrapped,
            }
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        conn = cls._connect(path)
        with conn:
            conn.executescript(_SCHEMA + _CACHE_SCHEMA)
            conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", meta.items())
        return cls(path, conn, data_key, pseudonyms)

    @classmethod
    def open(cls, path: Path, *, passphrase: str | None) -> Vault:
        if not path.is_file():
            raise VaultError("vault not found")
        conn = cls._connect(path)
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        if int(meta["schema_version"]) != SCHEMA_VERSION:
            raise VaultError("unsupported vault schema version")
        source = bytes(meta["key_source"]).decode()
        if source == "keyring":
            data_key = keyring_load(bytes(meta["vault_id"]).decode())
        else:
            if passphrase is None:
                raise VaultKeyError("cannot unlock vault: passphrase required")
            kdf = KdfParams(**json.loads(bytes(meta["kdf"])))
            data_key = unwrap_with_passphrase(
                bytes(meta["wrapped_key"]), passphrase, bytes(meta["salt"]), kdf
            )
        pseudonyms = PseudonymsConfig.model_validate_json(bytes(meta["pseudonyms"]))
        conn.executescript(_CACHE_SCHEMA)  # vaults created before 0.2.0
        return cls(path, conn, data_key, pseudonyms)

    # --- export / import (FR-V-11) ---------------------------------------------------------

    def export(self, dest: Path, *, passphrase: str, kdf: KdfParams | None = None) -> None:
        """Write an encrypted copy whose key is wrapped with ``passphrase`` only."""
        if dest.exists():
            raise VaultError("export file already exists")
        fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        target = sqlite3.connect(dest)
        try:
            self._conn.backup(target)
            salt, wrapped = wrap_with_passphrase(self._data_key, passphrase, kdf or DEFAULT_KDF)
            k = kdf or DEFAULT_KDF
            _set_meta(target, {
                "key_source": b"passphrase", "salt": salt, "wrapped_key": wrapped,
                "kdf": json.dumps({"n": k.n, "r": k.r, "p": k.p}).encode(),
            })  # fmt: skip
            target.execute("PRAGMA journal_mode=DELETE")
            target.commit()
        finally:
            target.close()

    @classmethod
    def import_file(
        cls,
        src: Path,
        dest: Path,
        *,
        name: str,
        import_passphrase: str,
        passphrase: str | None,
        kdf: KdfParams | None = None,
    ) -> Vault:
        """Import an export as a new vault; key goes to the keyring unless ``passphrase``."""
        if dest.exists():
            raise VaultError("vault already exists")
        exported = cls.open(src, passphrase=import_passphrase)  # verifies the passphrase
        data_key = exported._data_key
        exported.close()
        _private_dir(dest.parent)
        fd = os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        source = sqlite3.connect(src)
        target = sqlite3.connect(dest)
        try:
            source.backup(target)
        finally:
            source.close()
        vault_id = uuid.uuid4().hex
        meta: dict[str, bytes] = {"name": name.encode(), "vault_id": vault_id.encode()}
        target.execute("DELETE FROM meta WHERE key IN ('salt', 'wrapped_key', 'kdf')")
        if passphrase is None:
            keyring_store(vault_id, data_key)
            meta["key_source"] = b"keyring"
        else:
            k = kdf or DEFAULT_KDF
            salt, wrapped = wrap_with_passphrase(data_key, passphrase, k)
            meta |= {
                "key_source": b"passphrase", "salt": salt, "wrapped_key": wrapped,
                "kdf": json.dumps({"n": k.n, "r": k.r, "p": k.p}).encode(),
            }  # fmt: skip
        _set_meta(target, meta)
        target.commit()
        target.close()
        return cls.open(dest, passphrase=passphrase)

    @staticmethod
    def key_source(path: Path) -> str:
        conn = Vault._connect(path)
        try:
            row = conn.execute("SELECT value FROM meta WHERE key='key_source'").fetchone()
        finally:
            conn.close()
        return bytes(row[0]).decode()

    @staticmethod
    def forget_key(path: Path) -> None:
        """Remove the key from the OS keyring (part of secure deletion)."""
        conn = Vault._connect(path)
        try:
            row = conn.execute("SELECT value FROM meta WHERE key='vault_id'").fetchone()
        finally:
            conn.close()
        keyring_delete(bytes(row[0]).decode())

    @staticmethod
    def _connect(path: Path) -> sqlite3.Connection:
        conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA secure_delete=ON")
        for suffix in ("-wal", "-shm"):
            side = Path(str(path) + suffix)
            if side.exists():
                os.chmod(side, 0o600)
        return conn

    def close(self) -> None:
        self._conn.close()

    # --- reads -----------------------------------------------------------------------------

    @property
    def version(self) -> int:
        return int(self._meta_text("version"))

    def _meta_text(self, key: str) -> str:
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return bytes(row[0]).decode() if isinstance(row[0], bytes) else str(row[0])

    def lookup(self, etype: EntityType, value: str) -> Entry | None:
        return self.lookup_normalized(normalize(etype, value))

    def lookup_normalized(self, normalized: str) -> Entry | None:
        row = self._conn.execute(
            f"SELECT {_COLUMNS} FROM entries WHERE real_hmac=?",  # noqa: S608 - constant columns
            (self._keys.index(normalized),),
        ).fetchone()
        return self._entry(row) if row else None

    def lookup_pseudonym(self, pseudonym: str) -> Entry | None:
        row = self._conn.execute(
            f"SELECT {_COLUMNS} FROM entries WHERE pseudo_lc=?",  # noqa: S608 - constant columns
            (pseudonym.lower(),),
        ).fetchone()
        return self._entry(row) if row else None

    def entries(self) -> list[Entry]:
        rows = self._conn.execute(
            f"SELECT {_COLUMNS} FROM entries ORDER BY id"  # noqa: S608 - constant columns
        ).fetchall()
        return [self._entry(r) for r in rows]

    def _entry(self, row: tuple[object, ...]) -> Entry:
        (eid, etype, real_hmac, real_enc, pseudonym, source, status, matchable, parent_id,
         created_at, request_id, confidence) = row  # fmt: skip
        if not isinstance(real_hmac, bytes) or not isinstance(real_enc, bytes):
            raise VaultError("corrupt vault entry")
        real = self._keys.decrypt(real_enc, real_hmac)
        ambiguous = (
            str(etype) in ("person", "org", "location")
            and str(source).startswith("detector:")
            and real.lower() in AMBIGUOUS_NAMES
        )
        return Entry(
            id=int(eid),  # type: ignore[call-overload]
            type=str(etype),  # type: ignore[arg-type]
            real=Secret(real),
            pseudonym=str(pseudonym),
            source=str(source),
            status=str(status),
            matchable=bool(matchable),
            case_insensitive=str(etype) in CASE_INSENSITIVE and not ambiguous,
            created_at=float(created_at),  # type: ignore[arg-type]
            request_id=None if request_id is None else str(request_id),
            confidence=float(confidence),  # type: ignore[arg-type]
            parent_id=None if parent_id is None else int(parent_id),  # type: ignore[call-overload]
        )

    # --- detector results (FR-D-13, D-46) ----------------------------------------------------

    def value_hash(self, value: str) -> str:
        """Keyed hash for log and audit lines; meaningless without the vault key (FR-D-16)."""
        return self._keys.index(f"log\0{value}").hex()[:16]

    def _cache_key(self, fingerprint: str, text: str) -> bytes:
        return self._keys.index(f"findings\0{fingerprint}\0{text}")

    def cached_findings(self, fingerprint: str, texts: Iterable[str]) -> dict[str, list[Finding]]:
        """Stored results for those ``texts`` that this detector version has already scanned."""
        by_key = {self._cache_key(fingerprint, t): t for t in texts}
        keys = list(by_key)
        out: dict[str, list[Finding]] = {}
        for i in range(0, len(keys), CACHE_QUERY_SIZE):
            part = keys[i : i + CACHE_QUERY_SIZE]
            marks = ",".join("?" * len(part))
            rows = self._conn.execute(
                f"SELECT key, value FROM findings_cache WHERE key IN ({marks})",  # noqa: S608
                part,
            )
            for key, value in rows:
                found = json.loads(self._keys.decrypt(value, key))
                out[by_key[key]] = [(str(t), str(v), float(s)) for t, v, s in found]
        return out

    def store_findings(self, fingerprint: str, results: Mapping[str, list[Finding]]) -> None:
        """Remember scan results, encrypted. Does not change ``version``."""
        rows = []
        for text, found in results.items():
            key = self._cache_key(fingerprint, text)
            rows.append((key, self._keys.encrypt(json.dumps(found, ensure_ascii=False), key)))
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.executemany("INSERT OR REPLACE INTO findings_cache VALUES (?, ?)", rows)
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        self._conn.execute("COMMIT")

    # --- writes ----------------------------------------------------------------------------

    def add(
        self,
        etype: EntityType,
        value: str,
        *,
        source: str = "seed",
        confidence: float = 1.0,
        request_id: str | None = None,
    ) -> Entry:
        """Register a real value and return its entry (existing or new)."""
        from confidential_proxy.vault.allocator import Allocator

        with self.transaction() as txn:
            entry = Allocator(txn, self.pseudonyms).register(
                etype, value, source=source, confidence=confidence, request_id=request_id
            )
        return entry

    def allowlist(self, etype: EntityType, value: str) -> Entry:
        """FR-S-10, ``cproxy allow``: mark a value as never to be replaced."""
        with self.transaction() as txn:
            entry = self.lookup(etype, value)
            if entry is None:
                # No structure, parents or aliases: an allowlisted value only masks itself.
                normalized = normalize(etype, value)
                n = txn.next_counter("allow")
                entry = txn.insert(etype, value.strip(), normalized, f"ALLOWED-{n:04d}",
                                   source="allow")  # fmt: skip
            txn.conn.execute("UPDATE entries SET status='allowlisted' WHERE id=?", (entry.id,))
            txn.changed = True
        found = self.lookup_pseudonym(entry.pseudonym)
        if found is None:
            raise VaultError("vault update not readable")
        return found

    @contextmanager
    def transaction(self) -> Iterator[VaultTxn]:
        self._conn.execute("BEGIN IMMEDIATE")
        txn = VaultTxn(self)
        try:
            yield txn
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        if txn.changed:
            self._conn.execute(
                "UPDATE meta SET value=CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE key='version'"
            )
        self._conn.execute("COMMIT")


_COLUMNS = (
    "id, type, real_hmac, real_enc, pseudonym, source, status, matchable, parent_id, "
    "created_at, request_id, confidence"
)


class VaultTxn:
    """Write primitives used by the allocator inside one transaction."""

    def __init__(self, vault: Vault) -> None:
        self.vault = vault
        self.conn = vault._conn
        self.keys = vault._keys
        self.changed = False

    def lookup_normalized(self, normalized: str) -> Entry | None:
        return self.vault.lookup_normalized(normalized)

    def pseudonym_taken(self, pseudonym: str) -> bool:
        return (
            self.conn.execute(
                "SELECT 1 FROM entries WHERE pseudo_lc=?", (pseudonym.lower(),)
            ).fetchone()
            is not None
        )

    def is_real(self, candidate: str) -> bool:
        """True if ``candidate`` (any case) is a stored real value (FR-V-07)."""
        for form in {candidate, candidate.lower()}:
            row = self.conn.execute(
                "SELECT 1 FROM entries WHERE real_hmac=?", (self.keys.index(form),)
            ).fetchone()
            if row:
                return True
        return False

    def insert(
        self,
        etype: EntityType,
        display: str,
        normalized: str,
        pseudonym: str,
        *,
        source: str,
        matchable: bool = True,
        parent_id: int | None = None,
        confidence: float = 1.0,
        request_id: str | None = None,
    ) -> Entry:
        if self.pseudonym_taken(normalized) or pseudonym.lower() == normalized.lower():
            raise VaultCollision("value equals an issued pseudonym")
        if self.pseudonym_taken(pseudonym) or self.is_real(pseudonym):
            raise VaultCollision("pseudonym already in use")
        real_hmac = self.keys.index(normalized)
        cur = self.conn.execute(
            "INSERT INTO entries (type, real_hmac, real_enc, pseudonym, pseudo_lc, source, "
            "matchable, parent_id, created_at, request_id, confidence) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                etype, real_hmac, self.keys.encrypt(display, real_hmac), pseudonym,
                pseudonym.lower(), source, int(matchable), parent_id, time.time(),
                request_id, confidence,
            ),
        )  # fmt: skip
        self.changed = True
        entry = self.vault.lookup_pseudonym(pseudonym)
        if entry is None or entry.id != cur.lastrowid:
            raise VaultError("vault insert not readable")
        return entry

    def next_counter(self, name: str) -> int:
        row = self.conn.execute("SELECT value FROM counters WHERE name=?", (name,)).fetchone()
        value = (int(row[0]) if row else 0) + 1
        self.conn.execute(
            "INSERT INTO counters (name, value) VALUES (?, ?) "
            "ON CONFLICT(name) DO UPDATE SET value=excluded.value",
            (name, value),
        )
        self.changed = True
        return value

    def map_get(self, kind: str, key: str) -> str | None:
        row = self.conn.execute(
            "SELECT value FROM maps WHERE kind=? AND key=?", (kind, self.keys.index(key))
        ).fetchone()
        return None if row is None else str(row[0])

    def map_set(self, kind: str, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO maps (kind, key, value) VALUES (?, ?, ?)",
            (kind, self.keys.index(key), value),
        )
        self.changed = True
