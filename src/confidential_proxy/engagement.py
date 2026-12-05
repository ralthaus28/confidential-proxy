"""Engagements: resolution (FR-E-01..03), vault lifecycle (FR-V-01, FR-V-11), unlock (FR-E-04)."""

from __future__ import annotations

import logging
import os
import shutil
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import ValidationError

from confidential_proxy.config import (
    Config,
    EngagementOverrides,
    default_data_dir,
    validate_engagement_name,
)
from confidential_proxy.sanitize.pipeline import PipelineBlocked
from confidential_proxy.vault.keys import VaultKeyError
from confidential_proxy.vault.matcher import VaultMatcher
from confidential_proxy.vault.store import Vault, VaultError

log = logging.getLogger(__name__)

ENGAGEMENT_HEADER = "x-cp-engagement"
PASSPHRASE_ENV = "CPROXY_VAULT_PASSPHRASE"  # noqa: S105 - env var name


class EngagementError(Exception):
    """Message is safe to return to the client; it never contains the header value."""


def resolve_engagement(header_value: str | None, config: Config) -> str:
    value = (header_value or "").strip()
    if not value:
        if config.default_engagement is None:
            raise EngagementError(
                f"missing {ENGAGEMENT_HEADER} header and no default_engagement configured"
            )
        return config.default_engagement
    try:
        return validate_engagement_name(value)
    except ValueError:
        raise EngagementError(f"invalid {ENGAGEMENT_HEADER} header value") from None


@dataclass(frozen=True, slots=True)
class VaultSnapshot:
    engagement: str
    version: int
    matcher: VaultMatcher


class Engagements:
    def __init__(self, config: Config, passphrases: Mapping[str, str] | None = None) -> None:
        self.config = config
        self.root = config.vault.data_dir or default_data_dir()
        self._passphrases = dict(passphrases or {})
        self._vaults: dict[str, Vault] = {}
        self._snapshots: dict[str, VaultSnapshot] = {}
        self._overrides: dict[str, tuple[float, EngagementOverrides]] = {}
        self._lock = threading.Lock()

    def overrides(self, name: str) -> EngagementOverrides:
        """FR-C-02: per-engagement allowlist and patterns; reloaded when the file changes."""
        path = self.path(name).parent / "engagement.yaml"
        try:
            mtime = path.stat().st_mtime
        except FileNotFoundError:
            return EngagementOverrides()
        cached = self._overrides.get(name)
        if cached is not None and cached[0] == mtime:
            return cached[1]
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            loaded = EngagementOverrides.model_validate(data)
        except (yaml.YAMLError, ValidationError, OSError):
            log.error("engagement %s: invalid engagement.yaml; requests are blocked", name)
            raise PipelineBlocked("engagement_config") from None
        self._overrides[name] = (mtime, loaded)
        return loaded

    # --- lifecycle -------------------------------------------------------------------------

    def path(self, name: str) -> Path:
        return self.root / validate_engagement_name(name) / "vault.db"

    def names(self) -> list[str]:
        if not self.root.is_dir():
            return []
        return sorted(p.parent.name for p in self.root.glob("*/vault.db"))

    def exists(self, name: str) -> bool:
        return self.path(name).is_file()

    def create(self, name: str, *, passphrase: str | None) -> Vault:
        if self.exists(name):
            raise VaultError("engagement already exists")
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)
        return Vault.create(
            self.path(name), name=name, passphrase=passphrase, pseudonyms=self.config.pseudonyms
        )

    def destroy(self, name: str) -> None:
        """FR-V-11: overwrite vault files, delete them and the keyring entry."""
        path = self.path(name)
        if not path.is_file():
            raise VaultError("engagement not found")
        with self._lock:
            vault = self._vaults.pop(name, None)
            if vault is not None:
                vault.close()
            self._snapshots.pop(name, None)
        if Vault.key_source(path) == "keyring":
            Vault.forget_key(path)
        for f in sorted(path.parent.iterdir()):
            if f.is_file():
                size = f.stat().st_size
                with open(f, "r+b") as fh:
                    fh.write(os.urandom(size))
                    fh.flush()
                    os.fsync(fh.fileno())
                f.unlink()
        shutil.rmtree(path.parent, ignore_errors=True)

    def passphrase_for(self, name: str) -> str | None:
        return self._passphrases.get(name) or os.environ.get(PASSPHRASE_ENV)

    # --- request path ----------------------------------------------------------------------

    def open(self, name: str) -> Vault:
        with self._lock:
            vault = self._vaults.get(name)
            if vault is not None:
                return vault
            path = self.path(name)
            if not path.is_file():
                raise PipelineBlocked("unknown_engagement", status=400)  # FR-E-03
            try:
                vault = Vault.open(path, passphrase=self.passphrase_for(name))
            except VaultKeyError:
                log.warning("engagement %s: vault locked", name)
                raise PipelineBlocked("vault_locked", status=503) from None  # FR-E-04
            self._vaults[name] = vault
            return vault

    def snapshot(self, name: str) -> VaultSnapshot:
        """Current matcher for an engagement; rebuilt when the vault version changes."""
        vault = self.open(name)
        version = vault.version
        snap = self._snapshots.get(name)
        if snap is not None and snap.version == version:
            return snap
        with self._lock:
            snap = self._snapshots.get(name)
            if snap is None or snap.version != version:
                matcher = VaultMatcher(vault.entries(), restores=self.config.pseudonyms.restores)
                snap = VaultSnapshot(name, version, matcher)
                self._snapshots[name] = snap
            return snap

    def matchers(self) -> list[VaultMatcher]:
        """Matchers of all unlocked engagements (for the log filter, FR-A-02)."""
        return [s.matcher for s in list(self._snapshots.values())]

    def unlock_all(self) -> list[str]:
        """FR-E-04 ``startup``: open every engagement; returns names that stay locked."""
        locked = []
        for name in self.names():
            try:
                self.snapshot(name)
            except PipelineBlocked:
                locked.append(name)
        return locked

    def close(self) -> None:
        with self._lock:
            for vault in self._vaults.values():
                vault.close()
            self._vaults.clear()
            self._snapshots.clear()
