"""Audit log, sanitized captures and the log filter (FR-A-01..FR-A-03, D-41).

Layout under ``audit.dir`` (default ``$XDG_STATE_HOME/confidential-proxy``):

    <engagement>/audit/YYYY-MM-DD.jsonl        one record per request
    <engagement>/captures/YYYY-MM-DD/<id>.json.gz  sanitized body as sent upstream
    _proxy/audit/YYYY-MM-DD.jsonl              requests without a valid engagement

Records hold pseudonyms, types, counts and timings, never real values.
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
import logging
import os
import shutil
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from confidential_proxy.config import Config, default_state_dir

log = logging.getLogger(__name__)

PROXY_DIR = "_proxy"
PRUNE_INTERVAL_S = 3600


def _private_dir(path: Path, root: Path) -> Path:
    """Create ``path`` and every level below ``root`` (inclusive) with mode 0700 (NFR-04)."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    for level in [path, *path.parents]:
        os.chmod(level, 0o700)
        if level == root:
            break
    return path


def _write_private(path: Path, data: bytes, *, append: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


class AuditLog:
    def __init__(self, config: Config, clock: Callable[[], float] = time.time) -> None:
        self.root = config.audit.dir or default_state_dir()
        self.capture_enabled = config.audit.capture_sanitized_bodies
        self.retention_days = config.audit.retention_days
        self._clock = clock
        self._last_prune = 0.0

    def _day(self) -> str:
        return dt.datetime.fromtimestamp(self._clock(), dt.UTC).strftime("%Y-%m-%d")

    def _engagement_dir(self, engagement: str | None) -> Path:
        return self.root / (engagement or PROXY_DIR)

    def record(self, engagement: str | None, record: dict[str, Any]) -> None:
        """Append one JSONL record (FR-A-01). Failures are logged, never raised."""
        try:
            folder = _private_dir(self._engagement_dir(engagement) / "audit", self.root)
            line = {"ts": dt.datetime.fromtimestamp(self._clock(), dt.UTC).isoformat(), **record}
            data = (json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
            _write_private(folder / f"{self._day()}.jsonl", data, append=True)
        except OSError as exc:
            log.error("audit record not written (%s)", type(exc).__name__)
        self._maybe_prune()

    def capture(self, engagement: str, request_id: str, body: bytes) -> None:
        """FR-A-03: the sanitized body exactly as sent upstream."""
        if not self.capture_enabled:
            return
        try:
            folder = _private_dir(
                self._engagement_dir(engagement) / "captures" / self._day(), self.root
            )
            _write_private(folder / f"{request_id}.json.gz", gzip.compress(body), append=False)
        except OSError as exc:
            log.error("capture not written (%s)", type(exc).__name__)

    def _maybe_prune(self) -> None:
        now = self._clock()
        if now - self._last_prune >= PRUNE_INTERVAL_S:
            self._last_prune = now
            self.prune()

    def prune(self) -> int:
        """Delete audit days and capture days older than ``retention_days``."""
        if not self.root.is_dir():
            return 0
        cutoff = dt.datetime.fromtimestamp(self._clock(), dt.UTC).date() - dt.timedelta(
            days=self.retention_days
        )
        removed = 0
        for path in self._dated(self.root.glob("*/audit/*.jsonl")) + self._dated(
            self.root.glob("*/captures/*")
        ):
            day, target = path
            if day < cutoff:
                if target.is_dir():
                    shutil.rmtree(target)
                else:
                    target.unlink()
                removed += 1
        return removed

    @staticmethod
    def _dated(paths: Iterable[Path]) -> list[tuple[dt.date, Path]]:
        out = []
        for p in paths:
            try:
                out.append((dt.date.fromisoformat(p.name.split(".")[0]), p))
            except ValueError:
                continue
        return out


class VaultLogFilter(logging.Filter):
    """FR-A-02: replace vault values in log messages before any handler writes them."""

    def __init__(self, matchers: Callable[[], Iterable[Any]]) -> None:
        super().__init__()
        self._matchers = matchers

    def filter(self, record: logging.LogRecord) -> bool:
        from confidential_proxy.sanitize.text import post_check, sanitize_text

        try:
            message = record.getMessage()
        except Exception:  # a broken format must not leak its args
            record.msg, record.args = "<unformattable log message>", ()
            return True
        changed = message
        for matcher in self._matchers():
            if post_check(changed, matcher):
                changed = sanitize_text(changed, matcher)
        if changed != message:
            record.msg, record.args = changed, ()
        if record.exc_info and record.exc_info[1] is not None:
            # Exception texts may contain request content: keep only the type.
            record.msg = f"{record.msg} [{type(record.exc_info[1]).__name__}]"
            record.exc_info = None
            record.exc_text = None
        return True
