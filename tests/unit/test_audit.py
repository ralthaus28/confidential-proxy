"""Audit log, captures, retention and log filter (FR-A-01..FR-A-03, NFR-04)."""

from __future__ import annotations

import gzip
import json
import logging
import os
import stat
from pathlib import Path

import pytest

from confidential_proxy.audit import AuditLog, VaultLogFilter
from confidential_proxy.config import Config
from confidential_proxy.vault.matcher import VaultMatcher
from tests.vault_helpers import new_vault

DAY = 86400.0
T0 = 1_800_000_000.0  # fixed clock


def audit(tmp_path: Path, clock: list[float], **cfg: object) -> AuditLog:
    return AuditLog(Config(audit={"dir": str(tmp_path / "state"), **cfg}), clock=lambda: clock[0])


def test_record_and_capture_layout_and_permissions(tmp_path: Path) -> None:
    clock = [T0]
    a = audit(tmp_path, clock)
    a.record("demo", {"request_id": "cp_1", "outcome": "forwarded"})
    a.record(None, {"request_id": "cp_2", "outcome": "blocked:token"})
    a.capture("demo", "cp_1", b'{"x":1}')
    day = "2027-01-15"
    rec = json.loads((tmp_path / "state/demo/audit" / f"{day}.jsonl").read_text())
    assert rec["request_id"] == "cp_1" and rec["ts"].startswith(day)
    assert (tmp_path / "state/_proxy/audit" / f"{day}.jsonl").exists()
    cap = tmp_path / "state/demo/captures" / day / "cp_1.json.gz"
    assert gzip.decompress(cap.read_bytes()) == b'{"x":1}'
    for p in (tmp_path / "state", tmp_path / "state/demo", cap.parent):
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(cap).st_mode) == 0o600


def test_capture_disabled(tmp_path: Path) -> None:
    a = audit(tmp_path, [T0], capture_sanitized_bodies=False)
    a.capture("demo", "cp_1", b"{}")
    assert not (tmp_path / "state/demo/captures").exists()


def test_retention(tmp_path: Path) -> None:
    clock = [T0]
    a = audit(tmp_path, clock, retention_days=2)
    a.record("demo", {"n": 1})
    a.capture("demo", "cp_1", b"{}")
    clock[0] += 3 * DAY
    assert a.prune() == 2
    assert list((tmp_path / "state/demo/audit").iterdir()) == []
    assert list((tmp_path / "state/demo/captures").iterdir()) == []


def test_log_filter_masks_vault_values(tmp_path: Path, canaries: list[str]) -> None:  # FR-A-02
    vault = new_vault(tmp_path)
    vault.add("ipv4", canaries[0])
    matcher = VaultMatcher(vault.entries())
    filt = VaultLogFilter(lambda: [matcher])
    record = logging.LogRecord("x", logging.INFO, __file__, 1, "host %s down", (canaries[0],), None)
    assert filt.filter(record)
    assert canaries[0] not in record.getMessage()
    try:
        raise ValueError(canaries[0])
    except ValueError:
        import sys

        rec2 = logging.LogRecord("x", logging.ERROR, __file__, 1, "boom", (), sys.exc_info())
    filt.filter(rec2)
    assert rec2.exc_info is None
    assert "ValueError" in rec2.getMessage()
    assert canaries[0] not in logging.Formatter().format(rec2)


def test_log_filter_handles_broken_format() -> None:
    filt = VaultLogFilter(lambda: [])
    record = logging.LogRecord("x", logging.INFO, __file__, 1, "%d", ("secret-text",), None)
    filt.filter(record)
    assert "secret-text" not in record.getMessage()


@pytest.fixture(autouse=True)
def _no_real_state(tmp_path: Path) -> None:
    assert os.environ["XDG_STATE_HOME"].startswith(str(tmp_path))
