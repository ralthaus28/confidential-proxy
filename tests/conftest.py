from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def load_canary_rows() -> list[tuple[str, str, str]]:
    """(type, seed|detect, value) rows of tests/fixtures/canaries.tsv."""
    rows = []
    for line in (FIXTURES / "canaries.tsv").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            etype, mode, value = line.split("\t")
            rows.append((etype, mode, value))
    return rows


def load_canaries() -> list[str]:
    return [value for _, _, value in load_canary_rows()]


@pytest.fixture
def canaries() -> list[str]:
    return load_canaries()


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No test may read the developer's real config or CPROXY_* environment."""
    import os

    for key in list(os.environ):
        if key.startswith("CPROXY_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
