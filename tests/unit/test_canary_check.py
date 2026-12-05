"""The repository canary guard itself (CLAUDE.md definition of done, T-05)."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

from tests.conftest import ROOT


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_canaries", ROOT / "scripts/check_canaries.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module here
    spec.loader.exec_module(module)
    return module


def _repo(tmp_path: Path) -> Path:
    (tmp_path / "tests/fixtures").mkdir(parents=True)
    (tmp_path / "tests/fixtures/canaries.tsv").write_text("# c\n\ngeneric\tseed\tAlpha-Canary-1\n")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)  # noqa: S607
    return tmp_path


def test_clean_repo_passes(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / "a.txt").write_text("nothing here")
    assert _load().main(["x", str(root)]) == 0


def test_leak_detected_case_insensitive_and_not_printed(tmp_path: Path, capsys: object) -> None:
    root = _repo(tmp_path)
    (root / "src.py").write_text("x = 'alpha-canary-1'")
    mod = _load()
    assert mod.main(["x", str(root)]) == 1
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "src.py" in out
    assert "canaries.tsv:3" in out
    assert "alpha-canary-1" not in out.lower()


def test_fixtures_exempt_and_gitignored_skipped(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / "tests/fixtures/body.json").write_text("Alpha-Canary-1")
    (root / ".gitignore").write_text("ignored.log\n")
    (root / "ignored.log").write_text("Alpha-Canary-1")
    assert _load().main(["x", str(root)]) == 0


def test_this_repository_is_clean() -> None:
    assert _load().main(["x", str(ROOT)]) == 0
