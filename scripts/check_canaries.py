"""Fail if any synthetic canary value appears outside tests/fixtures/ (FR-A-02, T-05).

Hits are reported by file and canary line number, never by value.
Usage: python scripts/check_canaries.py [ROOT]
"""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

CANARY_FILE = Path("tests/fixtures/canaries.tsv")
EXEMPT_PREFIX = "tests/fixtures/"


@dataclass(frozen=True)
class Hit:
    path: str
    canary_line: int


def load_canaries(path: Path) -> list[tuple[int, str]]:
    out = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip() or raw.startswith("#"):
            continue
        value = raw.split("\t")[-1].strip()  # type<TAB>mode<TAB>value
        if value:
            out.append((lineno, value.lower()))
    return out


def candidate_files(root: Path) -> list[str]:
    """Tracked and untracked-but-not-ignored files, relative to root."""
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],  # noqa: S607
        cwd=root,
        check=True,
        capture_output=True,
    )
    return [p for p in result.stdout.decode().split("\0") if p]


def scan(root: Path, files: list[str], canaries: list[tuple[int, str]]) -> list[Hit]:
    hits = []
    for rel in files:
        if rel.startswith(EXEMPT_PREFIX):
            continue
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_bytes().decode("utf-8", errors="replace").lower()
        hits.extend(Hit(rel, lineno) for lineno, value in canaries if value in text)
    return hits


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path.cwd()
    canaries = load_canaries(root / CANARY_FILE)
    hits = scan(root, candidate_files(root), canaries)
    for hit in hits:
        print(f"canary leak: {hit.path} contains canary from {CANARY_FILE}:{hit.canary_line}")
    if hits:
        return 1
    print(f"canary check ok ({len(canaries)} canaries)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
