"""T-03 golden fixtures: synthetic Claude Code request bodies and their sanitized form.

Run with ``UPDATE_GOLDEN=1`` to rewrite the expected files after an intended change,
then review the diff.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from confidential_proxy.config import Config
from confidential_proxy.engagement import Engagements
from confidential_proxy.sanitize.pipeline import RequestContext, VaultSanitizer
from confidential_proxy.seeding import parse_seed_file
from confidential_proxy.vault.keys import KdfParams
from tests.conftest import FIXTURES

GOLDEN = FIXTURES / "golden"
ORDER = ["system_prompt", "tools_mcp", "subagent", "compaction", "images", "thinking"]


@pytest.fixture
def sanitized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, dict[str, object]]:
    import confidential_proxy.vault.store as store_mod

    monkeypatch.setattr(store_mod, "DEFAULT_KDF", KdfParams(n=2**10))
    cfg = Config(vault={"data_dir": str(tmp_path / "data")})
    eng = Engagements(cfg, passphrases={"golden": "golden fixture passphrase"})
    vault = eng.create("golden", passphrase="golden fixture passphrase")
    for etype, value in parse_seed_file(GOLDEN / "seeds.yaml"):
        assert etype is not None
        vault.add(etype, value)
    san = VaultSanitizer(cfg, eng)
    out = {}
    for i, name in enumerate(ORDER):  # order matters: pseudonyms are allocated in sequence
        body = (GOLDEN / f"{name}.request.json").read_bytes()
        result = asyncio.run(san.sanitize(body, RequestContext(f"cp_{i}", "golden", "messages")))
        out[name] = json.loads(result.body)
    return out


@pytest.mark.parametrize("name", ORDER)
def test_golden(sanitized: dict[str, dict[str, object]], name: str) -> None:
    expected_path = GOLDEN / f"{name}.expected.json"
    actual = sanitized[name]
    if os.environ.get("UPDATE_GOLDEN") == "1":
        expected_path.write_text(json.dumps(actual, indent=2, ensure_ascii=False) + "\n")
    assert actual == json.loads(expected_path.read_text())


def test_golden_outputs_contain_no_input_values(sanitized: dict[str, dict[str, object]]) -> None:
    text = json.dumps(sanitized, ensure_ascii=False).lower()
    for needle in ("glimmerfield", "odalys", "prewitt", "10.66.4", "hollyhock",
                   "9f1c2b3a4d5e6f708192a3b4c5d6e7f8", "svc_sql$"):  # fmt: skip
        assert needle not in text, needle
