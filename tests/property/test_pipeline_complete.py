"""Property: the pipeline replaces whole findings and never blocks ordinary text (D-48).

Each example runs random mixes of the detector corpus through a fresh engagement, so
domains are learned in arbitrary order and in arbitrary messages.
"""

from __future__ import annotations

import asyncio
import json
import tempfile

from hypothesis import given, settings
from hypothesis import strategies as st

import confidential_proxy.vault.store as store_mod
from confidential_proxy.config import Config
from confidential_proxy.engagement import Engagements
from confidential_proxy.sanitize.pipeline import RequestContext, VaultSanitizer
from confidential_proxy.vault.keys import KdfParams
from tests.unit.test_regex_detector import NEGATIVE, POSITIVE

PASS = "property test passphrase"

# (text, parts that must not survive): complete only once the domain is known
LATE = [
    ("login as latecorp\\bob.kay", ["bob.kay", "latecorp"]),
    ("see wiki7.latecorp.info", ["wiki7", "latecorp"]),
    ("mail zoe.q@latecorp.info", ["zoe.q", "latecorp"]),
]
TEACH = ["host srv9.latecorp.local up", "LATECORP\\svc_sql", "srv8.latecorp.local"]

fragments = st.sampled_from([t for _, t, _ in POSITIVE] + NEGATIVE + [t for t, _ in LATE] + TEACH)
messages = st.lists(
    st.lists(fragments, min_size=1, max_size=4).map("\n".join), min_size=1, max_size=4
)


@settings(max_examples=80, deadline=None)
@given(messages, st.sampled_from(LATE), st.sampled_from(TEACH))
def test_complete_and_never_blocked(
    texts: list[str], late: tuple[str, list[str]], teach: str
) -> None:
    default_kdf, store_mod.DEFAULT_KDF = store_mod.DEFAULT_KDF, KdfParams(n=2**4)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Config(vault={"data_dir": tmp}, policies={"model_notice": False})
            eng = Engagements(cfg, passphrases={"p": PASS})
            eng.create("p", passphrase=PASS).close()
            if ".info" in late[0]:
                eng.open("p").add("domain", "latecorp.info")
            san = VaultSanitizer(cfg, eng)
            body = json.dumps(
                {"messages": [{"role": "user", "content": t} for t in [late[0], *texts, teach]]}
            ).encode()
            first = asyncio.run(san.sanitize(body, RequestContext("a", "p", "messages"))).body
            again = asyncio.run(san.sanitize(body, RequestContext("b", "p", "messages"))).body
            eng.close()
    finally:
        store_mod.DEFAULT_KDF = default_kdf
    assert first == again
    sent = [m["content"] for m in json.loads(first)["messages"]]
    assert not [p for p in late[1] if p in sent[0].lower()], sent[0]
    for etype, text, value in POSITIVE:
        if any(text in t for t in texts) and len(value) >= 6:
            assert value not in "\n".join(sent), f"{etype} survived"
