"""Round-trip invariants (T-02, FR-R-06, FR-S-09, FR-R-05, D-27)."""

from __future__ import annotations

import itertools
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from confidential_proxy.restore.text import StreamingTextRestorer, restore_text
from confidential_proxy.sanitize.text import post_check, sanitize_text
from confidential_proxy.vault.matcher import VaultMatcher
from tests.vault_helpers import new_vault

SEEDS = [
    ("hostname", "dc01.example-canary.lan"),
    ("hostname", "web.corp.example-canary.lan"),
    ("hostname", "sql-02.beta-canary.co.uk"),
    ("domain", "gamma-canary.ch"),
    ("ipv4", "10.77.12.44"),
    ("ipv4", "10.77.12.9"),
    ("ipv4", "172.30.5.9"),
    ("ipv4_cidr", "10.77.12.0/24"),
    ("ipv6", "fd00:abcd:1::17"),
    ("email", "K.Vandersloot@example-canary.lan"),
    ("ad_account", "EXAMPLE-CANARY\\svc_backup"),
    ("ad_account", "EXAMPLE-CANARY\\Administrator"),
    ("username", "p.oyelaran"),
    ("org", "Krellmund Canary AG"),
    ("person", "Ilsabeth Canary"),
    ("mac", "5e:00:11:22:33:44"),
    ("secret", "Wint3r!Canary_2291"),
    ("hash", "aad3b435b51404eeaad3b435b51404ee"),
    ("generic", "Project Bluefin"),
]

_tmp = tempfile.TemporaryDirectory()
VAULT = new_vault(Path(_tmp.name))
for _t, _v in SEEDS:
    VAULT.add(_t, _v)  # type: ignore[arg-type]
ENTRIES = VAULT.entries()
M = VaultMatcher(ENTRIES)

REALS = [e.real.reveal() for e in ENTRIES if e.matchable]
REAL_SPELLINGS = [s for r in REALS for s in {r, r.lower(), r.upper()}]
RESTORABLE = [e for e in ENTRIES if e.matchable]


def _issued_spellings(entry: object) -> list[str]:
    from confidential_proxy.vault.normalize import apply_shape, shape_of

    e = entry  # type: ignore[assignment]
    if not e.case_insensitive:  # type: ignore[attr-defined]
        return [e.pseudonym]  # type: ignore[attr-defined]
    pd = apply_shape(shape_of(e.real.reveal()), e.pseudonym)  # type: ignore[attr-defined]
    return sorted({pd, e.pseudonym.upper(), e.pseudonym.lower()})  # type: ignore[attr-defined]


PSEUDO_SPELLINGS = [s for e in RESTORABLE for s in _issued_spellings(e)]

FILLER = st.sampled_from(
    ["", " ", "the ", "host ", "user=", ", ", "\n", "/", ":", "(", ")", '"', "=", " -> ", "ok"]
)
SEP = st.sampled_from([" ", ", ", "\n", "\t", "; ", " | ", "'"])

SETTINGS = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])


def _join(parts: list[tuple[str, str, str]]) -> str:
    return "".join(a + b + c for a, b, c in parts)


real_texts = st.lists(st.tuples(FILLER, st.sampled_from(REAL_SPELLINGS), SEP), max_size=8).map(
    _join
)
display_texts = st.lists(st.tuples(FILLER, st.sampled_from(REALS), SEP), max_size=8).map(_join)
pseudo_texts = st.lists(st.tuples(FILLER, st.sampled_from(PSEUDO_SPELLINGS), SEP), max_size=8).map(
    _join
)


@SETTINGS
@given(display_texts)
def test_restore_after_sanitize_is_exact_for_display_spellings(x: str) -> None:
    assert restore_text(sanitize_text(x, M), M) == x


@SETTINGS
@given(real_texts)
def test_restore_after_sanitize_equal_up_to_case(x: str) -> None:  # D-27
    assert restore_text(sanitize_text(x, M), M).lower() == x.lower()


@SETTINGS
@given(real_texts)
def test_sanitize_idempotent_and_post_check_clean(x: str) -> None:  # FR-S-09, FR-S-11
    once = sanitize_text(x, M)
    assert sanitize_text(once, M) == once
    assert post_check(once, M) == []


@SETTINGS
@given(pseudo_texts)
def test_sanitize_after_restore_is_identity(y: str) -> None:  # FR-R-06
    assert sanitize_text(restore_text(y, M), M) == y


@SETTINGS
@given(pseudo_texts, st.lists(st.integers(0, 400), max_size=15))
def test_streaming_restore_equals_batch(y: str, cuts: list[int]) -> None:  # T-02, FR-R-05
    bounds = [0, *sorted(c for c in cuts if c <= len(y)), len(y)]
    r = StreamingTextRestorer(M)
    out = "".join(r.feed(y[a:b]) for a, b in itertools.pairwise(bounds)) + r.flush()
    assert out == restore_text(y, M)
