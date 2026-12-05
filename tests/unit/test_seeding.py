"""Seed file parsing and automatic typing (FR-CLI seed import, D-41)."""

from __future__ import annotations

from pathlib import Path

import pytest

from confidential_proxy.config import AllowlistConfig
from confidential_proxy.detectors.allowlist import Allowlist
from confidential_proxy.detectors.regex import RegexDetector
from confidential_proxy.seeding import SeedFileError, auto_type, parse_seed_file

DET = RegexDetector(Allowlist(AllowlistConfig()), known_domains=frozenset())


@pytest.mark.parametrize(
    ("value", "etype"),
    [
        ("10.61.0.5", "ipv4"),
        ("10.61.0.0/24", "ipv4_cidr"),
        ("fd00:61::5", "ipv6"),
        ("web.seed-canary.lan", "hostname"),
        ("seed-canary.ch", "domain"),
        ("j.doe@seed-canary.ch", "email"),
        ("SEEDCO\\j.doe", "ad_account"),
        ("just words", "generic"),
        ("fileserver", "generic"),
    ],
)
def test_auto_type(value: str, etype: str) -> None:
    assert auto_type(value, DET) == etype


def test_auto_type_without_detector() -> None:
    assert auto_type("10.61.0.5", None) == "generic"


def test_txt(tmp_path: Path) -> None:
    f = tmp_path / "s.txt"
    f.write_text("# c\n\n10.61.0.5\nperson: Seed Person\nfd00::1\n")
    assert parse_seed_file(f) == [(None, "10.61.0.5"), ("person", "Seed Person"), (None, "fd00::1")]


def test_csv(tmp_path: Path) -> None:
    f = tmp_path / "s.csv"
    f.write_text("type,value\norg,Seed Co\n,10.61.0.5\n10.61.0.6\n")
    assert parse_seed_file(f) == [("org", "Seed Co"), (None, "10.61.0.5"), (None, "10.61.0.6")]


def test_yaml_list_and_mapping(tmp_path: Path) -> None:
    a = tmp_path / "a.yaml"
    a.write_text("- {type: org, value: Seed Co}\n- 10.61.0.5\n- {value: x.seed-canary.lan}\n")
    assert parse_seed_file(a) == [
        ("org", "Seed Co"),
        (None, "10.61.0.5"),
        (None, "x.seed-canary.lan"),
    ]
    b = tmp_path / "b.yml"
    b.write_text("person: [Seed Person, Other Person]\n")
    assert parse_seed_file(b) == [("person", "Seed Person"), ("person", "Other Person")]


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        ("a.yaml", "{x: 1}", "expected a list"),
        ("b.yaml", "- {type: bogus, value: v}", "unknown type"),
        ("c.yaml", "[1, [2]]", "item 2"),
        ("d.yaml", "a: [", "not valid YAML"),
        ("e.csv", "a,b,c\n", "expected 'type,value'"),
        ("f.txt", "person:  \n", "empty value"),
    ],
)
def test_errors_never_echo_values(tmp_path: Path, name: str, content: str, message: str) -> None:
    f = tmp_path / name
    f.write_text(content)
    with pytest.raises(SeedFileError, match=message):
        parse_seed_file(f)
