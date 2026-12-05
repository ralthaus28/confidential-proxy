"""Normalization per type (FR-V-04, T-01) and case shapes (D-27)."""

from __future__ import annotations

import pytest

from confidential_proxy.vault.normalize import (
    CASE_INSENSITIVE,
    apply_shape,
    lower_preserving_length,
    normalize,
    registrable_domain,
    shape_of,
)


@pytest.mark.parametrize(
    ("etype", "value", "expected"),
    [
        ("ipv4", " 10.20.30.5 ", "10.20.30.5"),
        ("ipv4_cidr", "10.20.30.0/24", "10.20.30.0/24"),
        ("ipv4_cidr", "10.20.30.7/24", "10.20.30.7/24"),
        ("ipv6", "FD12:3456:0:0:0:0:0:10", "fd12:3456::10"),
        ("domain", "Acme.Local.", "acme.local"),
        ("hostname", "DC01.acme.LOCAL", "dc01.acme.local"),
        ("email", "J.Doe@ACME.com", "j.doe@acme.com"),
        ("upn", "J.Doe@ACME.com", "j.doe@acme.com"),
        ("ad_account", "ACME\\J.Doe", "acme\\j.doe"),
        ("username", "J.Doe", "j.doe"),
        ("mac", "00-1A-2B-3C-4D-5E", "00:1a:2b:3c:4d:5e"),
        ("mac", "001a.2b3c.4d5e", "00:1a:2b:3c:4d:5e"),
        ("org", "  ACME Corp ", "acme corp"),
        ("person", "John Doe", "john doe"),
        ("secret", "Pa55w0rd!", "Pa55w0rd!"),
        ("generic", "Project X", "Project X"),
        ("hash", "AAD3B435B51404EE", "aad3b435b51404ee"),
    ],
)
def test_normalize(etype: str, value: str, expected: str) -> None:
    assert normalize(etype, value) == expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("etype", "value"),
    [
        ("ipv4", "10.20.30.256"),
        ("ipv4", "fd12::1"),
        ("ipv6", "10.0.0.1"),
        ("domain", "-acme"),
        ("domain", "a..b"),
        ("hostname", "bad_host!.acme.local"),
        ("email", "no-at-sign"),
        ("ad_account", "noslash"),
        ("mac", "00:1a:2b"),
        ("secret", "   "),
    ],
)
def test_normalize_rejects_invalid(etype: str, value: str) -> None:
    with pytest.raises(ValueError, match="invalid"):
        normalize(etype, value)  # type: ignore[arg-type]


def test_normalize_error_does_not_echo_value(canaries: list[str]) -> None:
    with pytest.raises(ValueError, match="invalid") as info:
        normalize("ipv4", canaries[2])
    assert canaries[2] not in str(info.value)


@pytest.mark.parametrize(
    ("domain", "registrable"),
    [
        ("dc01.acme.local", "acme.local"),
        ("acme.local", "acme.local"),
        ("a.b.acme.co.uk", "acme.co.uk"),
        ("portal.acme.com.au", "acme.com.au"),
        ("x.acme.ch", "acme.ch"),
    ],
)
def test_registrable_domain(domain: str, registrable: str) -> None:
    assert registrable_domain(domain) == registrable


def test_case_insensitive_types() -> None:
    assert "hostname" in CASE_INSENSITIVE
    assert "secret" not in CASE_INSENSITIVE
    assert "generic" not in CASE_INSENSITIVE


@pytest.mark.parametrize(
    ("value", "shape"),
    [("dc01.acme.local", "lower"), ("DC01.ACME.LOCAL", "upper"), ("ACME\\j.doe", "mixed")],
)
def test_shape_of(value: str, shape: str) -> None:
    assert shape_of(value) == shape


def test_apply_shape() -> None:
    assert apply_shape("lower", "ORG03\\user0012") == "org03\\user0012"
    assert apply_shape("upper", "ORG03\\user0012") == "ORG03\\USER0012"
    assert apply_shape("mixed", "ORG03\\user0012") == "ORG03\\user0012"


def test_lower_preserving_length() -> None:
    text = "DC01 İstanbul ẞ"
    out = lower_preserving_length(text)
    assert len(out) == len(text)
    assert out.startswith("dc01 ")
