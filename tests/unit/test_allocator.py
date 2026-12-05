"""Pseudonym allocation: formats, structure, aliases, collisions (FR-V-05..08, T-01)."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from confidential_proxy.vault.store import VaultCollision, VaultFull
from tests.vault_helpers import new_vault


def pseudo(tmp_path: Path, etype: str, value: str) -> str:
    return new_vault(tmp_path).add(etype, value).pseudonym  # type: ignore[arg-type]


def test_ipv4_subnet_preserving_and_host_octet_kept(tmp_path: Path) -> None:  # D-09
    vault = new_vault(tmp_path)
    a = vault.add("ipv4", "10.20.30.5").pseudonym
    b = vault.add("ipv4", "10.20.30.77").pseudonym
    c = vault.add("ipv4", "10.20.31.5").pseudonym
    pool = ipaddress.IPv4Network("240.0.0.0/4")
    for p in (a, b, c):
        assert ipaddress.IPv4Address(p) in pool
    assert a.rsplit(".", 1)[0] == b.rsplit(".", 1)[0]
    assert a.rsplit(".", 1)[0] != c.rsplit(".", 1)[0]
    assert a.endswith(".5")
    assert b.endswith(".77")


def test_ipv4_without_host_octet(tmp_path: Path) -> None:
    vault = new_vault(tmp_path, ipv4_keep_host_octet=False)
    a = vault.add("ipv4", "10.20.30.5").pseudonym
    b = vault.add("ipv4", "10.20.30.6").pseudonym
    assert a.rsplit(".", 1)[0] == b.rsplit(".", 1)[0]
    assert a != b


def test_ipv4_cidr_consistent_with_hosts(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    host = vault.add("ipv4", "10.20.30.5").pseudonym
    net = vault.add("ipv4_cidr", "10.20.30.0/24").pseudonym
    assert ipaddress.IPv4Address(host) in ipaddress.IPv4Network(net)
    small = vault.add("ipv4_cidr", "10.20.30.128/25").pseudonym
    assert ipaddress.IPv4Network(small).subnet_of(ipaddress.IPv4Network(net))


def test_ipv4_supernet_is_valid_network(tmp_path: Path) -> None:  # D-33
    vault = new_vault(tmp_path)
    net = ipaddress.IPv4Network(vault.add("ipv4_cidr", "10.20.0.0/16").pseudonym)
    assert net.prefixlen == 16
    assert net.subnet_of(ipaddress.IPv4Network("240.0.0.0/4"))


def test_ipv6_prefix_preserving(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    a = ipaddress.IPv6Address(vault.add("ipv6", "fd12:3456::10").pseudonym)
    b = ipaddress.IPv6Address(vault.add("ipv6", "fd12:3456:0:1::20").pseudonym)
    c = ipaddress.IPv6Address(vault.add("ipv6", "fd99:1::1").pseudonym)
    doc = ipaddress.IPv6Network("2001:db8::/32")
    assert a in doc and b in doc and c in doc
    assert int(a) >> 80 == int(b) >> 80
    assert int(a) >> 80 != int(c) >> 80
    assert int(a) & 0xFFFF == 0x10


def test_domain_and_hostname_hierarchy(tmp_path: Path) -> None:  # FR-V-06
    vault = new_vault(tmp_path)
    dom = vault.add("domain", "example-canary.lan").pseudonym
    h1 = vault.add("hostname", "dc01.example-canary.lan").pseudonym
    h2 = vault.add("hostname", "web.corp.example-canary.lan").pseudonym
    h3 = vault.add("hostname", "db.corp.example-canary.lan").pseudonym
    assert dom.endswith(".invalid")
    assert dom.startswith("org")
    assert h1.endswith("." + dom)
    assert h2.endswith("." + dom) and h3.endswith("." + dom)
    assert h2.split(".", 1)[1] == h3.split(".", 1)[1]  # same pseudo parent
    corp = vault.lookup("hostname", "corp.example-canary.lan")
    assert corp is not None and corp.pseudonym == h2.split(".", 1)[1]


def test_domain_suffix_configurable(tmp_path: Path) -> None:
    vault = new_vault(tmp_path, domain_suffix="test")
    assert vault.add("domain", "example-canary.lan").pseudonym.endswith(".test")


def test_aliases_short_hostname_and_netbios(tmp_path: Path) -> None:  # FR-V-08, D-18
    vault = new_vault(tmp_path)
    full = vault.add("hostname", "dc01.example-canary.lan").pseudonym
    short = vault.lookup("hostname", "dc01")
    netbios = vault.lookup("domain", "EXAMPLE-CANARY")
    assert short is not None and short.pseudonym == full.split(".")[0]
    assert netbios is not None and netbios.pseudonym == full.split(".")[1].upper()
    assert netbios.real.reveal() == "EXAMPLE-CANARY"


def test_aliases_can_be_disabled(tmp_path: Path) -> None:
    vault = new_vault(tmp_path, alias_short_hostnames=False)
    vault.add("hostname", "dc01.example-canary.lan")
    assert vault.lookup("hostname", "dc01") is None


def test_short_alias_first_wins_and_generic_labels_skipped(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    a = vault.add("hostname", "dc01.alpha-canary.lan")
    vault.add("hostname", "dc01.beta-canary.lan")
    short = vault.lookup("hostname", "dc01")
    assert short is not None and short.pseudonym == a.pseudonym.split(".")[0]
    vault.add("hostname", "www.alpha-canary.lan")
    assert vault.lookup("hostname", "www") is None


def test_users_share_pseudonym_across_forms(tmp_path: Path) -> None:  # FR-V-06
    vault = new_vault(tmp_path)
    vault.add("domain", "example-canary.lan")
    email = vault.add("email", "J.Doe@example-canary.lan").pseudonym
    ad = vault.add("ad_account", "EXAMPLE-CANARY\\j.doe").pseudonym
    user = vault.lookup("username", "j.doe")
    assert user is not None
    assert email == f"{user.pseudonym}@{vault.lookup('domain', 'example-canary.lan').pseudonym}"  # type: ignore[union-attr]
    assert ad.split("\\")[1] == user.pseudonym
    assert ad.split("\\")[0] == vault.lookup("domain", "example-canary").pseudonym  # type: ignore[union-attr]


def test_well_known_account_names_not_bare_matchable(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    vault.add("ad_account", "EXAMPLE-CANARY\\Administrator")
    admin = vault.lookup("username", "administrator")
    assert admin is not None and admin.matchable is False


@pytest.mark.parametrize(
    ("etype", "value", "prefix"),
    [
        ("username", "k.vandersloot", "user"),
        ("org", "Example Canary AG", "ORG-"),
        ("person", "Ilsabeth Example", "PERSON-"),
        ("secret", "Wint3r!Canary", "SECRET-"),
        ("hash", "aad3b435b51404eeaad3b435b51404ee", "HASH-"),
        ("blob", "QUJDREVGRw==", "BLOB-"),
        ("generic", "Project Bluefin", "CP-"),
    ],
)
def test_counter_formats(tmp_path: Path, etype: str, value: str, prefix: str) -> None:
    assert pseudo(tmp_path, etype, value).startswith(prefix)


def test_mac_locally_administered(tmp_path: Path) -> None:
    p = pseudo(tmp_path, "mac", "5E-44-9C-A1-07-3B")
    assert p.startswith("02:00:00:")
    assert len(p.split(":")) == 6


def test_url_registers_its_host(tmp_path: Path) -> None:  # D-33
    vault = new_vault(tmp_path)
    entry = vault.add("url", "https://Portal.example-canary.lan/x?y=1")
    assert entry.type == "hostname"
    assert vault.lookup("hostname", "portal.example-canary.lan") is not None


def test_real_equal_to_issued_pseudonym_is_blocked(tmp_path: Path) -> None:  # FR-V-07
    vault = new_vault(tmp_path)
    issued = vault.add("username", "k.vandersloot").pseudonym
    with pytest.raises(VaultCollision):
        vault.add("username", issued.upper())


def test_real_inside_pseudonym_pools_is_blocked(tmp_path: Path) -> None:  # FR-V-07
    vault = new_vault(tmp_path)
    with pytest.raises(VaultCollision):
        vault.add("ipv4", "240.0.1.9")
    with pytest.raises(VaultCollision):
        vault.add("ipv6", "2001:db8:5::1")


def test_allocator_skips_counter_values_that_are_real(tmp_path: Path) -> None:  # FR-V-07
    vault = new_vault(tmp_path)
    vault.add("username", "user0001")  # real value that looks like a pseudonym
    issued = vault.lookup("username", "user0001")
    assert issued is not None and issued.pseudonym != "user0001"
    other = vault.add("username", "k.vandersloot")
    assert other.pseudonym not in ("user0001",)


def test_case_insensitive_lookup_and_display(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    vault.add("ad_account", "EXAMPLE-CANARY\\J.Doe")
    found = vault.lookup("ad_account", "example-canary\\j.doe")
    assert found is not None
    assert found.real.reveal() == "EXAMPLE-CANARY\\J.Doe"


def test_ipv4_pool_exhaustion(tmp_path: Path) -> None:
    vault = new_vault(tmp_path, ipv4_pool="240.0.0.0/16")  # host half: 127 usable /24s
    for i in range(127):
        vault.add("ipv4", f"10.0.{i}.1")
    with pytest.raises(VaultFull):
        vault.add("ipv4", "10.1.0.1")


def test_ipv4_subnet_exhaustion_without_host_octet(tmp_path: Path) -> None:
    vault = new_vault(tmp_path, ipv4_keep_host_octet=False)
    for i in range(1, 255):
        vault.add("ipv4", f"10.0.0.{i}")
    with pytest.raises(VaultFull):
        vault.add("ipv4", "10.0.0.255")


def test_ipv4_supernets(tmp_path: Path) -> None:  # D-33
    vault = new_vault(tmp_path, ipv4_pool="240.0.0.0/16")  # network half: one /17
    with pytest.raises(VaultCollision):
        vault.add("ipv4_cidr", "240.0.0.0/8")
    a = ipaddress.IPv4Network(vault.add("ipv4_cidr", "10.20.0.0/18").pseudonym)
    b = ipaddress.IPv4Network(vault.add("ipv4_cidr", "10.30.0.0/18").pseudonym)
    assert not a.overlaps(b)
    with pytest.raises(VaultFull):
        vault.add("ipv4_cidr", "10.40.0.0/17")


def test_single_label_names(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    host = vault.add("hostname", "fileserver7").pseudonym
    netbios = vault.add("domain", "zeta-canary").pseudonym
    assert host.startswith("h") and "." not in host
    assert netbios.startswith("ORG") and netbios == netbios.upper()


def test_url_with_ip_and_invalid_url(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    assert vault.add("url", "http://10.77.12.8:8080/x").type == "ipv4"
    assert vault.add("url", "http://[fd00:abcd:1::8]/x").type == "ipv6"
    with pytest.raises(ValueError, match="invalid"):
        vault.add("url", "not a url")


def test_ad_account_with_fqdn_domain(tmp_path: Path) -> None:
    vault = new_vault(tmp_path)
    ad = vault.add("ad_account", "example-canary.lan\\k.user").pseudonym
    dom = vault.lookup("domain", "example-canary.lan")
    assert dom is not None
    assert ad.split("\\")[0] == dom.pseudonym.split(".")[0].upper()
