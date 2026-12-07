"""Canonical forms per type (FR-V-04) and case shapes (D-27).

Errors never include the offending value (FR-A-02).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Literal

from confidential_proxy.config import EntityType

CASE_INSENSITIVE: frozenset[str] = frozenset(
    {
        "ipv6",
        "domain",
        "hostname",
        "url",
        "email",
        "upn",
        "ad_account",
        "username",
        "org",
        "person",
        "location",
        "mac",
        "hash",
    }
)

# Names that are also ordinary words (English, German). When a detector finds one, only its
# capitalised spellings are replaced, or "will" and "beat" would vanish from every text (D-49).
AMBIGUOUS_NAMES: frozenset[str] = frozenset(
    """
    ace amber angel april art ash august autumn bill bob buck bush carol chance chase chip
    christian cliff crystal dawn dean dick dot drew earnest eve faith frank gene ginger glen
    grace grant guy harmony hazel heath holly hope hunter iris ivy jack jade jasmine jay jean
    jimmy joy june king lance lane lee lily mark marsh mason max may melody miles misty nick
    olive page paige pat patience paris pearl peg penny pierce poppy price prince ray reed rich
    rob robin rock rod rose ruby rusty sandy scarlet sky stone sue summer teddy terry tom tony
    trinity victor violet wade ward warren west will willow winter wolf wood woods young
    alt arm bach bauer beat berg blank bock braun ernst esel fink fuchs gross groß hahn hart
    heide herr hirsch horn huber jung kaiser kern klein koch könig krug kurz lang lange laut licht
    maler marder mut neu nagel ost reich reif richter ritter rot roth sauer schmied schneider
    schnell schwarz sommer stark stein stern sturm süß vogel voll wagner weber weiss weiß wild
    winkler zimmermann
    """.split()  # noqa: SIM905 - readable word list
)

# Multi-label public suffixes. Small built-in set (D-33); everything else is
# treated as a single-label suffix.
MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "org.nz", "govt.nz",
        "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
        "co.za", "org.za", "gov.za",
        "com.br", "net.br", "org.br", "gov.br",
        "com.cn", "net.cn", "org.cn", "gov.cn",
        "com.mx", "com.ar", "com.tr", "com.sg", "com.hk", "com.tw",
        "co.in", "net.in", "org.in", "gov.in",
        "co.kr", "or.kr", "co.il", "org.il", "ac.il",
        "gv.at", "or.at", "co.at",
    }
)  # fmt: skip

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_MAC_HEX = re.compile(r"^[0-9a-f]{12}$")

Shape = Literal["lower", "upper", "mixed"]


def _invalid(etype: str) -> ValueError:
    return ValueError(f"invalid {etype} value")


def lower_preserving_length(text: str) -> str:
    """Lowercase char by char, keeping chars whose lowercase form changes length."""
    if text.isascii():
        return text.lower()
    out = []
    for ch in text:
        low = ch.lower()
        out.append(low if len(low) == 1 else ch)
    return "".join(out)


def shape_of(value: str) -> Shape:
    if value == value.lower():
        return "lower"
    if value == value.upper():
        return "upper"
    return "mixed"


def apply_shape(shape: Shape, pseudonym: str) -> str:
    if shape == "lower":
        return pseudonym.lower()
    if shape == "upper":
        return pseudonym.upper()
    return pseudonym


def _hostname(value: str, etype: str, min_labels: int) -> str:
    v = value.strip().lower().rstrip(".")
    labels = v.split(".")
    if len(labels) < min_labels or not all(_LABEL.fullmatch(lbl) for lbl in labels):
        raise _invalid(etype)
    return v


def registrable_domain(domain: str) -> str:
    """The registrable part: one label below the public suffix (D-10, D-33)."""
    labels = domain.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def normalize(etype: EntityType, value: str) -> str:
    v = value.strip()
    if not v:
        raise _invalid(etype)
    try:
        if etype == "ipv4":
            return str(ipaddress.IPv4Address(v))
        if etype == "ipv4_cidr":
            iface = ipaddress.IPv4Interface(v)
            return str(iface) if "/" in v else str(iface.network)
        if etype == "ipv6":
            return str(ipaddress.IPv6Address(v))
    except ValueError:
        raise _invalid(etype) from None
    if etype in ("domain", "hostname"):
        return _hostname(v, etype, min_labels=1)  # one label: short host / NetBIOS name
    if etype == "url":
        return v  # decomposed at registration (D-33)
    if etype in ("email", "upn"):
        local, sep, dom = v.rpartition("@")
        if not sep or not local or any(c.isspace() for c in local):
            raise _invalid(etype)
        return local.lower() + "@" + _hostname(dom, etype, min_labels=2)
    if etype == "ad_account":
        dom, sep, user = v.partition("\\")
        if not sep or not dom or not user or "\\" in user:
            raise _invalid(etype)
        return v.lower()
    if etype == "mac":
        hexstr = re.sub(r"[:\-.]", "", v.lower())
        if not _MAC_HEX.fullmatch(hexstr):
            raise _invalid(etype)
        return ":".join(hexstr[i : i + 2] for i in range(0, 12, 2))
    if etype in CASE_INSENSITIVE:
        return v.lower()
    return v
