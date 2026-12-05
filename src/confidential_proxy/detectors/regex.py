"""Built-in and user regex detectors (FR-D-03, FR-D-04, D-37..D-40).

Each pattern yields spans of one entity type. Candidates are validated by the
type's normalizer, dropped if allowlisted (FR-S-10) or inside a pseudonym
namespace (D-41), and returned unmerged; overlap resolution is FR-S-08.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator, Sequence
from functools import cache
from importlib import resources

from confidential_proxy.config import EntityType, RegexPatternConfig
from confidential_proxy.detectors.allowlist import Allowlist
from confidential_proxy.sanitize.spans import Span
from confidential_proxy.vault.allocator import WELL_KNOWN_ACCOUNTS
from confidential_proxy.vault.normalize import normalize, registrable_domain

NAME = "regex"
CONFIDENCE = 0.9

# --- names (D-37) --------------------------------------------------------------------------

CODE_LIKE_CC = frozenset(
    [
        "py",
        "md",
        "sh",
        "rs",
        "pl",
        "pm",
        "so",
        "ml",
        "mk",
        "id",
        "to",
        "is",
        "do",
        "me",
        "in",
        "cc",
        "mo",
        "pt",
        "tf",
        "gs",
        "mm",
        "ps",
        "sc",
        "as",
        "am",
    ]
)
GENERIC_GTLDS = frozenset(
    [
        "com",
        "net",
        "org",
        "edu",
        "gov",
        "mil",
        "int",
        "biz",
        "xyz",
        "online",
        "cloud",
        "tech",
        "store",
        "shop",
    ]
)
INTERNAL_SUFFIXES = frozenset(
    ["local", "lan", "corp", "internal", "intranet", "home", "ad", "priv", "private", "localdomain"]
)
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


@cache
def _country_tlds() -> frozenset[str]:
    text = (
        resources.files("confidential_proxy.detectors")
        .joinpath("data/tlds-alpha-by-domain.txt")
        .read_text(encoding="ascii")
    )
    return frozenset(
        line.strip().lower()
        for line in text.splitlines()
        if line and not line.startswith("#") and len(line.strip()) == 2
    )


def generic_tld(tld: str) -> bool:
    return tld in GENERIC_GTLDS or (tld in _country_tlds() and tld not in CODE_LIKE_CC)


_NAME_RE = re.compile(
    r"(?<![\w.-])((?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})"
    r"(?![\w-]|\.[A-Za-z0-9])\.?"
)
_EMAIL_RE = re.compile(
    r"(?<![\w.+%-])([A-Za-z0-9._%+-]{1,64})@"
    r"((?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})(?![\w-]|\.[A-Za-z0-9])"
)
_AD_RE = re.compile(
    r"(?<![\w\\/:.$%-])([A-Za-z0-9][A-Za-z0-9.-]{0,62})\\([A-Za-z0-9._$-]{2,64})(?![\w\\$-])"
)
AD_DOMAIN_STOPLIST = frozenset(
    [
        "builtin",
        "authority",
        "service",
        "workgroup",
        "apppool",
        "manager",
        "host",
        "local",
        "hklm",
        "hkcu",
        "hkcr",
        "hku",
        "hkey_local_machine",
        "hkey_current_user",
        "windows",
        "system32",
        "program",
        "users",
    ]
)
_NETBIOS = re.compile(r"^[A-Z0-9][A-Z0-9-]{1,14}$")

# --- addresses (D-39) ----------------------------------------------------------------------

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_RE = re.compile(rf"(?<![\w.])({_OCTET}(?:\.{_OCTET}){{3}})(/(?:3[0-2]|[12]?\d))?(?!\.?\d|\w)")
_IPV6_RE = re.compile(
    r"(?<![\w:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?:%[\w.]+)?(?![\w:.])"
)
_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f:-])((?:[0-9A-Fa-f]{2}([:-]))(?:[0-9A-Fa-f]{2}\2){4}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:-])"
    r"|(?<![\w.])([0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})(?![\w.])"
)
IPV6_POOL = ipaddress.IPv6Network("2001:db8::/32")
# Counter-style pseudonym templates (section 6.3.1); never findings even if not issued.
_PSEUDONYM_TOKEN = re.compile(
    r"(?i)(?:secret|hash|blob|person|cp|org)-\d{2,}|user\d{4,}|h\d{4,}|org\d{2,}"
)
DEFAULT_IPV4_POOL = ipaddress.IPv4Network("240.0.0.0/4")

# --- secrets (FR-D-03, D-40) ---------------------------------------------------------------

_KEYWORDS = (
    r"(?:password|passwd|pass|pwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?key|"
    r"secret[_-]?key|aws[_-]?secret[_-]?access[_-]?key|auth[_-]?token|access[_-]?token|"
    r"refresh[_-]?token|token|private[_-]?key|account[_-]?key|shared[_-]?access[_-]?key|psk)"
)
_ASSIGN_RE = re.compile(
    rf"(?i)(?<![\w-])[\"']?(?:[\w-]*[_-])?(?P<kw>{_KEYWORDS})[\"']?(?P<sp>\s*)(?P<op>[:=])[ \t]*"
    r"(?:(?P<q>[\"'])(?P<qv>[^\"'\n]{3,200})(?P=q)|(?P<uv>[^\s\"'<>;,{}()\[\]]{3,200}))"
)
_PLACEHOLDER = re.compile(
    r"(?i)^(?:\*+|x{3,}|\.{3}|<[^>]*>|\$\{?[\w.]+\}?|%\(?\w*\)?[sd]?|\{\{.*\}\}|\{[\w.]*\}|"
    r"null|none|nil|true|false|undefined|redacted|hidden|masked|str|string|int|bytes|bool|any|"
    r"optional\[.*|secretstr|required|env|getenv|input)$"
)
_IDENT = re.compile(r"^[A-Za-z_][\w.]*$")
_LONG_FLAG_RE = re.compile(
    r"(?<!\S)--(?:password|passwd|pass|pwd)(?:=|\s+)(?:([\"'])(?P<qv>[^\"'\n]+)\1|(?P<uv>[^\s\"']+))"
)
_AESKEY_RE = re.compile(r"(?<!\S)-aesKey\s+([0-9A-Fa-f]{32,64})\b")
_TOKEN_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),  # JWT
    re.compile(
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]+?"
        r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    ),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),  # AWS access key id
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),  # GCP API key
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),  # GitHub
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),  # Slack
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),  # Anthropic
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b"),  # OpenAI-style
)
# netexec/crackmapexec success lines: "[+] DOMAIN\user:Password (Pwn3d!)" or ":<NT hash>".
_NXC_CRED_RE = re.compile(r"\[\+\]\s+[^\s\\]+\\[^\s:\\]+:(?P<v>[^\s]+)")
_HEX32 = re.compile(r"^[0-9A-Fa-f]{32}$")
_URL_CRED_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://(?P<u>[^:/@\s]+):(?P<p>[^@/\s]+)@")

_TOOLS = (
    r"nxc|netexec|crackmapexec|cme|evil-winrm|smbclient(?:\.py)?|rpcclient|xfreerdp3?|sqlcmd|"
    r"mysql|ldapsearch|hydra|certipy(?:-ad)?|bloodhound-python|kerbrute|impacket-[\w-]+|"
    r"(?:secretsdump|psexec|wmiexec|smbexec|atexec|dcomexec|GetUserSPNs|GetNPUsers|getTGT|getST|"
    r"lookupsid|samrdump|mssqlclient|addcomputer|rbcd|dacledit|owneredit|findDelegation|"
    r"ticketer)(?:\.py)?"
)
_TOOL_LINE_RE = re.compile(rf"(?:^|[\s;|&(`/])(?:{_TOOLS})(?=\s)")
_VAL = r"(?:([\"'])(?P<qv>.+?)\1|(?P<uv>[^\s\"']+))"
_TOOL_SECRET_RES = (
    re.compile(rf"(?<!\S)-[pPw]\s+{_VAL}"),
    re.compile(r"(?<!\S)-p(?P<uv>[^\s\"'-][^\s\"']*)"),  # mysql -pSECRET
    re.compile(rf"(?<!\S)/p:{_VAL}"),
)
_TOOL_USER_RES = (
    re.compile(rf"(?<!\S)-u\s+{_VAL}"),
    re.compile(rf"(?<!\S)/u:{_VAL}"),
)
_TOOL_HASH_RE = re.compile(r"(?<!\S)(?:-H|/pth:)\s*(?:([0-9A-Fa-f]{32}):)?([0-9A-Fa-f]{32})\b")
_SMB_U_RE = re.compile(r"(?<!\S)-U\s+[\"']?(?:[\w.-]+[/\\])?(?P<u>[^\s%\"'/\\]+)%(?P<p>[^\s\"']+)")
_IMPACKET_TARGET_RE = re.compile(
    r"(?<![\w/@])(?P<dom>[\w.-]+)/(?P<user>[\w.$-]+):(?P<pw>[^@\s]+)@(?P<host>[\w.-]+)"
)

# --- hashes (D-38) -------------------------------------------------------------------------

_SECRETSDUMP_RE = re.compile(
    r"(?m)^(?P<user>[^\s:]{1,256}):(?P<rid>\d+):(?P<lm>[0-9A-Fa-f]{32}):(?P<nt>[0-9A-Fa-f]{32}):::"
)
_NETNTLMV2_RE = re.compile(
    r"(?<![\w$-])[^\s:]{1,64}::[^\s:]{0,64}:[0-9A-Fa-f]{16}:[0-9A-Fa-f]{32}:[0-9A-Fa-f]{32,}"
)
_NETNTLMV1_RE = re.compile(
    r"(?<![\w$-])[^\s:]{1,64}::[^\s:]{0,64}:[0-9A-Fa-f]{48}:[0-9A-Fa-f]{48}:[0-9A-Fa-f]{16}"
)
_KRB_RE = re.compile(r"\$krb5(?:tgs|asrep|pa)\$\S+|\$DCC2\$\d+#[^#\s]+#[0-9A-Fa-f]{32}")
_HASH_KW_RE = re.compile(
    r"(?i)(?:\bntlm\b|\bnt ?hash\b|\blm ?hash\b|(?<!\S)-hashes\b|\bhash(?:es)?\b)\s*[:=]?\s*"
    r"(?:([0-9A-F]{32})?:)?([0-9A-F]{32})\b"
)


class RegexDetector:
    name = NAME

    def __init__(
        self,
        allowlist: Allowlist,
        *,
        known_domains: frozenset[str],
        extra_patterns: Sequence[RegexPatternConfig] = (),
        domain_suffix: str = "invalid",
        ipv4_pool: ipaddress.IPv4Network = DEFAULT_IPV4_POOL,
    ) -> None:
        self._allow = allowlist
        self._known = known_domains
        self._extra = [(re.compile(p.pattern), p.type) for p in extra_patterns]
        self._suffix = domain_suffix.lower()
        self._pool = ipv4_pool

    async def detect(self, text: str, ctx: object = None) -> list[Span]:
        return self.detect_sync(text)

    def detect_sync(self, text: str) -> list[Span]:
        out: list[Span] = []
        for start, end, etype in self._candidates(text):
            if start >= end:
                continue
            value = text[start:end]
            if not self._valid(etype, value):
                continue
            out.append(Span(start, end, etype, CONFIDENCE, NAME))
        return out

    # --- filtering -----------------------------------------------------------------------

    def _valid(self, etype: EntityType, value: str) -> bool:
        try:
            normalized = normalize(etype, value)
        except ValueError:
            return False
        if self._allow.allowed(etype, value) or self._in_namespace(etype, normalized):
            return False
        return not (etype == "username" and normalized in WELL_KNOWN_ACCOUNTS)

    def _in_namespace(self, etype: str, normalized: str) -> bool:
        """D-41: text that looks like an issued pseudonym is never a finding."""
        if etype in ("domain", "hostname", "email", "upn"):
            return normalized.endswith("." + self._suffix) or normalized == self._suffix
        if etype in ("ipv4", "ipv4_cidr"):
            net = ipaddress.IPv4Interface(normalized).network
            return net.overlaps(self._pool)
        if etype == "ipv6":
            return ipaddress.IPv6Address(normalized) in IPV6_POOL
        if etype == "mac":
            return normalized.startswith("02:00:00:")
        return bool(_PSEUDONYM_TOKEN.fullmatch(normalized))

    def _name_ok(self, name: str) -> bool:
        labels = name.split(".")
        tld = labels[-1]
        if all(lbl.isdigit() for lbl in labels[:-1]):
            return False
        return (
            registrable_domain(name) in self._known
            or name in self._known
            or tld in INTERNAL_SUFFIXES
            or name.endswith(".home.arpa")
            or generic_tld(tld)
        )

    # --- candidates ----------------------------------------------------------------------

    def _candidates(self, text: str) -> Iterator[tuple[int, int, EntityType]]:
        yield from self._names(text)
        yield from self._emails(text)
        yield from self._ad_accounts(text)
        for m in _IPV4_RE.finditer(text):
            yield m.start(), m.end(), "ipv4_cidr" if m.group(2) else "ipv4"
        for m in _IPV6_RE.finditer(text):
            if m.group(1).count(":") >= 2:
                yield m.start(1), m.end(1), "ipv6"
        for m in _MAC_RE.finditer(text):
            g = 1 if m.group(1) else 3
            yield m.start(g), m.end(g), "mac"
        yield from self._secrets(text)
        yield from self._hashes(text)
        yield from self._tool_lines(text)
        for rx, etype in self._extra:
            for m in rx.finditer(text):
                yield m.start(), m.end(), etype

    def _names(self, text: str) -> Iterator[tuple[int, int, EntityType]]:
        for m in _NAME_RE.finditer(text):
            if text[m.end(1) : m.end(1) + 1] in ("(", "["):
                continue  # method call or indexing: code, not a host
            candidate = m.group(1)
            labels = candidate.split(".")
            keep: list[str] = []
            for label in reversed(labels):
                if not _LABEL.fullmatch(label.lower()):
                    break
                keep.append(label)
            if len(keep) < 2:
                continue
            suffix = ".".join(reversed(keep))
            name = suffix.lower()
            if not self._name_ok(name):
                continue
            start = m.end(1) - len(suffix)
            etype: EntityType = "domain" if registrable_domain(name) == name else "hostname"
            yield start, m.end(1), etype

    def _emails(self, text: str) -> Iterator[tuple[int, int, EntityType]]:
        for m in _EMAIL_RE.finditer(text):
            if self._name_ok(m.group(2).lower()):
                yield m.start(), m.end(), "email"

    def _ad_accounts(self, text: str) -> Iterator[tuple[int, int, EntityType]]:
        for m in _AD_RE.finditer(text):
            dom, _user = m.group(1), m.group(2)
            low = dom.lower()
            if low in AD_DOMAIN_STOPLIST:
                continue
            if "." in dom:
                ok = self._name_ok(low)
            else:
                ok = low in self._known or bool(_NETBIOS.fullmatch(dom))
            if ok:
                yield m.start(), m.end(), "ad_account"

    def _secrets(self, text: str) -> Iterator[tuple[int, int, EntityType]]:
        for m in _ASSIGN_RE.finditer(text):
            group = "qv" if m.group("qv") is not None else "uv"
            value = m.group(group)
            if _PLACEHOLDER.match(value):
                continue
            if (
                group == "uv"
                and _IDENT.match(value)
                and (m.group("sp") or value.lower() == m.group("kw").lower())
            ):
                continue  # code: `password = args.password`, `password=password`
            yield m.start(group), m.end(group), "secret"
        for m in _LONG_FLAG_RE.finditer(text):
            g = "qv" if m.group("qv") is not None else "uv"
            yield m.start(g), m.end(g), "secret"
        for m in _AESKEY_RE.finditer(text):
            yield m.start(1), m.end(1), "secret"
        for rx in _TOKEN_RES:
            for m in rx.finditer(text):
                yield m.start(), m.end(), "secret"
        for m in _NXC_CRED_RE.finditer(text):
            value = m.group("v")
            yield m.start("v"), m.end("v"), "hash" if _HEX32.match(value) else "secret"
        for m in _URL_CRED_RE.finditer(text):
            yield m.start("u"), m.end("u"), "username"
            yield m.start("p"), m.end("p"), "secret"

    def _hashes(self, text: str) -> Iterator[tuple[int, int, EntityType]]:
        for m in _SECRETSDUMP_RE.finditer(text):
            user = m.group("user")
            yield m.start("user"), m.end("user"), "ad_account" if "\\" in user else "username"
            yield m.start("lm"), m.end("lm"), "hash"
            yield m.start("nt"), m.end("nt"), "hash"
        for rx in (_NETNTLMV2_RE, _NETNTLMV1_RE, _KRB_RE):
            for m in rx.finditer(text):
                yield m.start(), m.end(), "hash"
        for m in _HASH_KW_RE.finditer(text):
            for g in (1, 2):
                if m.group(g):
                    yield m.start(g), m.end(g), "hash"

    def _tool_lines(self, text: str) -> Iterator[tuple[int, int, EntityType]]:
        offset = 0
        for line in text.splitlines(keepends=True):
            if _TOOL_LINE_RE.search(line):
                for rx in _TOOL_SECRET_RES:
                    for m in rx.finditer(line):
                        g = "qv" if m.groupdict().get("qv") is not None else "uv"
                        yield offset + m.start(g), offset + m.end(g), "secret"
                for rx in _TOOL_USER_RES:
                    for m in rx.finditer(line):
                        g = "qv" if m.group("qv") is not None else "uv"
                        yield offset + m.start(g), offset + m.end(g), "username"
                for m in _TOOL_HASH_RE.finditer(line):
                    for idx in (1, 2):
                        if m.group(idx):
                            yield offset + m.start(idx), offset + m.end(idx), "hash"
                for m in _SMB_U_RE.finditer(line):
                    yield offset + m.start("u"), offset + m.end("u"), "username"
                    yield offset + m.start("p"), offset + m.end("p"), "secret"
                for m in _IMPACKET_TARGET_RE.finditer(line):
                    yield offset + m.start("user"), offset + m.end("user"), "username"
                    yield offset + m.start("pw"), offset + m.end("pw"), "secret"
            offset += len(line)
