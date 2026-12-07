"""Pseudonym allocation per type (FR-V-05..FR-V-08, section 6.3.1, D-09, D-10, D-33).

Structure is preserved where the spec asks for it:
- IPv4: each real /24 maps to one pool /24; the host octet is kept (D-09).
- IPv6: each real /48 maps to one ``2001:db8:N::/48``; the lower 80 bits are kept.
- Domains/hostnames: label by label; children of the same real parent get
  children of the same pseudo parent.
- Users: ``DOMAIN\\user``, ``user@domain`` and ``user`` share one user pseudonym.

Counter-based pseudonyms skip any value that is itself a stored real value
(FR-V-07). Real values inside a pseudonym pool are refused.
"""

from __future__ import annotations

import ipaddress

from confidential_proxy.config import EntityType, PseudonymsConfig
from confidential_proxy.vault.normalize import normalize, registrable_domain
from confidential_proxy.vault.store import Entry, VaultCollision, VaultFull, VaultTxn

IPV6_POOL = ipaddress.IPv6Network("2001:db8::/32")

# Accounts that exist everywhere: replacing every bare occurrence would mangle
# ordinary prose ("admin panel"), so they are only replaced inside composite forms.
WELL_KNOWN_ACCOUNTS = frozenset(
    {
        "administrator", "admin", "root", "guest", "krbtgt", "system", "user", "test",
        "default", "defaultaccount", "wdagutilityaccount", "nobody", "daemon", "www-data",
        "postgres", "mysql", "oracle", "sa", "backup", "service", "support",
    }
)  # fmt: skip

# Host labels too generic to become bare aliases (they still map inside FQDNs).
GENERIC_LABELS = frozenset(
    {
        "www", "mail", "smtp", "imap", "pop", "pop3", "ftp", "sftp", "ns", "ns1", "ns2",
        "ns3", "dns", "vpn", "api", "app", "apps", "dev", "test", "prod", "stage",
        "staging", "qa", "uat", "portal", "web", "intranet", "extranet", "remote", "owa",
        "autodiscover", "localhost", "gw", "gateway", "router", "fw", "proxy", "cdn",
        "static", "assets", "img", "files", "docs", "wiki", "git", "login", "auth", "sso",
        "admin", "corp", "internal", "local", "lan", "ad", "dc", "srv", "server", "host",
        "build", "ci", "backup", "backups", "db", "sql", "share", "shares", "print", "printer",
        "monitor", "monitoring", "log", "logs", "nas", "storage", "data", "file", "fs", "mx",
        "time", "ntp", "ldap", "kdc", "pki", "ca", "crl", "ocsp", "jump", "bastion", "repo",
    }
)  # fmt: skip

MIN_ALIAS_LEN = 3

_FORMATS: dict[str, tuple[str, str]] = {
    "username": ("user", "user{:04d}"),
    "org": ("orgname", "ORG-{:02d}"),
    "person": ("person", "PERSON-{:04d}"),
    "location": ("location", "LOC-{:04d}"),
    "secret": ("secret", "SECRET-{:04d}"),
    "hash": ("hash", "HASH-{:04d}"),
    "blob": ("blob", "BLOB-{:04d}"),
    "generic": ("generic", "CP-{:04d}"),
}


class Allocator:
    def __init__(self, txn: VaultTxn, cfg: PseudonymsConfig) -> None:
        self.txn = txn
        self.cfg = cfg
        hosts, nets = cfg.ipv4_pool.subnets(prefixlen_diff=1)
        self.v4_hosts = hosts
        self.v4_nets = nets

    def register(
        self,
        etype: EntityType,
        value: str,
        *,
        source: str,
        confidence: float = 1.0,
        request_id: str | None = None,
    ) -> Entry:
        self.source = source
        self.confidence = confidence
        self.request_id = request_id
        normalized = normalize(etype, value)
        self.current = normalized
        existing = self.txn.lookup_normalized(normalized)
        if existing is not None:
            return existing
        if etype == "url":
            return self._url(value)
        if etype in ("domain", "hostname"):
            return self._name(normalized, etype)
        if etype in ("email", "upn"):
            return self._email(etype, value.strip(), normalized)
        if etype == "ad_account":
            return self._ad_account(value.strip(), normalized)
        if etype == "username":
            return self._username(value.strip(), normalized, explicit=True)
        if etype == "ipv4":
            return self._insert(etype, normalized, normalized, self._ipv4(normalized))
        if etype == "ipv4_cidr":
            return self._insert(etype, normalized, normalized, self._ipv4_cidr(normalized))
        if etype == "ipv6":
            return self._insert(etype, normalized, normalized, self._ipv6(normalized))
        if etype == "mac":
            n = self.txn.next_counter("mac")
            if n >= 2**24:
                raise VaultFull("mac pool exhausted")
            raw = f"{0x020000000000 + n:012x}"
            pseudo = ":".join(raw[i : i + 2] for i in range(0, 12, 2))
            return self._insert(etype, normalized, normalized, pseudo)
        counter, fmt = _FORMATS[etype]
        return self._insert(etype, value.strip(), normalized, self._counter(counter, fmt))

    # --- helpers -------------------------------------------------------------------------

    def _insert(
        self,
        etype: EntityType,
        display: str,
        normalized: str,
        pseudonym: str,
        *,
        matchable: bool = True,
        parent_id: int | None = None,
    ) -> Entry:
        return self.txn.insert(
            etype, display, normalized, pseudonym, source=self.source, matchable=matchable,
            parent_id=parent_id, confidence=self.confidence, request_id=self.request_id,
        )  # fmt: skip

    def _counter(self, counter: str, fmt: str) -> str:
        while True:
            candidate = fmt.format(self.txn.next_counter(counter))
            if candidate.lower() == self.current.lower():
                continue  # FR-V-07: never issue the value being registered
            if not self.txn.is_real(candidate) and not self.txn.pseudonym_taken(candidate):
                return candidate

    # --- IP addresses --------------------------------------------------------------------

    def _v4_subnet_base(self, addr: ipaddress.IPv4Address) -> int:
        key = "v4net:" + addr.packed[:3].hex()
        stored = self.txn.map_get("v4net", key)
        if stored is None:
            idx = self.txn.next_counter("v4net")
            if (idx + 1) * 256 > self.v4_hosts.num_addresses:
                raise VaultFull("ipv4 pool exhausted")
            stored = str(int(self.v4_hosts.network_address) + idx * 256)
            self.txn.map_set("v4net", key, stored)
        return int(stored)

    def _ipv4(self, normalized: str) -> str:
        addr = ipaddress.IPv4Address(normalized)
        if addr in self.cfg.ipv4_pool:
            raise VaultCollision("real ipv4 inside the pseudonym pool")
        base = self._v4_subnet_base(addr)
        if self.cfg.ipv4_keep_host_octet:
            host = int(addr) & 0xFF
        else:
            host = self.txn.next_counter(f"v4host:{base}")
            if host > 254:
                raise VaultFull("ipv4 subnet exhausted")
        return str(ipaddress.IPv4Address(base + host))

    def _ipv4_cidr(self, normalized: str) -> str:
        iface = ipaddress.IPv4Interface(normalized)
        net = iface.network
        if net.overlaps(self.cfg.ipv4_pool):
            raise VaultCollision("real network overlaps the pseudonym pool")
        if net.prefixlen >= 24:
            base = self._v4_subnet_base(iface.ip)
            pseudo = ipaddress.IPv4Interface((base + (int(iface.ip) & 0xFF), net.prefixlen))
            return (
                str(pseudo.network) if "/" in normalized and normalized == str(net) else str(pseudo)
            )
        # D-33: networks larger than /24 get an aligned block from the upper pool half;
        # they are not structurally linked to their member /24s.
        size = net.num_addresses
        nxt = int(self.txn.map_get("v4super", "next") or "0")
        start = (nxt + size - 1) // size * size
        if start + size > self.v4_nets.num_addresses:
            raise VaultFull("ipv4 network pool exhausted")
        if self.txn.map_get("v4super", "next") is None:
            self.txn.map_set("v4super", "next", str(start + size))
        else:
            self.txn.conn.execute(
                "UPDATE maps SET value=? WHERE kind='v4super' AND key=?",
                (str(start + size), self.txn.keys.index("next")),
            )
        pseudo_net = ipaddress.IPv4Network(
            (int(self.v4_nets.network_address) + start, net.prefixlen)
        )
        return str(pseudo_net)

    def _ipv6(self, normalized: str) -> str:
        addr = ipaddress.IPv6Address(normalized)
        if addr in IPV6_POOL:
            raise VaultCollision("real ipv6 inside the pseudonym pool")
        key = "v6net:" + format(int(addr) >> 80, "x")
        stored = self.txn.map_get("v6net", key)
        if stored is None:
            idx = self.txn.next_counter("v6net")
            if idx > 0xFFFF:
                raise VaultFull("ipv6 pool exhausted")
            stored = str(idx)
            self.txn.map_set("v6net", key, stored)
        pseudo = (
            (int(IPV6_POOL.network_address)) | (int(stored) << 80) | (int(addr) & ((1 << 80) - 1))
        )
        return str(ipaddress.IPv6Address(pseudo))

    # --- names ---------------------------------------------------------------------------

    def _name(self, fqdn: str, etype: EntityType) -> Entry:
        """Register a domain/hostname and every parent level down to the registrable domain."""
        if "." not in fqdn:
            return self._single_label(fqdn, etype)
        reg = registrable_domain(fqdn)
        parent = self.txn.lookup_normalized(reg) or self._registrable(reg)
        labels = fqdn[: -len(reg)].rstrip(".").split(".") if fqdn != reg else []
        current = reg
        entry = parent
        for label in reversed(labels):
            current = f"{label}.{current}"
            found = self.txn.lookup_normalized(current)
            if found is None:
                pseudo = self._counter("label", "h{:04d}") + "." + entry.pseudonym
                kind: EntityType = etype if current == fqdn else "hostname"
                found = self._insert(kind, current, current, pseudo, parent_id=entry.id)
            entry = found
        if labels and etype == "hostname":
            self._alias(labels[0], entry.pseudonym.split(".")[0], "hostname", entry.id)
        return entry

    def _single_label(self, label: str, etype: EntityType) -> Entry:
        """A one-label hostname (short host) or domain (NetBIOS name)."""
        if etype == "domain":
            pseudo = self._counter("org", "org{:02d}").upper()
            return self._insert("domain", label.upper(), label, pseudo)
        return self._insert("hostname", label, label, self._counter("label", "h{:04d}"))

    def _registrable(self, reg: str) -> Entry:
        pseudo = self._counter("org", "org{:02d}") + "." + self.cfg.domain_suffix
        entry = self._insert("domain", reg, reg, pseudo)
        first = reg.split(".")[0]
        self._alias(first.upper(), pseudo.split(".")[0].upper(), "domain", entry.id)
        return entry

    def _alias(self, real: str, pseudo: str, etype: EntityType, parent_id: int) -> None:
        """FR-V-08: derived alias; first registration wins, generic labels are skipped."""
        if not self.cfg.alias_short_hostnames:
            return
        low = real.lower()
        if len(low) < MIN_ALIAS_LEN or low in GENERIC_LABELS:
            return
        if self.txn.lookup_normalized(low) is not None or self.txn.pseudonym_taken(low):
            return
        if self.txn.pseudonym_taken(pseudo) or self.txn.is_real(pseudo):
            return
        self._insert(etype, real, low, pseudo, parent_id=parent_id)

    def _url(self, value: str) -> Entry:
        # D-33: a URL registers its host; the path is scanned as text.
        from urllib.parse import urlsplit

        host = urlsplit(value.strip()).hostname
        if not host:
            raise ValueError("invalid url value")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            normalized = normalize("hostname", host)
            return self.txn.lookup_normalized(normalized) or self._name(normalized, "hostname")
        etype: EntityType = "ipv6" if ":" in host else "ipv4"
        return self.register(etype, host, source=self.source)

    # --- users ---------------------------------------------------------------------------

    def _username(self, display: str, normalized: str, *, explicit: bool) -> Entry:
        existing = self.txn.lookup_normalized(normalized)
        if existing is not None:
            return existing
        matchable = explicit or (
            len(normalized) >= MIN_ALIAS_LEN and normalized not in WELL_KNOWN_ACCOUNTS
        )
        counter, fmt = _FORMATS["username"]
        return self._insert(
            "username", display, normalized, self._counter(counter, fmt), matchable=matchable
        )

    def _email(self, etype: EntityType, display: str, normalized: str) -> Entry:
        local_display, _, _ = display.rpartition("@")
        local, _, dom = normalized.rpartition("@")
        dom_entry = self.txn.lookup_normalized(dom) or self._name(
            dom, "domain" if registrable_domain(dom) == dom else "hostname"
        )
        user = self._username(local_display, local, explicit=False)
        pseudo = f"{user.pseudonym}@{dom_entry.pseudonym}"
        return self._insert(etype, display, normalized, pseudo, parent_id=user.id)

    def _ad_account(self, display: str, normalized: str) -> Entry:
        dom_display, _, user_display = display.partition("\\")
        dom, _, user_norm = normalized.partition("\\")
        if "." in dom:
            dom_entry = self.txn.lookup_normalized(dom) or self._name(
                normalize("domain", dom), "domain"
            )
            dom_pseudo = dom_entry.pseudonym.split(".")[0].upper()
        else:
            netbios = self.txn.lookup_normalized(dom)
            if netbios is None:
                pseudo = self._counter("org", "org{:02d}").upper()
                netbios = self._insert("domain", dom_display, dom, pseudo)
            dom_pseudo = netbios.pseudonym.split(".")[0].upper()
        user = self._username(user_display, user_norm, explicit=False)
        return self._insert(
            "ad_account", display, normalized, f"{dom_pseudo}\\{user.pseudonym}", parent_id=user.id
        )
