"""Allowlist: values that are never findings (FR-C-04, FR-S-10, D-37, D-39).

Built-in defaults plus config values/patterns plus per-engagement additions.
Domains in the built-in list cover their subdomains, except shared-hosting
domains (marked exact) whose subdomains belong to customers.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable

from confidential_proxy.config import AllowlistConfig

# Well-known public domains. "=" prefix: exact match only (shared hosting / tenants).
BUILTIN_DOMAINS: tuple[str, ...] = (
    # Anthropic, RFC 2606/6761 names
    "anthropic.com", "claude.ai", "claude.com", "example.com", "example.net", "example.org",
    # source hosting, registries, languages
    "github.com", "githubusercontent.com", "githubassets.com", "=github.io", "gitlab.com",
    "=gitlab.io", "bitbucket.org", "pypi.org", "pythonhosted.org", "python.org", "npmjs.com",
    "npmjs.org", "nodejs.org", "yarnpkg.com", "crates.io", "rust-lang.org", "golang.org",
    "go.dev", "rubygems.org", "ruby-lang.org", "maven.org", "gradle.org", "nuget.org",
    "php.net", "packagist.org", "docker.com", "docker.io", "quay.io", "ghcr.io", "k8s.io",
    "kubernetes.io", "helm.sh", "=readthedocs.io", "readthedocs.org", "astral.sh",
    # vendors and platforms
    "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "office.com",
    "office365.com", "azure.com", "azure.net", "=azurewebsites.net", "=sharepoint.com",
    "=onmicrosoft.com", "visualstudio.com", "msft.net", "bing.com", "google.com",
    "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "amazon.com",
    "=amazonaws.com", "aws.amazon.com", "=cloudfront.net", "cloudflare.com", "apple.com",
    "icloud.com", "oracle.com", "java.com", "ibm.com", "redhat.com", "fedoraproject.org",
    "ubuntu.com", "canonical.com", "debian.org", "archlinux.org", "kernel.org", "gnu.org",
    "mozilla.org", "mozilla.net", "chromium.org", "apache.org", "nginx.org", "nginx.com",
    "postgresql.org", "mysql.com", "mariadb.org", "sqlite.org", "mongodb.com", "redis.io",
    "elastic.co", "atlassian.com", "=atlassian.net", "slack.com", "zoom.us", "vmware.com",
    "cisco.com", "fortinet.com", "paloaltonetworks.com", "openssl.org", "letsencrypt.org",
    "digicert.com", "sectigo.com", "globalsign.com", "=herokuapp.com", "vercel.com",
    "netlify.com", "digitalocean.com", "hetzner.com", "openai.com",
    # standards, references, security community
    "w3.org", "ietf.org", "rfc-editor.org", "iana.org", "icann.org", "wikipedia.org",
    "wikimedia.org", "stackoverflow.com", "stackexchange.com", "owasp.org", "mitre.org",
    "cve.org", "nist.gov", "first.org", "cisa.gov", "exploit-db.com", "portswigger.net",
    "kali.org", "offsec.com", "offensive-security.com", "hackthebox.com", "tryhackme.com",
    "hacktricks.xyz", "metasploit.com", "rapid7.com", "tenable.com", "nmap.org",
    "wireshark.org", "sysinternals.com", "specterops.io", "bloodhound.readthedocs.io",
    "x.com", "twitter.com", "linkedin.com", "facebook.com", "reddit.com", "medium.com",
)  # fmt: skip

BUILTIN_VALUES: tuple[str, ...] = (
    "localhost", "localhost.localdomain", "ip6-localhost",
    # empty LM / NT hashes (well-known constants)
    "aad3b435b51404eeaad3b435b51404ee", "31d6cfe0d16ae931b73c59d7e0c089c0",
)  # fmt: skip

BUILTIN_PATTERNS: tuple[str, ...] = (
    r"(?i)CVE-\d{4}-\d{4,}",
    r"(?i)CWE-\d+",
    r"(?i).*\.(?:example|test|localhost|invalid)",
)

IPV4_ALLOWED_NETS = tuple(
    ipaddress.IPv4Network(n)
    for n in ("127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/32", "255.255.255.255/32")
)
IPV4_ALLOWED = frozenset({"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"})
IPV6_ALLOWED_NETS = tuple(
    ipaddress.IPv6Network(n) for n in ("::/128", "::1/128", "fe80::/10", "ff00::/8")
)


def _is_netmask(addr: ipaddress.IPv4Address) -> bool:
    value = int(addr)
    if value == 0:
        return False
    inverted = ~value & 0xFFFFFFFF
    return (inverted & (inverted + 1)) == 0  # ones followed by zeros


class Allowlist:
    def __init__(self, config: AllowlistConfig, extra: Iterable[AllowlistConfig] = ()) -> None:
        values = [*BUILTIN_VALUES, *config.values]
        patterns = [*BUILTIN_PATTERNS, *config.patterns]
        for more in extra:
            values += more.values
            patterns += more.patterns
        self._values = frozenset(v.strip().lower() for v in values)
        self._patterns = tuple(re.compile(p) for p in patterns)
        self._domains = frozenset(d for d in BUILTIN_DOMAINS if not d.startswith("="))
        self._exact_domains = frozenset(d[1:] for d in BUILTIN_DOMAINS if d.startswith("="))

    def fingerprint_parts(self) -> list[str]:
        return [*sorted(self._values), "|", *(p.pattern for p in self._patterns)]

    def allowed(self, etype: str, value: str) -> bool:
        low = value.strip().lower().rstrip(".")
        if low in self._values or any(p.fullmatch(value) for p in self._patterns):
            return True
        if etype in ("domain", "hostname"):
            return self._domain_allowed(low)
        if etype in ("email", "upn"):
            return self._domain_allowed(low.rpartition("@")[2])
        if etype in ("ipv4", "ipv4_cidr"):
            return self._ipv4_allowed(low)
        if etype == "ipv6":
            return self._ipv6_allowed(low)
        return False

    def _domain_allowed(self, name: str) -> bool:
        if name in self._exact_domains:
            return True
        labels = name.split(".")
        return any(".".join(labels[i:]) in self._domains for i in range(len(labels) - 1))

    def _ipv4_allowed(self, value: str) -> bool:
        try:
            addr = ipaddress.IPv4Interface(value).ip
        except ValueError:
            return False
        if str(addr) in IPV4_ALLOWED or _is_netmask(addr):
            return True
        return any(addr in n for n in IPV4_ALLOWED_NETS)

    def _ipv6_allowed(self, value: str) -> bool:
        try:
            addr = ipaddress.IPv6Address(value.split("%")[0])
        except ValueError:
            return False
        return any(addr in n for n in IPV6_ALLOWED_NETS)
