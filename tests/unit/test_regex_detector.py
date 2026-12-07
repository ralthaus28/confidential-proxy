"""Regex detector corpus (FR-D-03, FR-D-04, FR-C-04, T-01, D-37..D-40)."""

from __future__ import annotations

import pytest

from confidential_proxy.config import AllowlistConfig, RegexPatternConfig
from confidential_proxy.detectors.allowlist import Allowlist
from confidential_proxy.detectors.regex import RegexDetector


def det(known: set[str] | None = None, **allow: object) -> RegexDetector:
    return RegexDetector(
        Allowlist(AllowlistConfig(**allow)),  # type: ignore[arg-type]
        known_domains=frozenset(known or ()),
    )


def found(text: str, d: RegexDetector | None = None) -> list[tuple[str, str]]:
    d = d or det()
    return [(s.type, text[s.start : s.end]) for s in d.detect_sync(text)]


# --- positives ---------------------------------------------------------------------------

POSITIVE = [
    ("ipv4", "Nmap scan report for 10.20.30.5", "10.20.30.5"),
    ("ipv4", "host=192.168.1.10:445", "192.168.1.10"),
    ("ipv4", "public 203.0.113.7.", "203.0.113.7"),
    ("ipv4_cidr", "scope 10.20.30.0/24 only", "10.20.30.0/24"),
    ("ipv6", "addr fd12:3456::10 up", "fd12:3456::10"),
    ("ipv6", "[2a01:4f8:1:2::5]:443", "2a01:4f8:1:2::5"),
    ("mac", "ether 00:1A:2B:3C:4D:5E brd", "00:1A:2B:3C:4D:5E"),
    ("mac", "mac 00-1a-2b-3c-4d-5e", "00-1a-2b-3c-4d-5e"),
    ("hostname", "ping dc01.acme.local", "dc01.acme.local"),
    ("hostname", "srv01.corp.internal is up", "srv01.corp.internal"),
    ("domain", "the domain acme-corp.ch", "acme-corp.ch"),
    ("hostname", "https://portal.acme-corp.com/login", "portal.acme-corp.com"),
    ("domain", "contoso.co.uk.", "contoso.co.uk"),
    ("email", "mail j.doe@acme-corp.com now", "j.doe@acme-corp.com"),
    ("ad_account", r"login ACME\j.doe ok", "ACME\\j.doe"),
    ("ad_account", r"acme.local\svc_sql", "acme.local\\svc_sql"),
    ("secret", "password=Summer2024!", "Summer2024!"),
    ("secret", 'DB_PASSWORD="S3cr3t pass"', "S3cr3t pass"),
    ("secret", '{"api_key": "abcd1234efgh"}', "abcd1234efgh"),
    ("secret", "Server=db1;User Id=sa;Password=Pa55;", "Pa55"),
    ("secret", "password: Winter2025", "Winter2025"),
    ("secret", "x --password 'Pa ss!' y", "Pa ss!"),
    ("secret", "x --pass=hunter2xx", "hunter2xx"),
    ("secret", "nxc smb 10.0.0.5 -u j.doe -p 'Summer2024!'", "Summer2024!"),
    ("secret", "evil-winrm -i host -u admin -p Passw0rd", "Passw0rd"),
    ("secret", "smbclient -U j.doe%Summer24 //h/c", "Summer24"),
    ("secret", "xfreerdp /u:j.doe /p:Summer24 /v:h", "Summer24"),
    ("secret", "mysql -u root -pS3cret db", "S3cret"),
    ("secret", "secretsdump.py ACME/j.doe:Summer2024!@10.0.0.5", "Summer2024!"),
    ("secret", "https://bob:t0ps3cret@git.acme-corp.com/x", "t0ps3cret"),
    ("secret", "SMB 10.0.0.5 445 DC01 [+] ACME\\j.doe:Summer2024! (Pwn3d!)", "Summer2024!"),
    ("hash", "SMB 10.0.0.5 445 DC01 [+] ACME\\j.doe:64f12cddaa88057e06a81b54e73b949b", "64f12cddaa88057e06a81b54e73b949b"),
    ("secret", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF_123-x", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF_123-x"),
    ("secret", "key AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
    ("secret", "AIzaSyA1234567890abcdefghijklmnopqrstuv", "AIzaSyA1234567890abcdefghijklmnopqrstuv"),
    ("secret", "token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"),
    ("secret", "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123", "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123"),
    ("hash", "Administrator:500:aad3b435b51404eeaad3b435b51404ee:64f12cddaa88057e06a81b54e73b949b:::", "64f12cddaa88057e06a81b54e73b949b"),
    ("hash", "* NTLM     : 64f12cddaa88057e06a81b54e73b949b", "64f12cddaa88057e06a81b54e73b949b"),
    ("hash", "nxc smb h -u a -H 64f12cddaa88057e06a81b54e73b949b", "64f12cddaa88057e06a81b54e73b949b"),
    ("hash", "$krb5tgs$23$*svc_sql$ACME.LOCAL$cifs/x*$abc123$def456", "$krb5tgs$23$*svc_sql$ACME.LOCAL$cifs/x*$abc123$def456"),
    ("hash", "$krb5asrep$23$j.doe@ACME.LOCAL:aabb$ccdd", "$krb5asrep$23$j.doe@ACME.LOCAL:aabb$ccdd"),
    ("hash", "j.doe::ACME:1122334455667788:00112233445566778899aabbccddeeff:01010000000000000011223344556677", "j.doe::ACME:1122334455667788:00112233445566778899aabbccddeeff:01010000000000000011223344556677"),
]  # fmt: skip


@pytest.mark.parametrize(("etype", "text", "value"), POSITIVE)
def test_positive(etype: str, text: str, value: str) -> None:
    assert (etype, value) in found(text)


def test_pem_private_key() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nAAAA\n-----END RSA PRIVATE KEY-----"
    assert ("secret", pem) in found(f"key:\n{pem}\nend")


def test_secretsdump_line_finds_user_too() -> None:
    line = "ACME.LOCAL\\svc_sql:1105:aad3b435b51404eeaad3b435b51404ee:0123456789abcdef0123456789abcdef:::"
    out = found(line)
    assert ("ad_account", "ACME.LOCAL\\svc_sql") in out
    assert ("hash", "0123456789abcdef0123456789abcdef") in out
    # the empty LM hash is a well-known constant, not a secret
    assert ("hash", "aad3b435b51404eeaad3b435b51404ee") not in out


def test_tool_line_usernames() -> None:
    assert ("username", "j.doe") in found("nxc smb 10.0.0.5 -u j.doe -p x1y2z3")


def test_underscore_srv_names_keep_domain() -> None:
    out = found("_ldap._tcp.dc._msdcs.acme.local")
    assert any(v.endswith("acme.local") for t, v in out if t in ("domain", "hostname"))


def test_known_domain_detected_under_code_like_tld() -> None:
    assert found("see build.acme.py now") == []
    assert ("hostname", "build.acme.py") in found("see build.acme.py now", det({"acme.py"}))


def test_extra_patterns(tmp_path: object) -> None:  # FR-D-04
    d = RegexDetector(
        Allowlist(AllowlistConfig()),
        known_domains=frozenset(),
        extra_patterns=[RegexPatternConfig(pattern=r"PRJ-\d{4}", type="generic")],
    )
    assert ("generic", "PRJ-1234") in [(s.type, "PRJ-1234") for s in d.detect_sync("x PRJ-1234 y")]


TOOL_OUTPUT = [  # gaps found by the T-08 benchmark
    ("hash", "SMB  10.0.0.5  445  FS9  helper_x:1001:aad3b435b51404eeaad3b435b51404ee:0123456789abcdef0123456789abcdef:::", "0123456789abcdef0123456789abcdef"),
    ("username", "SMB  10.0.0.5  445  FS9  helper_x:1001:aad3b435b51404eeaad3b435b51404ee:0123456789abcdef0123456789abcdef:::", "helper_x"),
    ("hostname", "SMB 10.0.0.5 445 FS9 [*] Windows Server 2019 x64 (name:FS9) (domain:acme.local)", "FS9"),
    ("hostname", "SMB 10.0.0.5 445 WKS-077 [*] Windows 11 x64 (name:WKS-077) (domain:WKS-077)", "WKS-077"),
    ("hostname", "|   NetBIOS_Computer_Name: FS9", "FS9"),
    ("domain", "|   Target_Name: ACMECORP", "ACMECORP"),
    ("domain", "LDAP (Domain: acme.local0., Site: Default-First-Site-Name)", "acme.local"),
    ("hostname", "[*] [LLMNR]  Poisoned answer sent to 10.0.0.9 for name filer9", "filer9"),
    ("secret", "Cookie: lang=de; SESSIONID=9f3c1b77e0a94d52b6d8", "9f3c1b77e0a94d52b6d8"),
    ("secret", "Set-Cookie: PHPSESSID=abcdef0123456789; path=/", "abcdef0123456789"),
    ("secret", "REDIS_URL=redis://:Wq8zTest@10.0.0.4:6379/0", "Wq8zTest"),
    ("secret", "Passwort: Winter2025", "Winter2025"),
    ("secret", "Kennwort=Sommer!1", "Sommer!1"),
    ("secret", "SQL service, pw Sql-Dienst77", "Sql-Dienst77"),
    ("username", "the account svc_backup was used", "svc_backup"),
]  # fmt: skip


@pytest.mark.parametrize(("etype", "text", "value"), TOOL_OUTPUT)
def test_tool_output(etype: str, text: str, value: str) -> None:
    assert (etype, value) in found(text)


# --- negatives ---------------------------------------------------------------------------

NEGATIVE = [
    "edit main.py and README.md then run setup.sh",
    "log.info('x'); os.name; req.host; el.style; user.id; df.at[0]",
    "md5 d41d8cd98f00b204e9800998ecf8427e of the file",
    "uuid 3f2504e04f8911d39a0c0305e82c3301",
    "nmap -p 80,443 -sV localhost --open",
    r"C:\Windows\System32\drivers and HKLM\SOFTWARE\Microsoft",
    r"NT AUTHORITY\SYSTEM and BUILTIN\Administrators",
    "version 1.2.3 and v10.0.19041.1",
    "ping 127.0.0.1 and 0.0.0.0 mask 255.255.255.0 dns 8.8.8.8 ll 169.254.1.1",
    "::1 and fe80::1%eth0 and ff02::1",
    "time 12:30:45 and std::vector and Foo::bar",
    "git clone git@github.com:org/repo.git from https://pypi.org/simple",
    "example.com docs.example.org foo.test bar.localhost api.anthropic.com",
    "already pseudo h0007.org03.invalid 240.0.7.5 2001:db8:7::10 02:00:00:00:00:07",
    "password = args.password; token = self.token; password=password",
    "password: ${DB_PASS} secret=<redacted> token: '***' pwd=None",
    "CVE-2024-12345 and CWE-79",
    "Mozilla/5.0 AppleWebKit/537.36 Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0",
    "the pw field and pw length; passwort vergessen? cookie lang=de; theme=dark",
    "(name:str) (domain:str) for name in names",
]


@pytest.mark.parametrize("text", NEGATIVE)
def test_negative(text: str) -> None:
    assert found(text) == []


def test_allowlist_values_and_patterns() -> None:  # FR-C-04, FR-S-10
    text = "hosts dc01.acme.local and build.acme.local"
    d = det(values=["dc01.acme.local"], patterns=[r"build\..*"])
    assert found(text, d) == []


def test_allowlisted_domain_covers_subdomains_except_shared_hosts() -> None:
    assert found("docs.github.com") == []
    assert ("hostname", "acme-corp.github.io") in found("acme-corp.github.io")
    assert ("hostname", "acme-corp.sharepoint.com") in found("acme-corp.sharepoint.com")
