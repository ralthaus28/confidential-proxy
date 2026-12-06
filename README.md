# confidential-proxy

A self-hosted reverse proxy between **Claude Code** and the **Anthropic Messages API**.
Outbound, it replaces confidential values (IP addresses, hostnames, domains, users,
customer names, secrets) with stable, type-preserving pseudonyms. Inbound, it restores
them. Claude Code and your local tools (MCP servers, shell) work with real values. The
model provider sees only pseudonyms.

> **Status: 0.1.1 (milestone M3), first usable version.** Do not use 0.1.0: it could send
> parts of account and host names in clear (D-48). Vault, regex detection,
> allowlist, fail-closed post-check, audit log and sanitized captures are in place.
> NER (M4) and the local LLM checker (M5) are not, so names of people and organisations
> are only replaced when you seed them. Read the limits below before using it on an
> engagement.

The full specification is [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md).

## Install

```bash
uv sync --all-extras
uv run cproxy --help
```

## Workflow

```bash
# 1. One engagement per customer/project. The vault key goes into the OS keyring
#    (or use --passphrase / CPROXY_VAULT_PASSPHRASE).
uv run cproxy engagement create acme-2026

# 2. Seed what you know: scope, customer and people names, internal host names.
#    TXT ("value" or "type: value"), CSV ("type,value") or YAML; untyped values are typed
#    automatically (IPs, hosts, e-mails, DOMAIN\user, ...), everything else becomes generic.
uv run cproxy seed import acme-2026 scope.txt
uv run cproxy seed add acme-2026 --type org "ACME Corp"
uv run cproxy seed add acme-2026 --type person "Jane Doe"

# 3. Dry run on a file: what would be replaced (real values only with --reveal).
uv run cproxy scan acme-2026 notes.md

# 4. Run the proxy and point Claude Code at it (docs/CLAUDE_CODE_SETUP.md).
uv run cproxy serve --config config.yaml

# 5. Review what the detectors added, allowlist false positives.
uv run cproxy vault list acme-2026 --new
uv run cproxy allow acme-2026 build.acme.local

# 6. Check what left the machine: sanitized captures and audit records.
ls ~/.local/state/confidential-proxy/acme-2026/{audit,captures}

# 7. At the end: export (encrypted) if needed, then destroy.
uv run cproxy engagement export acme-2026 acme-2026.cpvault
uv run cproxy engagement destroy acme-2026
```

Configuration reference: [`docs/CONFIG.md`](docs/CONFIG.md).
Claude Code setup: [`docs/CLAUDE_CODE_SETUP.md`](docs/CLAUDE_CODE_SETUP.md).

## Limits: what this proxy does not guarantee

The proxy reduces exposure. It does not certify that no confidential data leaves your machine.

- **Detection is best-effort.** Unknown internal names, data hidden in encodings and data
  inside images can leak.
- **Structure stays visible.** The model can still infer things like "a /24 with a domain
  controller and 40 Windows hosts".
- **The local machine is trusted.** A compromised workstation or vault key defeats the system.
- **Only API traffic through `ANTHROPIC_BASE_URL` is covered.** OAuth token refresh,
  account calls and telemetry are not. See [`docs/CLAUDE_CODE_SETUP.md`](docs/CLAUDE_CODE_SETUP.md)
  for how to minimise that traffic.
- **Names are only replaced when known.** Until NER (M4) and the LLM checker (M5) exist,
  people, organisations and bare internal names must be seeded. Hosts under a known domain,
  IPs, e-mails, accounts, passwords in common forms and hashes are detected automatically.
- **Images and documents** are forwarded as they are (the strip policy arrives in M6).
- **The local LLM checker (M5) can be prompt-injected** by tool output. It will therefore
  only add findings and never remove those of other detectors.

## Development

```bash
uv run pytest -q
uv run ruff check . && uv run ruff format --check .
uv run mypy src
uv run python scripts/check_canaries.py
```

Read [`CLAUDE.md`](CLAUDE.md) for the golden rules. Use only the synthetic data in `tests/fixtures/`.

## Security

Please report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md), and
never include real engagement data in a report.

## Licence

Apache-2.0, see [`LICENSE`](LICENSE).
