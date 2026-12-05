# confidential-proxy

A self-hosted reverse proxy between **Claude Code** and the **Anthropic Messages API**.
Outbound, it replaces confidential values (IP addresses, hostnames, domains, users,
customer names, secrets) with stable, type-preserving pseudonyms. Inbound, it restores
them. Claude Code and your local tools (MCP servers, shell) work with real values. The
model provider sees only pseudonyms.

> **Status: pre-alpha (milestone M2).** The proxy relays the Messages API (including
> streaming), replaces every value stored in the engagement's encrypted vault and restores
> pseudonyms in responses. There is no way to seed values and no regex detection yet (M3),
> so in practice nothing is detected. Do not use it with real engagement data before
> version 0.1.0 (milestone M3).

The full specification is [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md).

## Install (development)

```bash
uv sync --all-extras
uv run cproxy --help
uv run cproxy engagement create demo        # key in the OS keyring (or --passphrase)
uv run cproxy serve --config config.example.yaml
curl http://127.0.0.1:8787/healthz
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
- **The local LLM checker can be prompt-injected** by tool output. It therefore only adds
  findings and never removes those of other detectors.

## Development

```bash
uv run pytest -q
uv run ruff check . && uv run ruff format --check .
uv run mypy src
uv run python scripts/check_canaries.py
```

Read [`CLAUDE.md`](CLAUDE.md) for the golden rules. Use only the synthetic data in `tests/fixtures/`.

## Licence

Apache-2.0, see [`LICENSE`](LICENSE).
