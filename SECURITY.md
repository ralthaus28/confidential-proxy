# Security policy

confidential-proxy keeps confidential engagement data away from a model provider. A bug
that lets a real value leave the machine is a security issue, so please report it
privately.

## Supported versions

The project is pre-release (0.x). Only the latest release on `main` receives fixes.

| Version | Supported |
|---|---|
| 0.2.x | yes |
| older | no |

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and
choose **Report a vulnerability**. Please do not open a public issue, pull request or
discussion for a suspected vulnerability.

**Never include real engagement data in a report.** Reproduce the problem with made-up
values (the synthetic fixtures in `tests/fixtures/` are a good starting point), and redact
logs, captures and vault listings before attaching them.

A useful report contains:

- the version or commit, and your configuration with secrets removed;
- a minimal request body or text that triggers the problem;
- what left the machine (from the sanitized capture under
  `$XDG_STATE_HOME/confidential-proxy/<engagement>/captures/`) and what you expected.

You will get an acknowledgement within 7 days. Fixes for confirmed issues are released as
soon as practical and credited in the advisory unless you prefer otherwise.

## In scope

- A real value reaching the upstream API in any form: a missed detection that the
  documented rules should cover, a pipeline path that skips sanitization, or a request
  forwarded although the post-check or an error should have blocked it (fail open).
- Real values written to logs, audit files, captures, error messages or exception text.
- Weaknesses in the vault: encryption, key handling, file permissions, export/import.
- Restoration that writes a real value somewhere it was not in the original.
- Ways for request content (prompt injection, crafted tool output) to disable detection,
  change the allowlist or alter the vault in ways the design does not allow.
- Network connections other than the configured upstream and local detector endpoints.

## Out of scope

These are documented limits, not vulnerabilities (see the README):

- Values no detector is designed to find, such as names that NER misses or does not
  look for (code, JSON, tables), data inside images, or data hidden in encodings.
- What the model can infer from structure (network sizes, naming patterns).
- A compromised local machine, a leaked vault key or passphrase.
- Claude Code traffic that does not go through `ANTHROPIC_BASE_URL`.
- Real values in Claude Code's own local transcripts under `~/.claude/`.
