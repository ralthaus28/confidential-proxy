# CLAUDE.md: confidential-proxy

## What this project is
A self-hosted reverse proxy between Claude Code and the Anthropic Messages API. Outbound, it replaces confidential values (IPs, hostnames, domains, users, customer names, secrets) with stable, type-preserving pseudonyms. Inbound, it restores them, so local tools and MCP servers work with real values and the model provider sees only pseudonyms.

**The full specification is `docs/REQUIREMENTS.md`. Read it before starting any milestone.** Requirement IDs (FR-*, NFR-*, T-*) are referenced in code comments, tests and commit messages.

## Golden rules (never violate)
1. **Fail closed.** No code path may send an unsanitized or partially sanitized body upstream. Any exception, timeout or invariant violation in the pipeline ⇒ reject the request locally (FR-S-11, FR-S-12).
2. **Real values never leave memory or the encrypted vault.** Not in logs, audit files, exceptions, `repr()`, test snapshots or debug output. Wrap real values in a `Secret`-style type whose `__repr__`/`__str__` mask them.
3. **Deny-by-default JSON walking.** Sanitize every string except explicitly listed structural keys. Never allow-list body fields or `anthropic-beta` values.
4. **Never modify thinking blocks or signatures**, in either direction.
5. **Keep `system` array order and block form.** The first (attribution) block stays first and byte-identical.
6. **No network calls** except the configured upstream and the configured local detector endpoints. No telemetry.
7. **Do not use real engagement data** for development or tests. Use only the synthetic fixtures in `tests/fixtures/`.

## Stack
Python 3.12+, uv, Starlette + uvicorn, httpx, pydantic v2, typer, pyahocorasick, cryptography, keyring, sqlite3. Optional extra `[ner]`: gliner / presidio-analyzer. Tests: pytest, pytest-asyncio, hypothesis, respx. Lint: ruff, mypy --strict.

## Commands
```bash
uv sync --all-extras            # install
uv run pytest -q                # all tests
uv run pytest tests/property    # property tests (round-trip invariants)
uv run ruff check . && uv run ruff format --check .
uv run mypy src
uv run cproxy serve --config config.example.yaml
```

## Repository layout
See section 5 of `docs/REQUIREMENTS.md`. Keep modules small. `sanitize/`, `restore/` and `vault/` are security-critical: ≥ 90 % coverage, no clever shortcuts.

## How to work in this repo
- Work milestone by milestone (section 11). One milestone = one branch/PR. Do not start M(n+1) before M(n)'s exit criterion is green.
- **Tests first** for everything in `sanitize/`, `restore/`, `vault/`, `detectors/`. Write the failing test that names the requirement ID, then implement.
- Every pipeline change needs: a unit test, a property test if it touches transformation logic, and a fail-closed test if it adds a new error path.
- Use the mock upstream (`tests/mock_upstream.py`, T-04) for integration tests. Never call the real API in automated tests.
- When something in the spec is ambiguous or conflicts with how Claude Code actually behaves, **stop and ask** instead of guessing. Propose the change to `docs/REQUIREMENTS.md` in the same PR.
- Record new decisions in section 12 of `docs/REQUIREMENTS.md` (decision ID, choice, rationale).
- Commit messages: `<area>: <summary> (FR-x-yy)`.

## Definition of done (per change)
- ruff, mypy, pytest green.
- No real-looking values outside `tests/fixtures/` (CI grep for the canary list).
- Docs updated if behaviour or config changed (`docs/CONFIG.md`, README).

## Things to avoid
- Rewriting text with the LLM. The LLM checker only **reports** spans (FR-D-07, FR-D-08).
- Buffering whole streaming responses. Only tool-call blocks are buffered; pings and other events go through immediately (FR-P-12, FR-R-05).
- Converting content arrays or `system` to plain strings.
- Logging request or response bodies outside the sanitized-capture feature (FR-A-03).
- Adding dependencies without need. Heavy ML dependencies stay in extras.
