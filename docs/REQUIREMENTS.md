# confidential-proxy: Requirements Specification

| | |
|---|---|
| Document | Software Requirements Specification (SRS) |
| Version | 0.1 (draft for implementation start) |
| Status | Decisions D-01 to D-50 fixed (see section 12) |
| Audience | Maintainers, contributors, Claude Code sessions working on this repo |

Keywords **MUST**, **MUST NOT**, **SHOULD**, **MAY** follow RFC 2119.

---

## 1. Purpose

`confidential-proxy` is a self-hosted, open-source reverse proxy that sits between **Claude Code** and the **Anthropic Messages API**. It pseudonymizes confidential engagement data (IP addresses, hostnames, domains, usernames, customer names, secrets…) in every outbound request and restores the original values in every inbound response.

Result: Claude Code on the tester's machine works with real values (commands, files, reports through MCP tools such as SysReptor/reptor), while **the model provider only ever receives consistent, type-preserving pseudonyms**.

Primary use case: penetration testing and security assessments under NDA. The design is domain-agnostic and also applies to other confidential work.

## 2. Scope

### 2.1 In scope
- HTTP reverse proxy implementing the Anthropic Messages API surface used by Claude Code (`ANTHROPIC_BASE_URL`).
- Authentication pass-through, including **Claude Pro/Max subscription login (OAuth)** and API keys.
- Request sanitization pipeline: vault exact match, regex detectors, NER detector, local-LLM checker.
- Response restoration, including streamed (SSE) responses.
- Encrypted per-engagement **vault** (real value ⇄ pseudonym).
- Seeding the vault with known sensitive values (CLI, scope files, plugin interface).
- Audit log, review tooling, CLI, configuration, packaging (pip/uv, Docker).

### 2.2 Out of scope
- MCP servers (SysReptor/reptor, CherryTree, …). They are configured in Claude Code as usual; the proxy is unaware of them. Their traffic to the model is covered automatically because tool definitions and tool results travel inside API requests.
- Importers for specific note formats (CherryTree, Obsidian, …) in the core package. They are delivered as **plugins** through the seed-source interface (section 6.10).
- Bedrock / Vertex / Foundry wire formats (MAY be added later).
- Multi-user/server deployment with central administration (v1 is single-user, localhost).
- Guaranteeing 100 % detection. See section 4.3.

## 3. Context and terminology

```
                      placeholders only
 Anthropic API  ◄───────────────────────────►  confidential-proxy  ── vault (encrypted SQLite)
                                                   ▲      │          └─ detectors: vault · regex · NER · local LLM
                                     real values   │      ▼
                                              Claude Code CLI
                                              ├─ MCP: reptor → SysReptor   (real values)
                                              ├─ MCP: notes (e.g. CherryTree)
                                              └─ Bash / Read / Write …
```

| Term | Meaning |
|---|---|
| Real value | A confidential string as it exists on the tester's machine (e.g. `dc01.acme.local`). |
| Pseudonym | Stable, type-preserving replacement issued by the vault (e.g. `h0007.org03.invalid`). |
| Vault | Per-engagement bijective mapping real value ⇄ pseudonym, plus metadata. |
| Engagement | One project/customer context. Each has its own vault. |
| Sanitize | Outbound transformation: real → pseudonym. |
| Restore | Inbound transformation: pseudonym → real. |
| Detector | Component that finds spans of sensitive text (vault, regex, NER, LLM). |
| Block | A content block of the Messages API (`text`, `tool_use`, `tool_result`, `thinking`, `image`, …). |
| Upstream | The real API endpoint (default `https://api.anthropic.com`). |

## 4. Threat model

### 4.1 Protected asset
Confidential engagement data in any part of the request payload: system prompt (includes working directory paths and environment info), user prompts, tool definitions, tool results (file contents, command output, MCP results), assistant history, compaction summaries, subagent traffic, token-count requests.

### 4.2 Adversary / exposure being mitigated
- Retention, logging, review, or breach of data at the model provider.
- Contractual exposure: customer data leaving the tester's control.

### 4.3 Explicit non-goals and residual risks (MUST be documented in README)
- Detection is best-effort. Unknown internal names, data hidden in encodings, and data inside images can leak. The proxy reduces exposure; it does not certify absence.
- Inference from structure: the model can still learn things like "a /24 with a domain controller and 40 Windows hosts".
- The local machine is trusted. A compromised workstation or vault key defeats the system.
- Claude Code traffic that does **not** go through `ANTHROPIC_BASE_URL` (OAuth token refresh, account/profile calls, telemetry if not disabled) is out of the proxy's reach. Section 10 shows how to minimize it.
- The local LLM checker can be influenced by prompt injection in tool output. It is therefore **additive only** (FR-D-14).

## 5. Architecture overview

```
inbound HTTP ─► router ─► engagement resolver ─► request sanitizer ──────────────► upstream client
                                                   │ 1 JSON walker (deny-by-default)       │
                                                   │ 2 block cache lookup (content hash)   │
                                                   │ 3 detectors: vault → regex → NER → LLM│
                                                   │ 4 span merge + vault allocate         │
                                                   │ 5 replace                             │
                                                   │ 6 post-check (invariant)  ──fail──► 4xx to client, nothing sent
                                                   ▼                                       ▼
                                             audit log                          response restorer
                                                                                (JSON or SSE stream)
                                                                                       │
                                                                     ◄─────────────────┘ to Claude Code
```

Module layout (proposed):

```
src/confidential_proxy/
  app.py            # ASGI app, routes
  config.py         # pydantic settings, YAML loading
  upstream.py       # httpx client, header policy
  engagement.py     # engagement resolution
  sanitize/
    walker.py       # JSON walk, structural-key exemptions, block handling
    pipeline.py     # orchestrates detectors, merge, replace, post-check
    spans.py        # span model, overlap resolution
  restore/
    json.py         # non-streaming restore
    sse.py          # streaming restore state machine
  vault/
    store.py        # SQLite, encryption, HMAC index
    allocator.py    # pseudonym generation per type
    normalize.py    # canonical forms per type
    matcher.py      # Aho-Corasick over real values and pseudonyms
  detectors/
    base.py         # Detector protocol
    vault_exact.py
    regex.py        # built-in patterns + user patterns
    ner.py          # Presidio / GLiNER (optional extra)
    llm.py          # OpenAI-compatible local LLM checker
  plugins.py        # entry-point discovery (detectors, seed sources)
  audit.py
  cli.py            # Typer CLI `cproxy`
tests/
  unit/ property/ integration/ e2e/ fixtures/
```

## 6. Functional requirements

Each requirement has an ID. Acceptance criteria (AC) are given where they are not obvious.

### 6.1 Protocol and transport (FR-P)

| ID | Requirement |
|---|---|
| FR-P-01 | The proxy MUST serve `POST /v1/messages` (including the `?beta=true` query), streaming and non-streaming. |
| FR-P-02 | The proxy MUST serve `POST /v1/messages/count_tokens` and apply the **same** sanitization as `/v1/messages`. Config MAY switch it to `reject` (Claude Code then falls back to an estimate). |
| FR-P-03 | The proxy MUST pass through `GET /v1/models` unchanged. |
| FR-P-04 | The proxy MUST answer `HEAD /api/hello` locally with `200` (connection-warming probe). |
| FR-P-05 | Any other path MUST be rejected with `404` and logged (deny by default). Config MAY add pass-through paths explicitly. |
| FR-P-06 | Request headers `anthropic-version`, `anthropic-beta` and every other `anthropic-*` header MUST be forwarded **verbatim**. Values MUST NOT be allow-listed (the set changes between Claude Code releases). |
| FR-P-07 | `Authorization` and `x-api-key` MUST be forwarded verbatim. With a claude.ai subscription login, `Authorization` carries the OAuth token, and `anthropic-beta` carries an OAuth capability that MUST NOT be stripped. AC: a Claude Code session logged in with Pro completes a multi-turn conversation through the proxy. |
| FR-P-08 | Proxy-specific headers (`x-cp-*`) MUST be consumed and MUST NOT be forwarded. |
| FR-P-09 | `x-claude-code-*` hint headers MUST be dropped by default (they are optional and can carry tool names). Config MAY forward them. |
| FR-P-10 | Response headers `content-type`, `retry-after`, `x-should-retry`, `request-id`, and all `anthropic-ratelimit-*` headers MUST be forwarded unchanged. |
| FR-P-11 | Upstream error responses (4xx/5xx) MUST be forwarded with unmodified status and body, so Claude Code's automatic capability-rejection retries keep working. |
| FR-P-12 | Streaming responses MUST be relayed event by event. SSE `ping` events MUST be forwarded immediately, also while a content block is being held back (FR-R-05). Claude Code aborts streams that go silent past its idle timeout. |
| FR-P-13 | The request body MUST be treated as an **open schema**: unknown fields are preserved and forwarded (after sanitization of their string content, FR-S-02). |
| FR-P-14 | The `system` array MUST keep its order and its block structure. It MUST NOT be converted to a string. The first block (Claude Code attribution block) MUST stay first and byte-identical. |
| FR-P-15 | `cache_control` markers MUST be preserved wherever they occur. |
| FR-P-16 | The proxy MUST listen on `127.0.0.1` by default. Binding to other interfaces requires explicit config and a shared secret (FR-C-06). |
| FR-P-17 | The upstream base URL MUST be configurable (default `https://api.anthropic.com`). TLS verification MUST be on. `HTTPS_PROXY` and custom CA bundles MUST be honored. |
| FR-P-18 | The proxy MUST NOT make any network connection other than to the configured upstream and the configured detector endpoints (local LLM). |

### 6.2 Request sanitization (FR-S)

| ID | Requirement |
|---|---|
| FR-S-01 | Every inbound request body on a content-bearing endpoint MUST pass the full pipeline before any byte is sent upstream. |
| FR-S-02 | **Deny-by-default walker:** every string value anywhere in the JSON body MUST be sanitized, **except** values under an explicit list of structural keys (e.g. `model`, `type`, `role`, `id`, `tool_use_id`, `stop_reason`, `media_type`, `signature`, `cache_control.*`, `anthropic_version`). New, unknown fields are therefore sanitized automatically. |
| FR-S-03 | Object **keys** inside free-form payloads (`tool_use.input`, tool `input_schema` `properties`, `metadata`) MUST also be scanned. If a key contains a finding, it MUST be replaced like a value. |
| FR-S-04 | The attribution block (FR-P-14) is exempt from sanitization if it matches the configured attribution pattern. If it does not match, it is sanitized like any other block. |
| FR-S-05 | **Thinking blocks** (`thinking`, `redacted_thinking`) in assistant history MUST be forwarded byte-identical, because their `signature` binds the content. The proxy MUST keep a hash of every thinking block it relayed. An outbound thinking block whose hash is unknown MUST be scanned in detect-only mode. On a finding, the block MUST be removed from the request (Claude Code tolerates missing earlier thinking). |
| FR-S-06 | Image and document blocks (`image`, `document`, base64 or URL) MUST be handled by a configurable policy: `strip` (default: replace with a text block `"[image removed by confidential-proxy]"`), `pass`, or `block` (reject the request). |
| FR-S-07 | Each block's sanitized result MUST be cached by `(engagement, vault_version, sha256(block))`, so unchanged history blocks are not re-scanned on every turn. The cache MUST be invalidated when the vault changes in a way that affects the block (a simple vault version counter is acceptable). |
| FR-S-08 | Detector spans MUST be merged: overlapping spans resolve to the longest span; on equal length, the higher-priority type wins (configurable priority list). |
| FR-S-09 | Issued pseudonyms MUST NOT be detected again (idempotence): `sanitize(sanitize(x)) == sanitize(x)`. |
| FR-S-10 | Allowlisted values (FR-C-04) MUST never be replaced. |
| FR-S-11 | **Post-check invariant:** after replacement, the sanitized body MUST be re-scanned with the vault-exact and regex detectors. Any hit that is neither an issued pseudonym nor allowlisted MUST abort the request: no upstream call, `HTTP 422` with an Anthropic-style error JSON naming the reason (not the value), and an audit entry. |
| FR-S-12 | Any internal error in the pipeline (exception, detector timeout with `on_error: block`, decode failure) MUST abort the request as in FR-S-11. **Fail closed.** |
| FR-S-13 | An optional, constant **model notice** MAY be appended as the **last** system block (default on). It tells the model that identifiers are pseudonyms and must be reproduced verbatim. It MUST be constant per engagement to keep the prompt cache stable. |
| FR-S-14 | Large base64/hex blobs in text (≥ configurable length) SHOULD be decoded and scanned. If the decoded content contains findings, the whole blob is replaced by a pseudonym of type `blob`. (v1: SHOULD; v1.1: MUST.) |

### 6.3 Vault and pseudonyms (FR-V)

| ID | Requirement |
|---|---|
| FR-V-01 | One vault per engagement. Location default: `$XDG_DATA_HOME/confidential-proxy/<engagement>/vault.db`. |
| FR-V-02 | The mapping MUST be bijective within an engagement: one real value ⇄ one pseudonym, stable for the vault's lifetime. |
| FR-V-03 | Real values MUST be stored encrypted (AES-256-GCM, field level). Lookup uses an HMAC-SHA256 index over the **normalized** value. The key comes from the OS keyring or from a passphrase (env var / prompt). See D-07. |
| FR-V-04 | Normalization per type: IPv4/IPv6 to canonical form, domains/hostnames lowercased without trailing dot, emails/UPNs lowercased, `DOMAIN\user` case-folded, MACs canonical. |
| FR-V-05 | Pseudonyms MUST be **type-preserving and syntactically valid**, so the model can reason about them and write commands with them. Default formats are in section 6.3.1. |
| FR-V-06 | Structure-preserving mapping: hosts in the same real subnet map into the same pseudo subnet. Subdomains of the same real parent map to subdomains of the same pseudo parent. `DOMAIN\user`, `user@domain` and the bare `user` share the same user pseudonym. |
| FR-V-07 | **Collision safety:** the allocator MUST never issue a pseudonym equal to any real value stored in the vault. If a newly detected real value equals an already issued pseudonym, the request MUST be blocked and flagged. |
| FR-V-08 | Derived aliases (configurable, default on): seeding `dc01.acme.local` also registers `dc01` (short hostname) and `ACME` (NetBIOS name derived from the domain) as linked entries. |
| FR-V-09 | Each entry stores: type, source (`seed`/`detector:<name>`), first-seen timestamp, request id, confidence, status (`active`/`allowlisted`). |
| FR-V-10 | Per-type restore flag (default `true` for all types). Types with `restore: false` stay as pseudonyms in responses. |
| FR-V-11 | Vault export/import (encrypted) and secure deletion (`cproxy engagement destroy`) MUST be provided. |

#### 6.3.1 Default pseudonym formats (configurable)

| Type | Real example | Pseudonym example | Notes |
|---|---|---|---|
| `ipv4` | `10.20.30.5` | `240.0.7.5` | Pool `240.0.0.0/4` (reserved, never routable). Each real /24 maps to a pool /24. Host octet kept (D-09). |
| `ipv4_cidr` | `10.20.30.0/24` | `240.0.7.0/24` | Consistent with `ipv4`. |
| `ipv6` | `fd12:3456::10` | `2001:db8:7::10` | Documentation prefix `2001:db8::/32`, prefix-preserving per /48. |
| `domain` | `acme.local` | `org03.invalid` | Registrable domain → `orgNN.invalid` (D-10). |
| `hostname` | `dc01.acme.local` | `h0007.org03.invalid` | Label-wise, hierarchy-preserving. |
| `url` | `https://portal.acme.com/x` | `https://h0011.org04.invalid/x` | Host via hostname rules. Path is scanned as text. |
| `email` / `upn` | `j.doe@acme.com` | `user0012@org04.invalid` | |
| `ad_account` | `ACME\j.doe` | `ORG03\user0012` | |
| `username` | `j.doe` | `user0012` | |
| `org` | `ACME Corp` | `ORG-03` | Customer and third-party names. |
| `person` | `John Doe` | `PERSON-0004` | |
| `location` | `Springfield` | `LOC-0002` | NER only, opt-in (D-44). |
| `mac` | `00:1a:2b:3c:4d:5e` | `02:00:00:00:00:07` | Locally administered range. |
| `secret` | password, token, key | `SECRET-0005` | Restorable by default (needed for commands). |
| `hash` | NTLM, NetNTLMv2, … | `HASH-0006` | Same length/charset variant MAY be added later. |
| `blob` | encoded data with findings | `BLOB-0001` | |
| `generic` | anything else | `CP-0009` | Fallback. |

### 6.4 Detectors (FR-D)

Common interface (`detectors/base.py`):

```python
class Detector(Protocol):
    name: str
    async def detect(self, text: str, ctx: DetectContext) -> list[Span]: ...
# Span = (start, end, type, confidence, detector_name)
```

| ID | Requirement |
|---|---|
| FR-D-01 | Detectors run in order **vault-exact → regex → NER → LLM**. Each later stage receives the text with earlier spans marked, so it does not spend effort on known values. |
| FR-D-02 | **Vault-exact:** Aho-Corasick over normalized real values and aliases, case-insensitive for case-insensitive types. MUST run on every block (cache permitting). |
| FR-D-03 | **Regex:** built-in patterns at least for IPv4, IPv4 CIDR and ranges, IPv6, FQDN/hostnames under seeded or detected domains, generic FQDNs (filtered by the public allowlist, FR-C-04), URLs, emails, UPNs, `DOMAIN\user`, MAC, NTLM/LM/NetNTLMv1/v2/Kerberos hashes, JWTs, private keys (PEM), common cloud keys (AWS, Azure, GCP), `password=`/`pwd:` assignments, connection strings. |
| FR-D-04 | Users MUST be able to add regex patterns with a type in config. |
| FR-D-05 | **NER** (optional extra `[ner]`): Presidio analyzer and/or GLiNER, configurable entity types and thresholds. Used mainly for `person`, `org`, `location`. MUST run locally only. |
| FR-D-06 | **LLM checker** (decision D-02): calls any OpenAI-compatible `/v1/chat/completions` endpoint (Ollama, llama.cpp server, vLLM, LM Studio). Model, URL, timeout, concurrency, chunk size and overlap are configurable. |
| FR-D-07 | The LLM checker MUST request structured JSON output: `{"findings":[{"text":str,"type":str,"confidence":float}]}`. |
| FR-D-08 | **Hallucination guard:** a finding is accepted only if `text` occurs verbatim (or case-insensitively for case-insensitive types) in the scanned chunk. All occurrences are then replaced. |
| FR-D-09 | The LLM prompt MUST include: the list of pseudonym formats and the allowlist (so it ignores them), the engagement's known types, and instructions to report only, never rewrite. Scanned content MUST be fenced as data. |
| FR-D-10 | The LLM checker runs only on blocks not found in the block cache (FR-S-07). Typically that is the newest tool results and the newest user prompt. |
| FR-D-11 | Chunking: default 2,000 tokens with 200 tokens overlap. Chunks run concurrently up to the configured concurrency. |
| FR-D-12 | `on_error` (timeout, invalid JSON after one retry, endpoint down): `block` (default, fail closed) or `degrade` (continue without the LLM stage and log a warning). D-14. |
| FR-D-13 | Results of every detector MUST be cached per content hash and persisted in the vault DB, so a proxy restart does not trigger a full re-scan of long sessions. |
| FR-D-14 | **Additive only:** no detector can remove or override a finding of another detector or the vault. Prompt injection in tool output can therefore at worst make the LLM miss something; the deterministic layers still apply. |
| FR-D-15 | New findings that are not in the vault are **auto-replaced and logged** (decision D-03): allocate a pseudonym, store with `source=detector:<name>`, replace, continue. |
| FR-D-16 | A `confidence` threshold per detector and type is configurable. Below the threshold the span is ignored but logged (as hash + type only). |
| FR-D-17 | Third-party detectors MUST be loadable through the entry-point group `confidential_proxy.detectors`. |

### 6.5 Response restoration (FR-R)

| ID | Requirement |
|---|---|
| FR-R-01 | Restoration replaces **only** strings that are pseudonyms issued by the current engagement's vault (Aho-Corasick over pseudonyms). No grammar-based guessing. |
| FR-R-02 | Scope (decision D-04): restore **everywhere**: `text` blocks, `tool_use.input` (values and keys), tool names, `server_tool_use` inputs, citations. **Exception:** `thinking` / `redacted_thinking` blocks and `signature_delta` are never modified (FR-S-05). |
| FR-R-03 | Restoration MUST be case-insensitive for case-insensitive types (the model may write `H0007.ORG03.INVALID`). The canonical real value is inserted. |
| FR-R-04 | Non-streaming JSON responses are restored on the parsed object and re-serialized. `usage` and all other fields stay untouched. |
| FR-R-05 | **Streaming (SSE) state machine:** <br>• `text_delta`: keep a hold-back buffer of `max_pseudonym_len - 1` characters at the tail, so pseudonyms split across deltas are restored correctly. Emit the restored prefix immediately and flush on `content_block_stop`. <br>• `input_json_delta` (tool calls): buffer the full partial JSON of the block until `content_block_stop`, parse it, restore it, re-serialize it, and emit one `input_json_delta` followed by `content_block_stop`. JSON escaping of restored values (e.g. backslashes in `DOMAIN\user`) MUST be correct. <br>• `thinking_delta`, `signature_delta`: pass through unchanged. <br>• `ping`, `message_start`, `message_delta`, `message_stop`, `error`, and unknown events: pass through immediately. |
| FR-R-06 | **Round-trip invariant:** for any model output `y` containing only issued pseudonyms, `sanitize(restore(y)) == y` byte-for-byte. This keeps the conversation consistent and the upstream prompt cache warm. MUST be covered by property tests. |
| FR-R-07 | A pseudonym in a response that is syntactically pseudonym-like but **not issued** (e.g. `h0099.org03.invalid` invented by the model) MUST be left as is and logged as `unknown_pseudonym`. |
| FR-R-08 | Restoration MUST NOT change the event order or the block indices of the stream. |

### 6.6 Engagement handling (FR-E)

| ID | Requirement |
|---|---|
| FR-E-01 | The engagement is selected per request through header `x-cp-engagement` (set in Claude Code through `ANTHROPIC_CUSTOM_HEADERS`). D-08. |
| FR-E-02 | If the header is missing: use `default_engagement` from config if set, otherwise reject with `400`. |
| FR-E-03 | An unknown engagement name MUST be rejected (no implicit creation). Engagements are created with `cproxy engagement create`. |
| FR-E-04 | Vault keys are unlocked at proxy start (keyring or passphrase prompt) or lazily on first use, as configured. A locked vault ⇒ request rejected. |

### 6.7 Configuration (FR-C)

| ID | Requirement |
|---|---|
| FR-C-01 | Config file in YAML at `$XDG_CONFIG_HOME/confidential-proxy/config.yaml`, overridable with `--config`. Every key is also settable through env vars `CPROXY_*`. Validated with pydantic. Invalid config ⇒ refuse to start. |
| FR-C-02 | Per-engagement overrides (allowlist, extra patterns, detector thresholds) in `<engagement>/engagement.yaml`. |
| FR-C-03 | Detectors individually enable/disable, order fixed (FR-D-01). |
| FR-C-04 | **Allowlist:** global defaults shipped (Anthropic hosts, `localhost`, loopback, RFC example domains, well-known public domains such as `github.com` and `microsoft.com`, CVE/CWE ids, common tool names), plus user and engagement additions. Exact values and regexes are supported. |
| FR-C-05 | Policies: image/document policy (FR-S-06), `count_tokens` mode (FR-P-02), LLM `on_error`, model notice on/off, hint-header forwarding, per-type restore flag. |
| FR-C-06 | Optional shared secret: if set, requests must carry `x-cp-token` (through `ANTHROPIC_CUSTOM_HEADERS`). Mandatory when binding to a non-loopback interface. |

Example (`config.example.yaml`, MUST be shipped):

```yaml
listen: { host: 127.0.0.1, port: 8787, shared_secret: null }
upstream: { base_url: https://api.anthropic.com, timeout_s: 600, extra_request_headers: [] }
default_engagement: null
passthrough_paths: []
log_level: INFO
policies:
  images: strip            # strip | pass | block
  count_tokens: sanitize   # sanitize | reject
  model_notice: true
  forward_hint_headers: false
detectors:
  regex: { enabled: true, extra_patterns: [] }
  ner:
    enabled: true
    backend: gliner        # gliner | presidio
    model: urchade/gliner_multi_pii-v1
    threshold: 0.6
  llm:
    enabled: true
    base_url: http://127.0.0.1:11434/v1
    model: qwen3:14b
    timeout_s: 60
    concurrency: 2
    chunk_tokens: 2000
    overlap_tokens: 200
    on_error: block        # block | degrade
pseudonyms:
  ipv4_pool: 240.0.0.0/4
  ipv4_keep_host_octet: true
  domain_suffix: invalid
  alias_short_hostnames: true
  restore: { secret: true, hash: true }
allowlist:
  values: []
  patterns: []
audit:
  capture_sanitized_bodies: true
  retention_days: 30
vault:
  unlock: startup          # startup | lazy
```

The example shows the full setup. Built-in defaults differ for NER and the LLM checker (D-19). All keys are described in `docs/CONFIG.md`.

### 6.8 Audit and observability (FR-A)

| ID | Requirement |
|---|---|
| FR-A-01 | Every request produces one JSONL audit record: timestamp, request id, engagement, Claude Code session id, request class, endpoint, counts of replacements per type and detector, new vault entries (pseudonym + type + detector, **never the real value**), cache hit ratio, durations per stage, outcome (`forwarded`/`blocked:<reason>`). |
| FR-A-02 | Real values MUST NEVER be written to logs, audit files, error messages, exceptions or crash dumps. They exist only encrypted in the vault and in memory. Enforced by a log filter **and** by tests that grep all outputs for canary values (section 9). |
| FR-A-03 | Optional capture of the **sanitized** request bodies exactly as sent upstream (default on, retention configurable). This lets the user verify what left the machine. |
| FR-A-04 | `GET /healthz` (liveness) and `GET /readyz` (vault unlocked, detectors reachable) on the proxy port. `/metrics` (Prometheus) MAY be added. |
| FR-A-05 | Log level configurable; default `INFO` with a one-line summary per request. |

### 6.9 CLI (FR-CLI)

Command name `cproxy` (D-16). Minimum set:

| Command | Function |
|---|---|
| `cproxy serve` | Start the proxy. |
| `cproxy engagement create/list/destroy/export/import <name>` | Engagement lifecycle. |
| `cproxy seed add <name> --type <type> <value>` | Add a known value. |
| `cproxy seed import <name> <file>` | Import YAML/CSV/TXT scope files (one value per line with optional type; auto-type when omitted). |
| `cproxy seed import <name> --source <plugin> [args]` | Import through a seed-source plugin (e.g. CherryTree). |
| `cproxy vault list <name> [--new] [--type]` | Show entries. Real values shown only with `--reveal`, locally. |
| `cproxy allow <name> <value>` | Allowlist a false positive (entry status → `allowlisted`). |
| `cproxy scan <name> <file>` | Offline dry run: print what would be replaced. No network. |
| `cproxy review <name>` | Interactive review of entries added by detectors since the last review. |
| `cproxy doctor` | Check config, vault, detector endpoints, upstream reachability, and Claude Code env setup. |

### 6.10 Plugin interfaces (FR-X)

| ID | Requirement |
|---|---|
| FR-X-01 | Entry-point group `confidential_proxy.detectors`: additional detectors (protocol in 6.4). |
| FR-X-02 | Entry-point group `confidential_proxy.seed_sources`: `SeedSource.iter_values(args) -> Iterator[SeedValue(value, type, note)]`. The reference plugin `confidential-proxy-cherrytree` (separate repo/package, not core) reads `.ctb`/`.ctd` and imports nodes or tagged values. |
| FR-X-03 | Plugins run in-process and are trusted code. The README MUST say so. |

## 7. Non-functional requirements (NFR)

| ID | Category | Requirement |
|---|---|---|
| NFR-01 | Security | Fail closed everywhere (FR-S-11, FR-S-12, FR-D-12). No code path may forward an unsanitized body. |
| NFR-02 | Security | No telemetry, no update checks, no outbound calls except FR-P-18. |
| NFR-03 | Security | Dependencies pinned (`uv.lock`), `pip-audit` in CI, Dependabot/Renovate enabled. |
| NFR-04 | Security | Vault files `0600`, directories `0700`. Key material never written to disk unencrypted. |
| NFR-05 | Performance | Proxy overhead p95 ≤ 50 ms for a 200k-token request where all blocks are cached (vault + regex only). |
| NFR-06 | Performance | Streaming: time-to-first-text-byte overhead ≤ 20 ms (excluding detector time on the request). |
| NFR-07 | Performance | LLM-checker throughput is hardware-bound. Documented reference numbers per model size MUST be published in the README. |
| NFR-08 | Reliability | Upstream disconnects propagate as stream errors. No hung client connections. Graceful shutdown drains streams. |
| NFR-09 | Compatibility | Python ≥ 3.12. Linux and macOS required, Windows best-effort. Claude Code ≥ 2.1.181 (stable attribution block). |
| NFR-10 | Compatibility | Forward-compatible with new `anthropic-beta` values, body fields and SSE event types (open lists). |
| NFR-11 | Maintainability | `ruff` + `mypy --strict` clean, ≥ 90 % line coverage on `sanitize/`, `restore/`, `vault/`. |
| NFR-12 | Usability | From `pip install` to first proxied Claude Code session in ≤ 10 minutes following the README. |
| NFR-13 | Packaging | PyPI package `confidential-proxy` with extras `[ner]`, `[all]`. Docker image (distroless or slim). Proxy binds to loopback in the container, documented `--network host` usage. |
| NFR-14 | Docs | README, `docs/THREAT_MODEL.md`, `docs/CONFIG.md`, `docs/CLAUDE_CODE_SETUP.md`, `SECURITY.md`, `CONTRIBUTING.md`. |

## 8. Technology stack (D-01, D-15)

| Concern | Choice |
|---|---|
| Language | Python 3.12+ |
| Project tooling | `uv`, `pyproject.toml`, src layout |
| ASGI server / framework | `uvicorn` + `Starlette` |
| Upstream HTTP | `httpx` (async, HTTP/2 optional, streaming) |
| Config | `pydantic` v2 + `pydantic-settings`, `PyYAML` |
| CLI | `typer` |
| Matching | `pyahocorasick` |
| Crypto | `cryptography` (AES-GCM, HKDF, HMAC), `keyring` |
| Storage | `sqlite3` (stdlib), WAL mode |
| NER (extra) | `gliner` and/or `presidio-analyzer` |
| Token estimate for chunking | `tiktoken`-style approximation or chars/4; exactness not required |
| Tests | `pytest`, `pytest-asyncio`, `hypothesis`, `respx` |
| Lint/type | `ruff`, `mypy` |
| CI | GitHub Actions: lint, type, test matrix (3.12, 3.13; ubuntu, macos), pip-audit, build |

## 9. Verification and acceptance

| ID | Test |
|---|---|
| T-01 | **Unit:** normalizers, allocator (structure preservation, collision safety), each regex pattern (positive and negative corpus), span merge. |
| T-02 | **Property (hypothesis):** `restore(sanitize(x)) == x` for text built from random real values; `sanitize` idempotent; `sanitize(restore(y)) == y` for model output; SSE restore yields the same result as non-streaming restore for any random split of deltas. |
| T-03 | **Golden fixtures:** recorded (synthetic) Claude Code request bodies covering system prompt, tools, MCP tool results, subagent, compaction, images, thinking. Expected sanitized output is checked in. |
| T-04 | **Mock upstream:** a local fake Anthropic server that records received bodies and replays scripted SSE streams, including pseudonyms split across deltas, tool calls with escaped characters, pings during held blocks, and errors. |
| T-05 | **Canary leak test (release gate):** a synthetic engagement with ≥ 200 canary values of all types is embedded in prompts, files and tool outputs. After a scripted session through the proxy, **zero** canary values may appear in any upstream-captured byte, audit file or log. |
| T-06 | **E2E with real Claude Code (manual/nightly, opt-in):** Claude Code with a Pro login and with an API key, through the proxy, runs a scripted task that reads a fixture file with canaries and calls a dummy MCP tool. Assert: task succeeds, the MCP tool received real values, the upstream capture contains none. |
| T-07 | **Fail-closed tests:** LLM endpoint down, detector exception, invalid JSON body, vault locked, post-check hit → no upstream request is made (verified with the mock). |
| T-08 | **Detector quality benchmark:** labeled corpus (nmap/NetExec/BloodHound/Burp/Responder style outputs, report prose in English and German). Report precision/recall per detector and type. Regression threshold in CI. |

**Definition of done for v1.0:** all MUST requirements implemented, T-01 to T-05 and T-07 green in CI, T-06 executed and documented, T-08 recall for `ipv4`, `hostname`, `domain`, `email`, `ad_account` ≥ 0.99 on the corpus.

## 10. Deployment with Claude Code (to be documented in `docs/CLAUDE_CODE_SETUP.md`)

`~/.claude/settings.json` or project `.claude/settings.json`:

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://127.0.0.1:8787",
    "ANTHROPIC_CUSTOM_HEADERS": "x-cp-engagement: acme-2026",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"
  }
}
```

- With a Pro/Max login, setting only `ANTHROPIC_BASE_URL` keeps the subscription login as credential; the proxy forwards `Authorization` and `anthropic-beta`.
- Optional hardening: managed settings with `allowedProviders: ["customEndpoint"]` and the proxy URL pinned (Claude Code ≥ 2.1.285). Claude Code then refuses sessions that bypass the proxy.
- Optional network hardening: run Claude Code in a container/namespace whose only egress for API traffic is the proxy.
- Note: Claude Code transcripts in `~/.claude/` contain real values (local, by design).

## 11. Milestones

| M | Content | Exit criterion |
|---|---|---|
| M0 | Repo scaffold, CI, config model, CLI skeleton, `/healthz` | CI green |
| M1 | Transparent pass-through proxy (all FR-P), SSE relay, header policy | Claude Code (Pro login) works through the proxy. **No real data before M3.** |
| M2 | Vault (encryption, normalization, allocator, aliases), vault-exact detector, walker, replace, restore JSON + SSE, block cache | T-01, T-02 green |
| M3 | Regex detectors, allowlist, post-check, fail-closed paths, audit log, `seed`/`scan`/`vault`/`allow` CLI | T-03, T-04, T-05, T-07 green → **first usable version (0.1.0)** |
| M4 | NER detector (extra), thresholds, persisted detection cache (D-46) | T-08 baseline |
| M5 | LLM checker, chunking, LLM results in the persisted cache, `review` CLI | T-08 with LLM, latency numbers documented |
| M6 | Images/documents policy, base64 scanning, thinking verification, `doctor`, Docker, docs, seed-source plugin API + CherryTree reference plugin (separate repo) | **1.0.0** DoD (section 9) |

## 12. Decision log

### 12.1 Fixed

| ID | Decision | Rationale |
|---|---|---|
| D-01 | Python 3.12+ | Best NER/LLM ecosystem, easy contributions. |
| D-02 | v1 detectors: vault-exact, regex, NER, local LLM checker | Layered recall; deterministic layers stay primary. |
| D-03 | New findings: auto-replace and log | No interruption during work; review afterwards with `cproxy review`. |
| D-04 | Restore everywhere (except thinking blocks) | Transparent for Claude Code and MCP tools. Thinking excluded for signature integrity. |
| D-05 | Project scope = proxy only; MCPs and note importers external/plugins | Keeps core small and auditable. |
| D-06 | License Apache-2.0 | Patent grant, business-friendly. Fixed in M0. |
| D-19 | `config.example.yaml` ships exactly the full setup (NER + LLM enabled); **built-in defaults** have `detectors.ner.enabled` and `detectors.llm.enabled` set to `false` | NER needs the `[ner]` extra and the LLM needs a local server. With `on_error: block`, defaults that require them would block every request on a fresh install (NFR-12). |
| D-20 | Config keys added beyond the original example: `listen.shared_secret`, `passthrough_paths`, `log_level`, `vault.unlock`. Env vars `CPROXY_<KEY>` with `__` for nesting (`CPROXY_UPSTREAM__BASE_URL`), lists/maps as JSON. Precedence: env > YAML > defaults. No `.env` file. Missing default config file ⇒ defaults; missing `--config` file ⇒ refuse start | FR-C-01, FR-C-06, FR-P-05, FR-A-05 and FR-E-04 need these keys. |
| D-21 | `upstream.base_url` must be `https`; plain `http` only to a loopback host. No credentials/query/fragment | FR-P-17 (TLS on) while allowing the mock upstream (T-04). |
| D-22 | Config errors never contain input values or user-supplied key names. Only known field names, list indices and placeholders (`<key>`) are shown, plus a "did you mean" hint chosen from valid field names. Unknown config keys are errors | FR-A-02, FR-C-01. A typo in a config could otherwise echo a real value into the terminal. |
| D-23 | *(Amended by D-31.)* M1 "transparent pass-through" vs golden rule 1: content endpoints go through a `Sanitizer` seam. M1's only implementation is an identity pass-through enabled solely by env `CPROXY_UNSAFE_PASSTHROUGH=1` (exact value, logged as a warning). Without it, `/v1/messages` and `count_tokens` answer `503 api_error` and nothing is sent. M2 plugs in the real pipeline; the flag is removed in M3 | Keeps "no code path forwards an unsanitized body" true by default while allowing the M1 exit test with synthetic data. |
| D-24 | Request headers forwarded upstream (allow-list): `anthropic-*`, `authorization`, `x-api-key`, `content-type`, `accept`, `user-agent`, `x-app`, `x-stainless-*`, `x-client-request-id`, plus config `upstream.extra_request_headers`. Others are dropped and their **names** logged once. Header values are never allow-listed (FR-P-06) | Headers travel upstream and can carry data (e.g. custom headers); deny by default. |
| D-25 | Response headers: forward all except hop-by-hop, `content-length`, `content-encoding`, `date`, `server`. Add `x-cp-request-id` | Response headers go only to the local client. The body is decoded and may change size from M2. |
| D-26 | `count_tokens: reject` answers `404 not_found_error` locally. Undecodable or non-object JSON bodies answer `422` (FR-S-12). Upstream connect failure `502`, upstream timeout `504`, mid-stream upstream failure ⇒ SSE `error` event and stream end (NFR-08) | 404 mirrors a provider without the endpoint; Claude Code's fallback on it is still to be verified (Q-04). |
| D-27 | **Case shape.** For case-insensitive types the vault keys on the normalized value. An all-uppercase occurrence gets the all-uppercase pseudonym and restores to the all-uppercase canonical real value; every other occurrence uses lowercase. Round trips (FR-R-06, T-02) are byte-exact for lowercase, uppercase and canonical spellings; mixed-case spellings (e.g. `DC01.acme.local`) restore to the canonical form, and the property tests state this exception | Resolves the conflict between FR-R-03 (case-insensitive restore) and FR-R-06/T-02 (byte-exact round trip) without one vault entry per spelling. |
| D-28 | **Tool names** (`tools[].name`, `tool_use.name`, `tool_choice.name`) are sanitized with a name-safe form of the pseudonym (characters outside `[A-Za-z0-9_-]` become `_`, e.g. `org03_invalid`), tracked in the vault and restored in `tool_use.name` | Tool names must match `^[a-zA-Z0-9_-]{1,64}$`; customer names in MCP server names must not leak. |
| D-29 | **Structural-key exemptions are positional**, not by key name: `type`, `id`, `tool_use_id`, `media_type`, `signature`, `cache_control`, `model`, `role`, `stop_reason` and similar are exempt only at message/block level. Inside `tool_use.input`, `tool_result` content, tool `input_schema` and `metadata` every string is sanitized | A key named `id` inside tool input can hold a real hostname; FR-S-02 read literally would let it through. Stricter than FR-S-02, never looser. |
| D-30 | `cproxy engagement create/list/destroy` are delivered in M2 (seeding stays in M3). D-07 as proposed: random per-engagement data key in the OS keyring; without a keyring, a passphrase (`CPROXY_VAULT_PASSPHRASE` or prompt) unlocks it via scrypt. Thinking blocks pass untouched until M6. The model notice (FR-S-13, Q-01) is the last system block, constant, without `cache_control`. New vault entries may re-sanitize earlier history (cache miss accepted) | The vault needs engagements; correctness over prompt-cache hits. |
| D-31 | *(Done in M2.)* `CPROXY_UNSAFE_PASSTHROUGH` is removed in M2 when the real sanitizer lands (earlier than D-23 planned) | No code path that forwards unsanitized bodies once the pipeline exists. |
| D-32 | D-07 to D-18 are fixed as proposed in 12.2 | Confirmed at the start of M2. |
| D-33 | **Allocation details.** Registrable domain = last two labels, or three when the last two form a known multi-label suffix from a small built-in list (no Public Suffix List download, FR-P-18). A one-label `hostname` is a short host (`hNNNN`); a one-label `domain` is a NetBIOS name (`ORGNN`). `url` seeds register their host (or IP); the path is scanned as text. IPv4 networks of /24 or smaller map inside their host's pseudo /24; larger networks get an aligned block from the upper half of the pool and are **not** linked to their member /24s. Real values inside a pseudonym pool (`ipv4_pool`, `2001:db8::/32`) are refused (FR-V-07) | Keeps the core dependency-free and offline; the /24 rule is what D-09 specifies. |
| D-34 | **Matching rules.** Vault-exact matches need a non-alphanumeric neighbour at each alphanumeric edge (`dc01` does not match in `dc010`); `.` counts as a boundary, so known names inside longer FQDNs are replaced. `secret`, `hash` and `blob` match anywhere, in both directions. Text that already is an issued pseudonym is never re-matched (FR-S-09). Derived aliases skip generic host labels (`www`, `mail`, …) and labels under 3 characters; on alias conflicts the first registration wins. Usernames derived from e-mail/AD accounts that are well-known (`administrator`, `root`, …) or shorter than 3 characters are **not** matched bare, and their bare pseudonym is not restored | Avoids mangling ordinary prose while keeping composite forms protected; keeps FR-R-06 exact. |
| D-35 | **D-28 as implemented:** pseudonyms of values that can occur in a tool name are already name-safe, so tool names are sanitized with the normal pseudonym. If the result would be invalid (characters or > 64 chars), the request is **blocked** (`tool_name`) instead of forwarding the real name. FR-S-04 default `policies.attribution_pattern: ^x-anthropic-billing-header:` (to verify against real Claude Code traffic, Q-04); `null` sanitizes the first block like any other | Fail closed; the attribution pattern is harmless if wrong (the block is then sanitized). |
| D-36 | Pseudonym structure settings (`ipv4_pool`, `ipv4_keep_host_octet`, `domain_suffix`, `alias_short_hostnames`) are frozen into the vault at `engagement create`; later config changes do not affect existing engagements. `pseudonyms.restore` flags stay runtime settings. Request handling in M2 does not write the vault; new findings (FR-D-15) arrive with the regex detector in M3 | FR-V-02: mappings must stay stable for the vault's lifetime. |
| D-37 | **Generic FQDN detection** (FR-D-03): a dotted name is a finding if (a) its registrable domain is already in the vault, (b) it ends in an internal suffix (`.local`, `.lan`, `.corp`, `.internal`, `.intranet`, `.home`, `.ad`, `.priv`, `.private`, `.localdomain`, `.home.arpa`), or (c) its TLD is in the generic set: every two-letter country-code TLD from the vendored IANA list except code-like ones (`py`, `md`, `sh`, `rs`, `pl`, `pm`, `so`, `ml`, `mk`, `id`, `to`, `is`, `do`, `me`, `in`, `cc`, `mo`, `pt`, `tf`, `gs`, `mm`, `ps`, `sc`, `as`, `am`), plus the classic gTLDs (`com`, `net`, `org`, `edu`, `gov`, `mil`, `int`, `biz`) and a few popular new ones (`xyz`, `online`, `cloud`, `tech`, `store`, `shop`). The other ~1,200 new gTLDs are mostly English words that collide with code (`log.info`, `os.name`, `req.host`, `el.style`); names under them are detected only via (a) or seeding. A dotted name directly followed by `(` or `[` is code (`df.at[0]`, `log.info(`) and never a finding. A built-in allowlist covers well-known public domains (subdomains included, except shared-hosting domains such as `github.io` or `sharepoint.com`, whose subdomains belong to customers) | Recall on customer domains without turning `main.py` or `log.info` into hostnames. |
| D-38 | **Hashes by context only:** secretsdump/pwdump lines, NetNTLMv1/v2, `$krb5tgs$`/`$krb5asrep$`/`$DCC2$`, and 32-hex values right after `NTLM`, `NT hash`, `-H`, `-hashes`, `hash:`. Bare 32-hex strings elsewhere are not hashes | MD5 checksums, UUIDs and request ids are common in coding sessions. |
| D-39 | **IPv4:** every address is a finding except loopback (127/8), `0.0.0.0`, `255.255.255.255`, contiguous netmasks, link-local 169.254/16, multicast 224/4, the pseudonym pool and the public resolvers 8.8.8.8, 8.8.4.4, 1.1.1.1, 1.0.0.1, 9.9.9.9. IPv6: everything except `::`, `::1`, fe80::/10, ff00::/8 and `2001:db8::/32` | Customer public IPs are confidential in external tests. |
| D-40 | **Command-line secrets:** values after `--password`, `--pass`, `--pwd`, `-hashes`, `-aesKey` anywhere; `-p`/`-P`/`-w`/`-H`, `-U user%pass`, `/p:` only when the line invokes a known credential tool (netexec/nxc/crackmapexec, impacket scripts, evil-winrm, smbclient, rpcclient, xfreerdp, sqlcmd, mysql, ldapsearch, hydra, certipy, bloodhound-python, kerbrute). `nmap -p` is untouched | Port flags must survive; credentials in tool commands must not leak. |
| D-41 | **M3 mechanics.** (1) New findings are allocated in a first pass over the whole body; the body is then sanitized with the refreshed vault, so a value first seen late in a request is also replaced earlier in it. (2) Text inside a pseudonym namespace (`.invalid`, pool ranges, `02:00:00` MACs, `SECRET-NNNN`-style tokens) is never a finding. (3) Post-check = vault-exact + regex; any remaining hit blocks the request (422). (4) Audit JSONL per engagement and day under `$XDG_STATE_HOME/confidential-proxy/<engagement>/audit/`, sanitized captures gzip-compressed under `captures/`, both pruned after `retention_days`; a log filter masks vault values in log records. (5) `seed import` reads TXT (`value` or `type: value`), CSV (`type,value`) and YAML (`[{type, value}]` or `{type: [values]}`); untyped values are typed by the detectors, else `generic`. (6) `scan` and `vault list` print real values only with `--reveal`; `scan` never writes. (7) `engagement export/import` uses one encrypted file protected by its own passphrase. (8) T-05 seeds canaries of types no M3 detector can find (persons, organisations, bare short names) and leaves regex-detectable canaries unseeded. (9) Consequence of (2) and FR-S-09: text that is an issued pseudonym or lies in a pseudonym namespace is never allocated, so FR-V-07's "block on collision" can only trigger through seeding (which refuses such values) | Recorded at the start of M3. |
| D-42 | **M3 implementation details.** netexec success lines (`[+] DOMAIN\user:secret`) yield the secret (or NT hash); `-u`/`/u:`/`-U user%pass` on credential-tool lines yield usernames (well-known accounts excepted). `cproxy allow` on a value not yet in the vault stores only that value (pseudonym `ALLOWED-NNNN`, no parents or aliases); allowlisted values mask overlapping matches like pseudonyms do. More generic host labels (`build`, `ci`, `backup`, `db`, …) never become bare aliases. Regex scanning is triggered by literals (`.`, `@`, `\`, keywords) and results are memoized per request; block hashes use `marshal` format 2 and cached blocks keep their JSON encoding. Measured (1.1 MB / ~200k tokens, 464 entries): warm 27 ms, fully new content 1.6 s | NFR-05; real tool output. |
| D-43 | **NER backend:** GLiNER (`urchade/gliner_multi_pii-v1`, English and German) is the default; Presidio stays a configurable alternative. `cproxy ner download` fetches the model once into the data directory; the proxy loads it strictly offline (no Hugging Face access at runtime, FR-P-18) and refuses to enable NER if the model is missing | Best name recall for EN/DE; network access only on an explicit user command. |
| D-44 | **`location` type** (resolves Q-03): new pseudonym type `location`, format `LOC-NNNN`, restorable by default. NER detects `person` and `org` by default; `location` is opt-in via `detectors.ner.types` | City and site names in tool output are rarely confidential and often noise. |
| D-45 | **NER scope:** NER runs only on prose-like strings (user prompts, assistant text, tool results with mostly words and low symbol density), not on code, JSON or tabular tool output, where the vault and regex detectors cover hosts, IPs and accounts | NER mislabels code identifiers and product names as persons or organisations. |
| D-46 | **Persisted detection cache** (FR-D-13) moves from M5 to M4: "block scanned and its findings stored", per engagement, content hash and detector-set version, persisted in the vault DB, so a proxy restart does not rescan a long session with NER | NER on CPU makes a full rescan take minutes. |
| D-47 | **NER mechanics:** runs in a worker thread with a timeout; `detectors.ner.on_error: block` (default, fail closed) or `degrade` (log and continue without NER), mirroring FR-D-12. Thresholds per type (FR-D-16, e.g. person 0.6, org 0.7); spans below threshold are ignored and logged as type plus keyed hash. NER sees text with vault and regex spans masked (FR-D-01). Allowlist applies, plus built-in common vendor/product names. T-08: synthetic labelled corpus (nmap, NetExec, BloodHound, Burp, Responder, EN/DE report prose) with a benchmark script; CI enforces regex precision/recall, NER results are a recorded local baseline (torch and the model are too heavy for every CI run) | Recorded at the start of M4. |
| D-48 | **Complete detection before replacement** (fix in 0.1.1, refines D-41). Pass 1 repeats until storing new findings no longer changes what the detector recognises (at most 10 rounds, then the request is blocked). Cached scan and replacement results are only valid for the detector state that produced them (known domains, allowlist, patterns). A finding without a vault entry blocks the request already before replacement, because afterwards a neighbouring fresh pseudonym would hide the leftover from the post-check | In 0.1.0, `corp\user` or `host.corp.info` seen before the domain was known was only partly replaced: user name and host label were sent in clear. |
| D-49 | **NER as implemented** (refines D-46, D-47). NER runs on the original text in chunks of at most 400 characters that end at paragraphs; findings already covered by the vault or regex stages are dropped afterwards. This replaces masking before the scan: results depend only on the text, so they stay cached when the vault grows. The cache holds the findings per chunk, encrypted, so threshold and allowlist changes need no new scan. System prompt, tool definitions and tool inputs are not scanned by NER. A timeout answers `503 ner_timeout`; finished chunks are kept and the retry continues. Titles and articles are removed from names; a full name also registers its surname. Detected names that are ordinary words (*Will*, *Beat*) only match capitalised. A name wrapped over a line break matches like one with a space and restores with a space. `org` needs a score of 0.8, everything else 0.6 | Measured on the T-08 corpus; GLiNER reaches about 3 KB/s on a laptop CPU, and int8 quantization lost all findings. |
| D-50 | **Regex gaps found by T-08**, closed in 0.2.0: dump lines behind netexec's column prefix, machine and domain names that netexec, nmap and Responder label as such, session cookies, `Passwort`/`Kennwort`/`pw`, `svc_*` accounts, URL passwords without a user; browser versions are no longer IPs. **Benchmark sets:** the main corpus may be used for tuning; `corpus/holdout` must not be. First holdout measurement, before any change based on it: recall 0.83, precision 1.00 with GLiNER (0.56 and 1.00 with regex only). Known gaps there: bare user names (`username:`, `User Id=`, `C:\Users\…`) and the `ipconfig` host name | Numbers from a corpus used for tuning are too optimistic. |

### 12.2 Formerly open, now fixed as proposed (D-32)

| ID | Question | Proposed default |
|---|---|---|
| D-07 | Vault encryption | Field-level AES-256-GCM + HMAC index; key in OS keyring, fallback passphrase (scrypt) |
| D-08 | Engagement selection | Header `x-cp-engagement` through `ANTHROPIC_CUSTOM_HEADERS` |
| D-09 | IPv4 pseudonyms | Pool `240.0.0.0/4`, subnet-preserving, keep host octet |
| D-10 | Domain suffix | Replace public suffix with `.invalid` (also for `.local`) |
| D-11 | Images/documents | `strip` with notice |
| D-12 | Model notice system block | On |
| D-13 | Capture sanitized bodies | On, 30 days |
| D-14 | LLM checker failure | `block` (fail closed) |
| D-15 | Web stack | Starlette + uvicorn + httpx |
| D-16 | CLI name | `cproxy` |
| D-17 | Default LLM model in example config | A mid-size Qwen model through Ollama; any OpenAI-compatible model works |
| D-18 | Short-hostname and NetBIOS aliases | On |

### 12.3 Open questions (raised in M0, to resolve in the named milestone)

| ID | Question | Milestone |
|---|---|---|
| Q-01 | *Resolved by D-30.* FR-S-13 appends the model notice after the system block that carries Claude Code's last `cache_control` marker. | M2/M3 |
| Q-02 | FR-S-05 keeps thinking-block hashes in memory. After a restart, every historic thinking block is scanned detect-only and dropped on any finding. Persist the hashes in the vault DB like FR-D-13? | M6 |
| Q-03 | *Resolved by D-44.* FR-D-05 names `location` as an NER type, but section 6.3.1 has no `location` pseudonym type. Map to `generic`, or add `location`? | M4 |
| Q-04 | Claude Code behaviour assumed by FR-P-02 (`count_tokens` reject ⇒ estimate), FR-S-05 (missing thinking tolerated) and the versions in NFR-09/section 10 must be verified against a real Claude Code. | M1/M6 |

## 13. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Missed detection (unknown names, encodings, images) | Leak | Layered detectors, seeding, image strip, base64 scan, canary tests, sanitized-body capture for review |
| Claude Code protocol changes | Breakage | Open-list forwarding, deny-by-default walker, nightly E2E against latest Claude Code |
| Thinking signature mismatch | 400 errors | Never modify thinking; hash verification; Claude Code retries without thinking |
| Over-redaction (false positives) | Worse model answers | Allowlist, `cproxy allow`, per-detector thresholds, benchmark precision |
| LLM-checker latency on long new tool outputs | Slow turns | Block cache, chunk concurrency, `degrade` option, NER pre-filter |
| Prompt injection against LLM checker | Missed finding | Additive-only design (FR-D-14), deterministic layers first |
| Vault key compromise | Full de-pseudonymization | Keyring, file permissions, `engagement destroy`, short retention |
| Model confused by reserved IPs/`.invalid` | Odd suggestions | Model notice (FR-S-13) |
