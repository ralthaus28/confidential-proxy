# Configuration reference

## Sources and precedence

1. **Environment variables** `CPROXY_*` (highest). Nested keys are joined with a double
   underscore: `CPROXY_UPSTREAM__BASE_URL`, `CPROXY_DETECTORS__LLM__ON_ERROR`. Lists and
   mappings are given as JSON: `CPROXY_ALLOWLIST__VALUES='["example.org"]'`.
2. **YAML file**: the file given with `--config`, or else
   `$XDG_CONFIG_HOME/confidential-proxy/config.yaml` (`~/.config/...` if unset).
3. **Built-in defaults**.

A file passed with `--config` must exist. If the default file is missing, the built-in
defaults apply. Unknown keys and invalid values make `cproxy serve` refuse to start
(exit code 1). Error messages name the key, never the offending value.

`.env` files and secret directories are **not** read.

### Environment variables outside the config model

| Variable | Effect |
|---|---|
| `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` | Outbound proxy for the upstream connection (FR-P-17). |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Custom CA bundle for the upstream connection. TLS verification cannot be turned off. |
| `CPROXY_EXPORT_PASSPHRASE` | Passphrase for `cproxy engagement export/import` files (prompted if unset). |
| `CPROXY_VAULT_PASSPHRASE` | Passphrase for passphrase-protected vaults (`engagement create --passphrase`, or keyring fallback). Without it, `cproxy serve` prompts at startup when stdin is a terminal; with `vault.unlock: lazy` it is required. |

## Header policy

Request headers forwarded upstream, byte-for-byte and in order (FR-P-06, FR-P-07, D-24):
`anthropic-*`, `authorization`, `x-api-key`, `content-type`, `accept`, `user-agent`, `x-app`,
`x-stainless-*`, `x-client-request-id`, plus `upstream.extra_request_headers`. `x-claude-code-*`
only with `policies.forward_hint_headers`. `x-cp-*` headers are consumed by the proxy and never
forwarded. Every other header is dropped; each dropped name is logged once (never its value).

Response headers are passed back unchanged except hop-by-hop headers, `content-length`,
`content-encoding` (the proxy decodes the body), `date` and `server` (D-25). Every response
carries `x-cp-request-id` for correlation with the proxy log.

## Keys

| Key | Default | Description |
|---|---|---|
| `listen.host` | `127.0.0.1` | Bind address. A non-loopback address requires `listen.shared_secret` (FR-P-16). |
| `listen.port` | `8787` | Bind port. |
| `listen.shared_secret` | `null` | If set, clients must send header `x-cp-token` (FR-C-06; enforced from M1). |
| `upstream.base_url` | `https://api.anthropic.com` | Upstream API. Must be `https`; plain `http` only to a loopback host (D-21). No credentials, query or fragment. |
| `upstream.timeout_s` | `600` | Upstream timeout in seconds (connect timeout is capped at 30). |
| `upstream.extra_request_headers` | `[]` | Additional request header names forwarded upstream (D-24). Proxy-managed headers (`x-cp-*`, `host`, `content-length`, hop-by-hop) are refused. |
| `default_engagement` | `null` | Engagement used when the `x-cp-engagement` header is missing. `null` = reject such requests (FR-E-02). Names: `[a-z0-9][a-z0-9_-]{0,63}`. |
| `passthrough_paths` | `[]` | Extra paths forwarded **without sanitization**, body included. Exact paths of letters, digits and `._~/-`; built-in routes cannot be overridden. Everything not served is answered with 404 (FR-P-05). |
| `log_level` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `policies.images` | `strip` | `strip`, `pass` or `block` for image/document blocks (FR-S-06). |
| `policies.count_tokens` | `sanitize` | `sanitize` or `reject` for `/v1/messages/count_tokens` (FR-P-02). |
| `policies.model_notice` | `true` | Append the constant pseudonym notice as the last system block (FR-S-13). |
| `policies.forward_hint_headers` | `false` | Forward `x-claude-code-*` headers (FR-P-09). |
| `policies.attribution_pattern` | `^x-anthropic-billing-header:` | Regex; a first system block whose text matches is forwarded byte-identical (FR-S-04). `null` sanitizes it like any other block. |
| `detectors.regex.enabled` | `true` | Regex detector (FR-D-03): IPv4/IPv6/CIDR, MAC, domains and hosts (D-37), e-mail/UPN, `DOMAIN\user`, password assignments, CLI credentials (D-40), JWT/PEM/cloud keys, hashes by context (D-38). New findings are stored in the vault automatically (D-03). |
| `detectors.regex.extra_patterns` | `[]` | List of `{pattern, type, name?}` (FR-D-04). `type` is one of the pseudonym types below. |
| `detectors.ner.enabled` | `false` | Finds names of people and organisations in prose (D-45). Needs the `[ner]` extra and `cproxy ner download`; `cproxy serve` refuses to start without them. |
| `detectors.ner.backend` | `gliner` | `gliner`, or `presidio` (extra `[presidio]`; finds as much, but with many more false positives). |
| `detectors.ner.model` | `urchade/gliner_multi_pii-v1` | GLiNER model fetched by `cproxy ner download` into `<vault.data_dir>/_models/`. Loaded from disk only. |
| `detectors.ner.types` | `[person, org]` | Any of `person`, `org`, `location`. |
| `detectors.ner.threshold` | `0.6` | Minimum score, 0.0 to 1.0. Findings from 0.3 up to it are listed in the audit log as type, keyed hash and score. |
| `detectors.ner.thresholds` | `{}` | Per type, e.g. `{org: 0.9}`. `org` uses at least 0.8 unless set here. |
| `detectors.ner.timeout_s` | `120` | Per request. After a timeout, a retry continues where the scan stopped. |
| `detectors.ner.on_error` | `block` | `block` (fail closed) or `degrade`: continue without new NER findings. |
| `detectors.ner.presidio_models` | `{en: en_core_web_lg, de: de_core_news_lg}` | spaCy packages per language; must be installed. |
| `detectors.llm.enabled` | `false` | **No effect before M5.** Local LLM checker; needs an OpenAI-compatible server (D-19). |
| `detectors.llm.base_url` | `http://127.0.0.1:11434/v1` | Endpoint. |
| `detectors.llm.model` | `qwen3:14b` | Model name. |
| `detectors.llm.timeout_s` | `60` | Seconds. |
| `detectors.llm.concurrency` | `2` | ≥ 1. |
| `detectors.llm.chunk_tokens` | `2000` | ≥ 1. |
| `detectors.llm.overlap_tokens` | `200` | Must be smaller than `chunk_tokens`. |
| `detectors.llm.on_error` | `block` | `block` (fail closed) or `degrade` (D-14). |
| `pseudonyms.ipv4_pool` | `240.0.0.0/4` | Pool for IPv4 pseudonyms; at least a /16. Lower half: hosts and /24s; upper half: networks larger than /24 (D-33). |
| `pseudonyms.ipv4_keep_host_octet` | `true` | Keep the last octet (D-09). |
| `pseudonyms.domain_suffix` | `invalid` | Suffix for pseudo domains (D-10). |
| `pseudonyms.alias_short_hostnames` | `true` | Register short-hostname and NetBIOS aliases (D-18). |
| `pseudonyms.restore` | `{}` | Per-type restore flag, e.g. `{secret: false}`. Unlisted types restore (FR-V-10). |
| `allowlist.values` | `[]` | Exact values never replaced (FR-C-04), case-insensitive. Added to the built-in list (Anthropic and RFC example hosts, `localhost`, well-known public domains, loopback/link-local/multicast/netmask IPs, public resolvers, empty LM/NT hashes, CVE/CWE ids). |
| `allowlist.patterns` | `[]` | Regular expressions (full match) never replaced. |
| `audit.capture_sanitized_bodies` | `true` | Store sanitized bodies as sent upstream (FR-A-03). |
| `audit.retention_days` | `30` | Retention for captures and audit files (pruned at start-up and hourly). |
| `audit.dir` | `$XDG_STATE_HOME/confidential-proxy` | `<engagement>/audit/YYYY-MM-DD.jsonl`, `<engagement>/captures/YYYY-MM-DD/<request-id>.json.gz`; requests without a valid engagement go to `_proxy/`. Files 0600, directories 0700. Records contain pseudonyms, types, counts and timings, never real values (FR-A-01). |
| `vault.unlock` | `startup` | `startup` or `lazy`: when vault keys are unlocked (FR-E-04). A locked vault rejects its requests with `503`. |
| `vault.data_dir` | `$XDG_DATA_HOME/confidential-proxy` | Engagement directories (`<data_dir>/<engagement>/vault.db`, mode 0700/0600). |

The four structural `pseudonyms.*` settings (`ipv4_pool`, `ipv4_keep_host_octet`,
`domain_suffix`, `alias_short_hostnames`) are stored in each vault when the engagement is
created and cannot change afterwards (D-36). `pseudonyms.restore` applies at runtime.

Pseudonym types: `ipv4`, `ipv4_cidr`, `ipv6`, `domain`, `hostname`, `url`, `email`, `upn`,
`ad_account`, `username`, `org`, `person`, `location`, `mac`, `secret`, `hash`, `blob`, `generic`.

## Per-engagement overrides (FR-C-02)

`<vault.data_dir>/<engagement>/engagement.yaml` adds to the global settings and is reloaded
when it changes. An invalid file blocks that engagement's requests (fail closed).

```yaml
allowlist:
  values: [build.acme.local]
  patterns: ['.*\.cdn\.acme\.com']
extra_patterns:
  - { pattern: 'ACME-\d{6}', type: generic, name: ticket ids }
```

## Example

[`config.example.yaml`](../config.example.yaml) shows the full setup with NER and the LLM
checker enabled. Without the `[ner]` extra or a local LLM server, set their `enabled` to
`false`, or the corresponding requests will be blocked.
