# Using confidential-proxy with Claude Code

> **Version 0.1.0:** seed what you know (see the README workflow) before the first
> session; names of people and organisations are not detected automatically yet (M4).

## 1. Create an engagement and start the proxy

```bash
uv run cproxy engagement create demo      # key in the OS keyring; --passphrase to use one
uv run cproxy serve --config config.yaml
```

Requests must name an existing engagement through the `x-cp-engagement` header (below) or
`default_engagement`. Unknown engagements are rejected with `400`, locked vaults with `503`.

## 2. Point Claude Code at the proxy

In `~/.claude/settings.json` or the project's `.claude/settings.json`:

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://127.0.0.1:8787",
    "ANTHROPIC_CUSTOM_HEADERS": "x-cp-engagement: demo",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"
  }
}
```

- **Pro/Max login:** with only `ANTHROPIC_BASE_URL` set, Claude Code keeps using your
  subscription login. The proxy forwards `Authorization` and `anthropic-beta` unchanged.
- **API key:** `x-api-key` is forwarded unchanged.
- **Shared secret** (`listen.shared_secret`): add a second line to the custom headers:
  `"x-cp-engagement: demo\nx-cp-token: <secret>"`.

Traffic that does not use `ANTHROPIC_BASE_URL` (OAuth token refresh, account calls,
telemetry if not disabled) does not pass through the proxy.

Optional hardening: pin the proxy URL in managed settings (`allowedProviders:
["customEndpoint"]`), so Claude Code refuses sessions that bypass the proxy, and run Claude
Code in a container or network namespace whose only API egress is the proxy. Claude Code's
transcripts under `~/.claude/` contain real values; that is local and by design.

## 3. M1 acceptance test (synthetic data only)

Run this in an empty scratch directory containing only made-up files.

```bash
mkdir -p /tmp/cproxy-m1 && cd /tmp/cproxy-m1
printf 'demo file for the proxy test\n' > notes.txt
```

Proxy terminal:

```bash
uv run cproxy engagement create demo
CPROXY_DEFAULT_ENGAGEMENT=demo uv run cproxy serve
```

Claude Code terminal, logged in with Pro/Max, `ANTHROPIC_BASE_URL` set as above:

| # | Action | Expect |
|---|---|---|
| 1 | Start `claude`, ask a short question | Streaming answer; proxy log line `POST /v1/messages -> 200` |
| 2 | Ask it to read `notes.txt` and run `ls` | Tool calls work |
| 3 | Continue 3 to 4 turns | No errors; answers keep context |
| 4 | Ask a task that spawns a subagent | Works |
| 5 | Run `/compact` | Works |
| 6 | Enable extended thinking for one turn | Works |
| 7 | Stop the proxy, send a message, restart the proxy | Claude Code shows a connection error, then recovers |

After the session, check `~/.local/state/confidential-proxy/demo/captures/` (gzip JSON): it
holds exactly what was sent upstream. Its first system block shows whether the attribution
pattern (`policies.attribution_pattern`, Q-04) matches your Claude Code version.

Afterwards, please send back the proxy log lines `dropping request header not in forward
policy: ...`. They show which headers Claude Code sends that the allow-list (D-24) drops.
None of them should matter for the session to work.

Also worth noting (open question Q-04): your Claude Code version (`claude --version`), and
whether a run with `CPROXY_POLICIES__COUNT_TOKENS=reject` still works normally.
