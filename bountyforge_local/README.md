# BountyForge v2 — Architecture & Runbook

## Overview

BountyForge v2 is a two-machine, fully-automated bug-bounty recon pipeline.  A
**local Mac** (your workstation) intercepts browser/tool traffic through Burp
Suite and bridges newly discovered in-scope endpoints to a **remote VPS**
(`scanner.example.com`) where the heavy-lifting scanning happens.

```
┌─────────────────────────────────┐         SSH         ┌────────────────────────────────┐
│         LOCAL MAC               │  ─────────────────▶  │   scanner.example.com (VPS)  │
│                                 │                       │                                │
│  Browser / tools                │                       │  ~/queue/targets.txt           │
│      │ HTTP traffic             │                       │      │                         │
│      ▼                          │                       │      ▼                         │
│  Burp Suite Pro (proxy :8080)   │                       │  bountyforge-runner            │
│      │ MCP plugin               │                       │  (nuclei / ffuf / custom)      │
│      ▼                          │                       │      │                         │
│  MCP SSE server :9876           │                       │      ▼                         │
│      │ mcp Python SDK           │                       │  ~/results/                    │
│      ▼                          │                       │                                │
│  burp_bridge.py  ◀── cron/      │                       │                                │
│  ~/.bountyforge_bridge/         │                       │                                │
│    seen.json                    │                       │                                │
│    bridge.log                   │                       │                                │
└─────────────────────────────────┘                       └────────────────────────────────┘
```

---

## Components

### 1. Burp Suite Pro (local Mac)

| Detail | Value |
|--------|-------|
| Proxy port | `8080` (default) |
| MCP plugin | installed and listening on `127.0.0.1:9876` |
| MCP transport | SSE (Server-Sent Events) at `http://127.0.0.1:9876/` |

The Burp MCP plugin exposes Burp's internal Java API over the
[Model Context Protocol](https://modelcontextprotocol.io).  The key tool used
by the bridge is `get_proxy_http_history`, which returns an array of intercepted
request/response pairs.

### 2. `burp_bridge.py` (local Mac — this repo)

The bridge script is the **glue layer**.  Its responsibilities:

| Responsibility | Implementation |
|---------------|----------------|
| Connect to Burp MCP | `mcp.client.sse.sse_client` + `mcp.client.session.ClientSession` |
| Poll proxy history | `get_proxy_http_history` called every 60 s (configurable) |
| Extract endpoints | parse `host` + `request.path` from each history entry |
| Scope filtering | `fnmatch` against the `SCOPE` list at the top of the file |
| Deduplication | `~/.bountyforge_bridge/seen.json` (persisted across restarts) |
| Ship targets | `ssh scanner.example.com 'echo TARGET >> ~/queue/targets.txt'` |
| Logging | `~/.bountyforge_bridge/bridge.log` + stdout |

**Target format shipped via SSH:**
```
<host><path> h1 --confirm-authorized
```
Example: `api.shopify.com/admin/api/2024-01 h1 --confirm-authorized`

### 3. Remote VPS (`scanner.example.com`)

The VPS runs a separate process (e.g. a systemd service or screen session) that
watches `~/queue/targets.txt` and dispatches scanning tools against each line.
The `h1 --confirm-authorized` suffix signals:
- `h1` → HackerOne programme context
- `--confirm-authorized` → operator has confirmed the target is in-scope and
  testing is authorised

---

## Directory Layout

```
~/bountyforge_local/          ← this repo (local Mac)
├── burp_bridge.py            ← main bridge script
└── README.md                 ← this file

~/.bountyforge_bridge/        ← runtime state (auto-created)
├── seen.json                 ← dedup set of "host+path" strings
└── bridge.log                ← structured log file
```

---

## Quick Start

### Prerequisites

```bash
# 1. mcp Python SDK
pip install mcp
# or
uv pip install mcp

# 2. Burp Suite Pro with MCP plugin installed and active
#    Verify: curl -s http://127.0.0.1:9876/  (should respond)

# 3. SSH key-based auth to scanner.example.com (no password prompt)
ssh-copy-id scanner.example.com
```

### Run once (manual / cron-style)

```bash
python ~/bountyforge_local/burp_bridge.py --once
```

### Run as a long-lived daemon

```bash
python ~/bountyforge_local/burp_bridge.py --daemon
```

### Add extra scope patterns at runtime

```bash
python ~/bountyforge_local/burp_bridge.py \
    --scope "*.myprogram.com" \
    --scope "api.myprogram.com" \
    --daemon
```

### Override remote host or poll interval

```bash
python ~/bountyforge_local/burp_bridge.py \
    --remote-host staging-vps.example.com \
    --interval 120 \
    --daemon
```

---

## Scope Configuration

Edit the `SCOPE` list near the top of `burp_bridge.py`.  Entries are
[`fnmatch`](https://docs.python.org/3/library/fnmatch.html) glob patterns
matched case-insensitively against the **hostname** of each intercepted request.

```python
SCOPE: list[str] = [
    "*.shopify.com",
    "shopify.com",
    "*.gitlab.com",
    "gitlab.com",
    # …add more programmes…
]
```

Alternatively, pass `--scope PATTERN` on the command line to add patterns
without editing the file (useful for per-session or per-engagement overrides).

---

## Running via `launchd` (auto-start on Mac login)

Create `~/Library/LaunchAgents/com.bountyforge.bridge.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
    "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.bountyforge.bridge</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/python3</string>
        <string>/Users/YOUR_USER/bountyforge_local/burp_bridge.py</string>
        <string>--daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/Users/YOUR_USER/.bountyforge_bridge/launchd.log</string>
    <key>StandardErrorPath</key>
    <string>/Users/YOUR_USER/.bountyforge_bridge/launchd.err</string>
</dict>
</plist>
```

```bash
launchctl load ~/Library/LaunchAgents/com.bountyforge.bridge.plist
```

---

## VPS Queue Consumer (example)

A minimal consumer script to run on `scanner.example.com`:

```bash
#!/usr/bin/env bash
# ~/bin/queue_runner.sh
# Reads targets one-by-one from ~/queue/targets.txt and scans them.

QUEUE=~/queue/targets.txt
DONE=~/queue/targets.done
RESULTS=~/results

mkdir -p ~/queue "$RESULTS"
touch "$QUEUE"

while true; do
    # Read first line
    target=$(head -n1 "$QUEUE" 2>/dev/null)
    if [[ -z "$target" ]]; then
        sleep 5
        continue
    fi

    host=$(echo "$target" | awk '{print $1}')
    echo "[$(date -u +%FT%T)] Scanning: $host"

    # Run your toolchain here, e.g.:
    nuclei -u "https://$host" -o "$RESULTS/${host//\//_}.txt" 2>/dev/null
    # httpx, ffuf, etc.

    # Pop the processed line
    echo "$target" >> "$DONE"
    sed -i '1d' "$QUEUE"
done
```

```bash
# Start in a detached screen session
screen -dmS bountyforge ~/bin/queue_runner.sh
```

---

## Data Flow (step-by-step)

```
1.  You browse targets in Chrome/Firefox with Burp as the proxy.
2.  Burp intercepts every HTTP/S request → stored in Proxy History.
3.  burp_bridge.py polls Burp MCP every 60 s:
      a. Calls get_proxy_http_history (up to 500 entries).
      b. Extracts unique (host, path) pairs.
      c. Checks each against the SCOPE fnmatch list.
      d. Skips any host+path already in seen.json.
4.  For each new in-scope endpoint:
      a. SSH to scanner.example.com.
      b. Appends "host/path h1 --confirm-authorized" to ~/queue/targets.txt.
      c. Adds to seen.json (persists across restarts).
      d. Logs to bridge.log.
5.  The VPS queue runner picks up new lines and fires scanning tools.
6.  Results accumulate in ~/results/ on the VPS.
```

---

## Deduplication Logic

`~/.bountyforge_bridge/seen.json` stores a **sorted JSON array** of strings
with the form `"<host><path>"` (e.g. `"api.shopify.com/admin/api/2024-01"`).
The query-string is stripped from the path key so
`/search?q=foo` and `/search?q=bar` both map to `/search`.

On startup the bridge loads the file; on each successful SSH delivery the set
is updated and the file is rewritten atomically (write to `.tmp`, then
`rename`).

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---------|-------------|-----|
| `mcp SDK not found` | SDK not installed | `pip install mcp` |
| `Failed to fetch proxy history` | Burp MCP plugin not running or wrong port | Check `http://127.0.0.1:9876/` is reachable |
| SSH hangs / times out | No key-based auth configured | `ssh-copy-id scanner.example.com` |
| All endpoints skipped as out-of-scope | SCOPE list too narrow | Add patterns with `--scope` or edit `SCOPE` in the script |
| `seen.json` keeps growing | Expected — it's your dedup history | Prune with `echo '[]' > ~/.bountyforge_bridge/seen.json` to reset |

---

## Security Notes

- **Only authorised targets** — the `--confirm-authorized` flag is a reminder,
  not a safety net.  Always verify each programme's scope before scanning.
- The bridge uses `ssh -o BatchMode=yes` — it will never fall back to a
  password prompt; configure key-based auth first.
- `seen.json` may contain sensitive host/path information — keep
  `~/.bountyforge_bridge/` private (`chmod 700`).

---

## Licence

Internal tooling — not for public distribution.  Use responsibly and only
against programmes where you have explicit authorisation.
