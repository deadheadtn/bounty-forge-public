#!/usr/bin/env python3
"""
burp_bridge.py — BountyForge v2 Local Bridge
=============================================
Runs on the local Mac, polls Burp Suite MCP (http://127.0.0.1:9876/) for
proxy history, matches discovered endpoints against a configurable bug-bounty
scope list, and ships new in-scope targets to your remote scanner host via SSH.

Usage:
    python burp_bridge.py --once            # single poll then exit
    python burp_bridge.py --daemon          # loop forever (60 s interval)
    python burp_bridge.py --scope "*.example.com" --daemon
    python burp_bridge.py --help
"""

import argparse
import asyncio
import fnmatch
import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# ──────────────────────────────────────────────────────────────────────────────
# CONFIGURATION — edit these to match your active bug-bounty programmes
# ──────────────────────────────────────────────────────────────────────────────

# Patterns are fnmatch-style host globs (case-insensitive).
# A target is in-scope when its host matches ANY pattern in this list.
SCOPE: list[str] = [
    # ── HackerOne programmes ──────────────────────────────────────────────────
    "*.hackerone.com",
    "*.security.yahoo.com",
    "*.shopify.com",
    "shopify.com",
    "*.uber.com",
    "*.gitlab.com",
    "gitlab.com",
    "*.twitter.com",
    "twitter.com",
    "*.x.com",
    "*.dropbox.com",
    "dropbox.com",
    "*.coinbase.com",
    "coinbase.com",
    "*.github.com",
    "github.com",
    "*.slack.com",
    "*.stripe.com",
    "stripe.com",
    # ── Bugcrowd programmes ───────────────────────────────────────────────────
    "*.tesla.com",
    "*.netgear.com",
    "*.bugcrowd.com",
    "*.instructure.com",
    "*.hipchat.com",
    "*.atlassian.com",
    "atlassian.com",
    "*.bitbucket.org",
    "bitbucket.org",
    "*.crowdstrike.com",
    "crowdstrike.com",
    "*.twilio.com",
    "twilio.com",
    "*.mastercard.com",
    # ── Add your own below ────────────────────────────────────────────────────
]

# Remote SSH host — override via BOUNTY_FORGE_HOST env var
REMOTE_HOST: str = os.environ.get("BOUNTY_FORGE_HOST", "scanner.example.com")
REMOTE_QUEUE_FILE: str = "~/queue/targets.txt"

# Burp MCP SSE endpoint
BURP_SSE_URL: str = "http://127.0.0.1:9876/"

# How many history items to fetch per poll (Burp MCP supports offset+count)
HISTORY_FETCH_COUNT: int = 500

# Poll interval when running in --daemon mode (seconds)
POLL_INTERVAL: int = 60

# Local state/log directory
BRIDGE_DIR: Path = Path.home() / ".bountyforge_bridge"
SEEN_FILE: Path = BRIDGE_DIR / "seen.json"
LOG_FILE: Path = BRIDGE_DIR / "bridge.log"

# ──────────────────────────────────────────────────────────────────────────────
# MCP SDK imports (same pattern as burp_mcp.py reference)
# ──────────────────────────────────────────────────────────────────────────────
try:
    from mcp.client.session import ClientSession
    from mcp.client.sse import sse_client
except ImportError as _e:  # noqa: F841
    print(
        "[burp_bridge] ERROR: mcp Python SDK not found.\n"
        "  Install with: pip install mcp\n"
        "  or: uv pip install mcp",
        file=sys.stderr,
    )
    sys.exit(1)

# ──────────────────────────────────────────────────────────────────────────────
# Logging setup
# ──────────────────────────────────────────────────────────────────────────────

def setup_logging() -> logging.Logger:
    BRIDGE_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("burp_bridge")
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%dT%H:%M:%S")

    fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    return logger


log = setup_logging()

# ──────────────────────────────────────────────────────────────────────────────
# Seen-set persistence
# ──────────────────────────────────────────────────────────────────────────────

def load_seen() -> set[str]:
    """Load the dedup set from disk. Returns an empty set on first run."""
    BRIDGE_DIR.mkdir(parents=True, exist_ok=True)
    if SEEN_FILE.exists():
        try:
            data = json.loads(SEEN_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return set(data)
        except Exception as exc:
            log.warning("Could not parse seen.json (%s) — starting fresh.", exc)
    return set()


def save_seen(seen: set[str]) -> None:
    """Persist the dedup set atomically."""
    BRIDGE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = SEEN_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(sorted(seen), indent=2), encoding="utf-8")
    tmp.replace(SEEN_FILE)


# ──────────────────────────────────────────────────────────────────────────────
# Scope matching
# ──────────────────────────────────────────────────────────────────────────────

def is_in_scope(host: str, scope_patterns: list[str]) -> bool:
    """Return True if *host* matches any pattern in *scope_patterns*."""
    host_lower = host.lower()
    for pat in scope_patterns:
        if fnmatch.fnmatch(host_lower, pat.lower()):
            return True
    return False


# ──────────────────────────────────────────────────────────────────────────────
# MCP session helpers (mirrored from burp_mcp.py reference)
# ──────────────────────────────────────────────────────────────────────────────

async def open_session(sse_url: str):
    """Open an MCP SSE session and return (streams_cm, session_cm, session)."""
    streams_cm = sse_client(sse_url)
    streams = await streams_cm.__aenter__()
    read_stream, write_stream = streams
    session_cm = ClientSession(read_stream, write_stream)
    session = await session_cm.__aenter__()
    try:
        await session.initialize()
        return streams_cm, session_cm, session
    except Exception:
        await session_cm.__aexit__(*sys.exc_info())
        await streams_cm.__aexit__(*sys.exc_info())
        raise


async def close_session(streams_cm, session_cm) -> None:
    await session_cm.__aexit__(None, None, None)
    await streams_cm.__aexit__(None, None, None)


def dump_content_item(item: Any) -> Any:
    """Normalise an MCP content item to a plain dict."""
    if hasattr(item, "model_dump"):
        try:
            return item.model_dump()
        except Exception:
            pass
    if isinstance(item, dict):
        return item
    out: dict[str, Any] = {"type": getattr(item, "type", type(item).__name__)}
    for key in ("text", "data", "mimeType", "uri", "annotations", "meta"):
        if hasattr(item, key):
            out[key] = getattr(item, key)
    return out


# ──────────────────────────────────────────────────────────────────────────────
# Proxy-history extraction
# ──────────────────────────────────────────────────────────────────────────────

async def fetch_proxy_history(sse_url: str) -> list[dict[str, Any]]:
    """
    Call get_proxy_http_history on the Burp MCP server and return the parsed
    list of history entries.  Returns an empty list on any error.
    """
    streams_cm, session_cm, session = await open_session(sse_url)
    try:
        result = await session.call_tool(
            "get_proxy_http_history",
            {"offset": 0, "count": HISTORY_FETCH_COUNT},
        )
        if getattr(result, "isError", False):
            log.error("Burp MCP returned an error for get_proxy_http_history.")
            return []

        # The content is usually a single TextContent item containing JSON
        items = getattr(result, "content", None) or []
        for raw in items:
            d = dump_content_item(raw)
            text = d.get("text", "")
            if text:
                try:
                    parsed = json.loads(text)
                    if isinstance(parsed, list):
                        return parsed
                    # Some versions wrap in {"history": [...]}
                    if isinstance(parsed, dict):
                        for key in ("history", "items", "requests", "data"):
                            if isinstance(parsed.get(key), list):
                                return parsed[key]
                except json.JSONDecodeError:
                    pass
        log.warning("Could not parse proxy history from MCP response.")
        return []
    finally:
        await close_session(streams_cm, session_cm)


def extract_endpoints(history: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """
    Return a deduplicated list of (host, path) tuples from proxy history items.

    Burp MCP history entries look roughly like:
        {
          "host": "example.com",
          "url": "https://example.com/api/v1/users",
          "request": { "method": "GET", "path": "/api/v1/users", ... },
          ...
        }
    We try several field name conventions to be robust.
    """
    seen_local: set[str] = set()
    endpoints: list[tuple[str, str]] = []

    for entry in history:
        if not isinstance(entry, dict):
            continue

        # ── Resolve host ──────────────────────────────────────────────────────
        host: str = ""
        if isinstance(entry.get("host"), str):
            host = entry["host"]
        elif isinstance(entry.get("url"), str):
            parsed = urlparse(entry["url"])
            host = parsed.hostname or ""
        if not host:
            continue
        host = host.lower()

        # ── Resolve path ──────────────────────────────────────────────────────
        path: str = "/"
        req = entry.get("request") or {}
        if isinstance(req, dict) and isinstance(req.get("path"), str):
            path = req["path"]
        elif isinstance(entry.get("path"), str):
            path = entry["path"]
        elif isinstance(entry.get("url"), str):
            parsed = urlparse(entry["url"])
            path = parsed.path or "/"

        # Normalise: strip query string from path key for dedup
        path_key = path.split("?")[0].rstrip("/") or "/"

        key = f"{host}{path_key}"
        if key not in seen_local:
            seen_local.add(key)
            endpoints.append((host, path_key))

    return endpoints


# ──────────────────────────────────────────────────────────────────────────────
# SSH delivery
# ──────────────────────────────────────────────────────────────────────────────

def ship_target(host: str, path: str) -> bool:
    """
    Append 'host h1 --confirm-authorized' to ~/queue/targets.txt on the
    remote bounty-hunter VPS via SSH.  Returns True on success.
    """
    # Format: "<host><path> h1 --confirm-authorized"
    target_str = f"{host}{path} h1 --confirm-authorized"
    remote_cmd = f"mkdir -p ~/queue && echo {_shell_quote(target_str)} >> {REMOTE_QUEUE_FILE}"
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", REMOTE_HOST, remote_cmd]

    log.debug("SSH → %s  cmd: %s", REMOTE_HOST, remote_cmd)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            log.info("  ✓  shipped: %s", target_str)
            return True
        else:
            log.error(
                "  ✗  SSH failed (rc=%d): %s", result.returncode, result.stderr.strip()
            )
            return False
    except subprocess.TimeoutExpired:
        log.error("  ✗  SSH timed out shipping %s", target_str)
        return False
    except Exception as exc:
        log.error("  ✗  SSH exception: %s", exc)
        return False


def _shell_quote(s: str) -> str:
    """Minimal POSIX shell-quoting (single-quotes, escape embedded single-quotes)."""
    return "'" + s.replace("'", "'\\''") + "'"


# ──────────────────────────────────────────────────────────────────────────────
# Core poll loop
# ──────────────────────────────────────────────────────────────────────────────

async def poll_once(scope_patterns: list[str], seen: set[str]) -> tuple[int, int]:
    """
    Perform one poll cycle.

    Returns:
        (new_count, skipped_count)
          new_count     — in-scope targets newly shipped this cycle
          skipped_count — already-seen endpoints skipped
    """
    log.info("Polling Burp MCP at %s …", BURP_SSE_URL)

    try:
        history = await fetch_proxy_history(BURP_SSE_URL)
    except Exception as exc:
        log.error("Failed to fetch proxy history: %s", exc)
        return 0, 0

    log.info("  Fetched %d history entries.", len(history))

    endpoints = extract_endpoints(history)
    log.info("  Extracted %d unique (host, path) pairs.", len(endpoints))

    new_count = 0
    skipped_count = 0

    for host, path in endpoints:
        if not is_in_scope(host, scope_patterns):
            continue

        key = f"{host}{path}"
        if key in seen:
            skipped_count += 1
            continue

        # New in-scope endpoint — ship it
        if ship_target(host, path):
            seen.add(key)
            new_count += 1
        else:
            log.warning("  Will retry %s on next poll (SSH failed).", key)

    log.info(
        "  Poll complete — %d new targets shipped, %d already seen.",
        new_count,
        skipped_count,
    )
    save_seen(seen)
    return new_count, skipped_count


# ──────────────────────────────────────────────────────────────────────────────
# Entry points
# ──────────────────────────────────────────────────────────────────────────────

async def run_once(scope_patterns: list[str]) -> None:
    seen = load_seen()
    await poll_once(scope_patterns, seen)


async def run_daemon(scope_patterns: list[str]) -> None:
    seen = load_seen()
    log.info("Daemon started — polling every %ds.  Ctrl-C to stop.", POLL_INTERVAL)
    while True:
        try:
            await poll_once(scope_patterns, seen)
        except Exception as exc:
            log.exception("Unexpected error in poll cycle: %s", exc)
        log.info("Sleeping %ds …", POLL_INTERVAL)
        await asyncio.sleep(POLL_INTERVAL)


# ──────────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="burp_bridge",
        description=(
            "BountyForge v2 Bridge — polls Burp Suite MCP and ships in-scope "
            "endpoints to the remote bounty-hunter VPS."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Single poll then exit (good for cron):
  python burp_bridge.py --once

  # Daemon mode — polls every 60 seconds:
  python burp_bridge.py --daemon

  # Add an extra scope pattern at runtime:
  python burp_bridge.py --scope "*.myprogram.com" --daemon

  # Multiple extra scopes:
  python burp_bridge.py --scope "api.example.com" --scope "*.beta.example.com" --once
""",
    )

    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--once",
        action="store_true",
        help="Perform a single poll cycle and exit.",
    )
    mode_group.add_argument(
        "--daemon",
        action="store_true",
        help="Loop forever, polling every %ds." % POLL_INTERVAL,
    )

    parser.add_argument(
        "--scope",
        action="append",
        metavar="PATTERN",
        default=[],
        dest="extra_scope",
        help=(
            "Add an extra fnmatch-style host pattern to the scope list "
            "(e.g. '*.myprogram.com').  Can be specified multiple times."
        ),
    )

    parser.add_argument(
        "--burp-url",
        metavar="URL",
        default=BURP_SSE_URL,
        help="Override the Burp MCP SSE URL (default: %(default)s).",
    )

    parser.add_argument(
        "--interval",
        type=int,
        default=POLL_INTERVAL,
        metavar="SECONDS",
        help="Poll interval for --daemon mode (default: %(default)s).",
    )

    parser.add_argument(
        "--remote-host",
        metavar="HOST",
        default=REMOTE_HOST,
        help="SSH remote host (default: %(default)s).",
    )

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    # Apply runtime overrides to module-level globals
    global BURP_SSE_URL, POLL_INTERVAL, REMOTE_HOST
    BURP_SSE_URL = args.burp_url
    POLL_INTERVAL = args.interval
    REMOTE_HOST = args.remote_host

    # Merge built-in SCOPE with any --scope flags
    scope_patterns = SCOPE + args.extra_scope
    if args.extra_scope:
        log.info("Extra scope patterns added: %s", args.extra_scope)
    log.info("Active scope: %d pattern(s).", len(scope_patterns))

    try:
        if args.once:
            asyncio.run(run_once(scope_patterns))
        elif args.daemon:
            asyncio.run(run_daemon(scope_patterns))
    except KeyboardInterrupt:
        log.info("Interrupted — exiting.")
        sys.exit(0)


if __name__ == "__main__":
    main()
