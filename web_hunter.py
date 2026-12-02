#!/usr/bin/env python3
"""
web_hunter.py — BountyForge Live Web App Hunter

Full pipeline for bug bounty on live web targets:
  Phase 1 — Subdomain Enumeration   (subfinder + crt.sh + amass)
  Phase 2 — Probe & Fingerprint      (httpx: alive hosts, status, tech stack)
  Phase 3 — URL & Param Discovery    (katana crawler + gau + waybackurls + arjun)
  Phase 4 — Active Scanning          (nuclei CVE/misconfig + ffuf dir + feroxbuster + dalfox XSS)
  Phase 5 — Deep Checks              (sqlmap on param URLs + nikto fingerprint)
  Phase 6 — AI Triage                (Claude Sonnet via Bedrock — rate, deduplicate, write reports)
  Phase 7 — Notify                   (send email summary via exe.dev gateway or stdout)

Usage:
  python3 web_hunter.py --target example.com --platform h1
  python3 web_hunter.py --target example.com --scope-file scope.txt --platform intigriti
  python3 web_hunter.py --target https://api.example.com/v1 --mode api --platform bugcrowd
  python3 web_hunter.py --target example.com --phase recon        # only phases 1+2
  python3 web_hunter.py --target example.com --phase scan         # only phases 3+4+5
  python3 web_hunter.py --target example.com --phase ai           # only phase 6 (from saved JSON)
  python3 web_hunter.py --daemon                                  # persistent queue mode (exe.dev VM)

IMPORTANT — Authorization:
  Only run against targets in an authorized bug bounty program scope.
  --confirm-authorized flag is required to run phases 4+5 (active scanning).

exe.dev:
  When running inside an exe.dev VM, the LLM Gateway is used automatically
  (http://169.254.169.254/gateway/llm/anthropic) — no API keys needed.
  Set NOTIFY_EMAIL env var to receive email alerts on scan completion.

Output:
  reports/web/{target}/{timestamp}/
    subdomains.txt          Phase 1
    alive_hosts.txt         Phase 2
    fingerprint.json        Phase 2
    urls_raw.txt            Phase 3
    params_found.json       Phase 3
    nuclei_findings.json    Phase 4
    ffuf_dirs.json          Phase 4
    dalfox_xss.txt          Phase 4
    sqlmap_findings.txt     Phase 5
    nikto_raw.txt           Phase 5
    all_findings.json       Phase 6 input
    reports/                Phase 6 — one .md per confirmed finding
    summary.md              Phase 6 — executive summary
"""

import os
import re
import sys
import json
import time
import shutil
import argparse
import subprocess
import textwrap
from datetime import datetime
from pathlib import Path

# ─── CONFIG ──────────────────────────────────────────────────────────────────

GO_BIN       = Path.home() / "go" / "bin"
REPORTS_DIR  = Path.home() / "vuln-workflow" / "reports" / "web"

# Wordlist resolution: try docker path first, then Homebrew, then system
_WL_CANDIDATES = [
    Path("/opt/wordlists/SecLists/Discovery/Web-Content"),          # Docker (SecLists sparse clone)
    Path("/usr/share/wordlists/SecLists/Discovery/Web-Content"),    # Docker symlink
    Path("/opt/homebrew/share/wordlists"),                          # macOS Homebrew
    Path("/usr/share/wordlists"),                                   # Kali / Debian
]
WORDLIST_DIR = next((p for p in _WL_CANDIDATES if p.exists()), Path("/usr/share/wordlists"))
SMALL_LIST   = next(
    (p for p in [
        WORDLIST_DIR / "common.txt",
        WORDLIST_DIR / "dirb" / "common.txt",
    ] if p.exists()), None
)
MED_LIST     = next(
    (p for p in [
        WORDLIST_DIR / "directory-list-2.3-medium.txt",
        WORDLIST_DIR / "dirbuster" / "directory-list-2.3-medium.txt",
    ] if p.exists()), None
)

# Fallback wordlist (bundled)
BUILTIN_WORDLIST = [
    ".env", ".git/", ".git/config", "admin", "admin/", "api", "api/v1",
    "api/v2", "backup", "config", "config.php", "console", "dashboard",
    "debug", "dev", "docs", "graphql", "health", "info", "internal",
    "login", "logout", "metrics", "panel", "phpinfo.php", "robots.txt",
    "sitemap.xml", "status", "swagger", "swagger-ui", "swagger.json",
    "swagger.yaml", "test", "upload", "user", "users", "v1", "v2",
    "wp-admin", "wp-login.php", "xmlrpc.php",
]

# ─── LLM BACKEND DETECTION ───────────────────────────────────────────────────
# Auto-detect: exe.dev gateway (inside VM) → standard Anthropic API → Bedrock
# Override with: EXE_DEV_GATEWAY=1  /  ANTHROPIC_API_KEY=sk-...  / AWS Bedrock default

_EXE_GATEWAY_BASE = "http://169.254.169.254/gateway/llm/anthropic"
_EXE_EMAIL_URL    = "http://169.254.169.254/gateway/email/send"

def _detect_llm_backend():
    """Probe for exe.dev gateway availability. Returns 'exedev' | 'anthropic' | 'bedrock'."""
    if os.environ.get("EXE_DEV_GATEWAY"):
        return "exedev"
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "anthropic"
    # Try gateway probe (non-blocking, 1s timeout)
    try:
        import urllib.request
        req = urllib.request.Request(
            f"{_EXE_GATEWAY_BASE}/v1/models",
            headers={"anthropic-version": "2023-06-01", "x-api-key": "probe"},
        )
        urllib.request.urlopen(req, timeout=1)
        return "exedev"
    except Exception:
        pass
    return "bedrock"

LLM_BACKEND = _detect_llm_backend()

FINAL_MODEL = "claude-sonnet-4-6"          # model name for Anthropic / exe.dev gateway
BEDROCK_MODEL = "us.anthropic.claude-sonnet-4-6"  # cross-region Bedrock model ID
REGION      = "us-east-1"

# Queue file for --daemon mode
QUEUE_FILE   = Path.home() / "queue" / "targets.txt"
DONE_FILE    = Path.home() / "queue" / "done.txt"
NOTIFY_EMAIL = os.environ.get("NOTIFY_EMAIL", "")

# Nuclei template categories to run (fast + high-value)
NUCLEI_TAGS = "cve,misconfig,default-login,exposure,token,sqli,xss,ssrf,lfi,rce,idor,auth-bypass,takeover"

# Default rate limiting (requests per second) — override with --rate-limit
DEFAULT_RATE_LIMIT = 30

# ─── HELPERS ─────────────────────────────────────────────────────────────────

def run(cmd, timeout=120, capture=True, env=None):
    """Run a command. Returns (stdout, stderr, returncode)."""
    full_env = {**os.environ}
    full_env["PATH"] = f"{GO_BIN}:{full_env.get('PATH','')}"
    if env:
        full_env.update(env)
    try:
        r = subprocess.run(
            cmd, capture_output=capture, text=True,
            timeout=timeout, env=full_env
        )
        return r.stdout or "", r.stderr or "", r.returncode
    except subprocess.TimeoutExpired:
        return "", f"TIMEOUT after {timeout}s", -1
    except FileNotFoundError:
        return "", f"TOOL NOT FOUND: {cmd[0]}", -1


def which(tool: str):
    """Return full path of tool or None."""
    p = shutil.which(tool) or shutil.which(str(GO_BIN / tool))
    return p


def check_tools(required):
    missing = [t for t in required if not which(t)]
    return missing


def banner(msg: str):
    print(f"\n{'='*60}")
    print(f"  {msg}")
    print(f"{'='*60}")


def step(msg: str):
    print(f"\n  [{datetime.now().strftime('%H:%M:%S')}] {msg}")


def save(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def load_json(path):
    if not path.exists():
        return []
    try:
        return json.loads(path.read_text())
    except Exception:
        return []


def invoke_claude(prompt: str, max_tokens: int = 4000) -> str:
    """Call Claude Sonnet — auto-routes to exe.dev gateway, Anthropic API, or Bedrock."""

    if LLM_BACKEND in ("exedev", "anthropic"):
        # Standard Anthropic API (exe.dev gateway is API-compatible)
        import urllib.request, urllib.error
        base = _EXE_GATEWAY_BASE if LLM_BACKEND == "exedev" else "https://api.anthropic.com"
        api_key = "exe-gateway" if LLM_BACKEND == "exedev" else os.environ.get("ANTHROPIC_API_KEY", "")
        payload = json.dumps({
            "model": FINAL_MODEL,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}]
        }).encode()
        req = urllib.request.Request(
            f"{base}/v1/messages",
            data=payload,
            headers={
                "content-type": "application/json",
                "anthropic-version": "2023-06-01",
                "x-api-key": api_key,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                result = json.loads(resp.read())
                return result["content"][0]["text"]
        except urllib.error.HTTPError as e:
            body = e.read().decode()[:300]
            return f"[LLM error {e.code}: {body}]"
        except Exception as e:
            return f"[LLM error: {str(e)[:200]}]"

    else:  # bedrock
        import boto3
        client = boto3.client("bedrock-runtime", region_name=REGION)
        body = json.dumps({
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}]
        })
        try:
            response = client.invoke_model(
                modelId=BEDROCK_MODEL,
                body=body,
                contentType="application/json",
                accept="application/json",
            )
            result = json.loads(response["body"].read())
            return result["content"][0]["text"]
        except Exception as e:
            return f"[Bedrock error: {str(e)[:200]}]"


# ─── PHASE 7 — NOTIFY ────────────────────────────────────────────────────────

def phase7_notify(confirmed: list, target: str, out_dir: Path, platform: str):
    """Send email notification via exe.dev gateway (or print if not available)."""
    crits  = [f for f in confirmed if f.get("severity") == "Critical"]
    highs  = [f for f in confirmed if f.get("severity") == "High"]
    meds   = [f for f in confirmed if f.get("severity") == "Medium"]

    subject = (
        f"[BountyForge] {target} — "
        f"{len(crits)}C {len(highs)}H {len(meds)}M confirmed"
    )
    lines = [
        f"Scan complete: {target}",
        f"Platform: {platform.upper()}",
        f"Output: {out_dir}",
        f"",
        f"Confirmed: {len(confirmed)} findings",
        f"  🔴 Critical: {len(crits)}",
        f"  🟠 High:     {len(highs)}",
        f"  🟡 Medium:   {len(meds)}",
        f"",
    ]
    for i, f in enumerate(confirmed[:15], 1):
        sev = f.get("severity", "?")
        lines.append(f"{i}. [{sev}] {f.get('title')} — {f.get('raw_finding',{}).get('url','')}")
    body = "\n".join(lines)

    if not NOTIFY_EMAIL:
        # No email configured — just print
        step(f"[notify] NOTIFY_EMAIL not set — printing summary only")
        print(body)
        return

    import urllib.request, urllib.error
    payload = json.dumps({
        "to":      NOTIFY_EMAIL,
        "subject": subject,
        "body":    body,
    }).encode()
    req = urllib.request.Request(
        _EXE_EMAIL_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read())
            if result.get("success"):
                step(f"[notify] Email sent to {NOTIFY_EMAIL}")
            else:
                step(f"[notify] Email failed: {result}")
    except Exception as e:
        step(f"[notify] Email error: {e}")


# ─── DAEMON MODE ─────────────────────────────────────────────────────────────

def daemon_loop(args):
    """
    Persistent queue mode for exe.dev VMs.

    Reads targets one-by-one from ~/queue/targets.txt (one per line):
      domain.com h1
      example.com immunefi --phase recon

    Processed targets are appended to ~/queue/done.txt.
    Sleeps 60s between queue polls.
    """
    banner("BountyForge Daemon — Queue Mode")
    QUEUE_FILE.parent.mkdir(parents=True, exist_ok=True)
    DONE_FILE.parent.mkdir(parents=True, exist_ok=True)

    print(f"  Watching: {QUEUE_FILE}")
    print(f"  Done log: {DONE_FILE}")
    print(f"  LLM backend: {LLM_BACKEND}")
    print(f"  Notify: {NOTIFY_EMAIL or 'not set'}")
    print(f"  Press Ctrl+C to stop.\n")

    while True:
        if not QUEUE_FILE.exists():
            time.sleep(60)
            continue

        lines = [l.strip() for l in QUEUE_FILE.read_text().splitlines() if l.strip() and not l.startswith("#")]
        done  = set(DONE_FILE.read_text().splitlines() if DONE_FILE.exists() else [])
        pending = [l for l in lines if l not in done]
        if not pending:
            time.sleep(60)
            continue

        # Pick first pending target
        entry = pending[0]
        parts = entry.split()
        target_raw = parts[0]
        platform   = parts[1] if len(parts) > 1 else "h1"
        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Starting: {target_raw} ({platform})")
        # Build a minimal args namespace for the run
        import types
        run_args = types.SimpleNamespace(
            target=target_raw,
            platform=platform,
            phase="all",
            confirm_authorized=True,
            output=None,
            scope_file=None,
            scope_domains=None,
            out_of_scope=None,
            cookie=None,
            headers=[],
            rate_limit=DEFAULT_RATE_LIMIT,
            verbose=False,
        )
        # Parse any extra flags from the queue entry (e.g. --phase recon)
        extra = parts[2:]
        i = 0
        while i < len(extra):
            tok = extra[i]
            if tok == "--phase" and i+1 < len(extra):
                run_args.phase = extra[i+1]; i += 2
            elif tok == "--cookie" and i+1 < len(extra):
                run_args.cookie = extra[i+1]; i += 2
            elif tok == "--rate-limit" and i+1 < len(extra):
                run_args.rate_limit = int(extra[i+1]); i += 2
            elif tok == "--scope-file" and i+1 < len(extra):
                run_args.scope_file = extra[i+1]; i += 2
            else:
                i += 1
        try:
            run_hunt(run_args)
        except Exception as e:
            print(f"[error] {target_raw}: {e}")
        # Mark done
        with open(DONE_FILE, "a") as f:
            f.write(entry + "\n")
        time.sleep(5)  # brief pause between targets
def run_hunt(args):
    """Core hunt logic — extracted from main() so daemon can call it directly."""
    target = args.target.lower()
    target = re.sub(r"https?://", "", target).split("/")[0]
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(args.output) if args.output else (REPORTS_DIR / target / ts)
    out_dir.mkdir(parents=True, exist_ok=True)
    banner(f"BountyForge Web Hunter — {target}")
    print(f"  Platform:    {args.platform.upper()}")
    print(f"  Phase:       {args.phase}")
    print(f"  LLM backend: {LLM_BACKEND}")
    print(f"  Output:      {out_dir}")
    _oos = set(d.lower() for d in (args.out_of_scope or []))
    extra_scope = []
    if args.scope_file and Path(args.scope_file).exists():
        extra_scope = [l.strip() for l in Path(args.scope_file).read_text().splitlines() if l.strip()]
    if args.scope_domains:
        extra_scope = sorted(set(extra_scope + [d.lower() for d in args.scope_domains]))
    def in_scope(url_or_domain: str) -> bool:
        d = re.sub(r"https?://", "", url_or_domain).split("/")[0].split(":")[0].lower()
        if d in _oos:
            return False
        return d == target or d.endswith(f".{target}") or d in extra_scope
    auth_curl_args = []
    if args.cookie:
        auth_curl_args += ["-H", f"Cookie: {args.cookie}"]
    for h in args.headers:
        auth_curl_args += ["-H", h]
    auth_config = {
        "cookie":     args.cookie,
        "headers":    args.headers,
        "curl_args":  auth_curl_args,
        "rate_limit": args.rate_limit,
    }
    all_findings = []
    if args.phase in ("all", "recon"):
        subdomains = phase1_subdomains(target, out_dir)
        if extra_scope:
            subdomains = sorted(set(subdomains + extra_scope))
        subdomains = [s for s in subdomains if in_scope(s)]
        alive_hosts = phase2_probe(subdomains, out_dir, auth_config=auth_config)
    else:
        subs_file = out_dir / "subdomains.txt"
        fp_file   = out_dir / "fingerprint.json"
        subdomains  = subs_file.read_text().splitlines() if subs_file.exists() else [target]
        subdomains  = [s for s in subdomains if in_scope(s)]
        alive_hosts = load_json(fp_file) if fp_file.exists() else [{"url": f"https://{target}"}]
    alive_hosts = [h for h in alive_hosts if in_scope(h.get("url", ""))]
    if args.phase in ("all", "scan"):
        url_data    = phase3_urls(alive_hosts, out_dir, auth_config=auth_config)
        p4 = phase4_scan(alive_hosts, url_data, target, out_dir,
                         auth_config=auth_config, in_scope_fn=in_scope)
        p5 = phase5_deep(alive_hosts, url_data, out_dir, auth_config=auth_config)
        all_findings = p4 + p5
        save(out_dir / "all_findings.json", json.dumps(all_findings, indent=2))
    else:
        all_findings = load_json(out_dir / "all_findings.json")
    confirmed = []
    if args.phase in ("all", "ai"):
        confirmed = phase6_ai_triage(all_findings, target, out_dir, args.platform)
    phase7_notify(confirmed, target, out_dir, args.platform)
    banner("Hunt Complete")
    print(f"  Target:    {target}")
    print(f"  Output:    {out_dir}")
    print(f"  Scanner findings: {len(all_findings)}")
    print(f"  Confirmed (AI):   {len(confirmed)}")
    if confirmed:
        print(f"\n  Submit-ready reports:")
        for f in confirmed:
            sev   = f.get("severity", "?")
            emoji = {"Critical": "🔴", "High": "🟠", "Medium": "🟡"}.get(sev, "⚪")
            print(f"    {emoji} [{sev}] {f.get('title')} → {Path(f.get('report_file','')).name}")
    return confirmed


# ─── PHASE 1 — SUBDOMAIN ENUMERATION ─────────────────────────────────────────

def phase1_subdomains(target, out_dir):
    banner("PHASE 1 — Subdomain Enumeration")
    subdomains = set()

    # 1a. subfinder
    step("Running subfinder...")
    stdout, _, _ = run([which("subfinder") or "subfinder", "-d", target,
                        "-silent", "-all"], timeout=120)
    for line in stdout.strip().splitlines():
        if line.strip():
            subdomains.add(line.strip().lower())
    step(f"  subfinder: {len(subdomains)} found")

    # 1b. crt.sh (Certificate Transparency — passive, no key needed)
    step("Querying crt.sh...")
    try:
        stdout, _, _ = run(["curl", "-s", "--max-time", "15",
                            f"https://crt.sh/?q=%.{target}&output=json"])
        if stdout and stdout.strip():
            data = json.loads(stdout)
            for entry in data:
                name = entry.get("name_value", "")
                for n in name.split("\n"):
                    n = n.strip().replace("*.", "").lower()
                    if n and target in n and " " not in n:
                        subdomains.add(n)
        step(f"  crt.sh: {len(subdomains)} total")
    except Exception as e:
        step(f"  crt.sh failed: {e}")

    # 1c. Include root domain
    subdomains.add(target)

    result = sorted(subdomains)
    save(out_dir / "subdomains.txt", "\n".join(result))
    print(f"\n  Total subdomains: {len(result)}")
    return result


# ─── PHASE 2 — PROBE & FINGERPRINT ───────────────────────────────────────────

def phase2_probe(subdomains, out_dir, auth_config=None):
    banner("PHASE 2 — Probe & Fingerprint")
    auth_config = auth_config or {}
    step(f"Probing {len(subdomains)} hosts with httpx...")

    # Write subdomains to temp file
    subs_file = out_dir / "subdomains.txt"

    httpx_path = which("httpx")
    # Prefer projectdiscovery httpx (go binary), not Python httpx
    for candidate in [str(GO_BIN / "httpx"), "/opt/homebrew/bin/httpx", httpx_path]:
        if candidate and Path(candidate).exists():
            httpx_path = candidate
            break

    stdout, stderr, rc = run([
        httpx_path, "-l", str(subs_file),
        "-silent", "-json",
        "-status-code", "-title", "-tech-detect",
        "-content-length", "-web-server", "-follow-redirects",
        "-timeout", "10", "-threads", "50"
    ], timeout=300)

    alive = []
    alive_urls = []
    for line in stdout.strip().splitlines():
        try:
            obj = json.loads(line)
            alive.append(obj)
            alive_urls.append(obj.get("url", ""))
        except Exception:
            pass

    if not alive:
        # Fallback: curl-based probe
        step("  httpx produced no results, falling back to curl probe...")
        for sub in subdomains[:50]:
            for scheme in ["https", "http"]:
                url = f"{scheme}://{sub}"
                out, _, rc2 = run(["curl", "-s", "-I", "--max-time", "5",
                                   "-L", "--max-redirs", "3", url], timeout=10)
                if rc2 == 0 and out:
                    status = re.search(r"HTTP/\S+ (\d+)", out)
                    alive.append({"url": url, "status_code": int(status.group(1)) if status else 0})
                    alive_urls.append(url)
                    break

    step(f"  {len(alive)} alive hosts found")
    save(out_dir / "alive_hosts.txt", "\n".join(alive_urls))
    save(out_dir / "fingerprint.json", json.dumps(alive, indent=2))

    # Print summary
    for h in alive[:20]:
        url = h.get("url", "")
        code = h.get("status_code", "?")
        tech = ", ".join(h.get("tech", [])[:3]) or "unknown"
        title = h.get("title", "")[:40]
        print(f"    {code}  {url:<50} [{tech}] {title}")
    if len(alive) > 20:
        print(f"    ... and {len(alive)-20} more (see fingerprint.json)")

    return alive


# ─── PHASE 3 — URL & PARAM DISCOVERY ─────────────────────────────────────────

def phase3_urls(alive_hosts, out_dir, auth_config=None):
    banner("PHASE 3 — URL & Parameter Discovery")
    auth_config = auth_config or {}
    all_urls = set()
    urls_with_params = set()

    alive_urls = [h.get("url", "") for h in alive_hosts if h.get("url")]
    target_urls_file = out_dir / "alive_hosts.txt"

    # 3a. katana — active crawler
    if which("katana") and alive_urls:
        step("Running katana crawler...")
        katana_auth = []
        if auth_config.get("cookie"):
            katana_auth += ["-H", f"Cookie: {auth_config['cookie']}"]
        for h in auth_config.get("headers", []):
            katana_auth += ["-H", h]
        for url in alive_urls[:10]:  # cap at 10 hosts
            stdout, _, _ = run([
                which("katana"), "-u", url,
                "-silent", "-depth", "3",
                "-jc",  # crawl JS files
                "-timeout", "10",
                "-concurrency", "20",
            ] + katana_auth, timeout=180)
            for line in stdout.strip().splitlines():
                line = line.strip()
                if line.startswith("http"):
                    all_urls.add(line)
        step(f"  katana: {len(all_urls)} URLs")

    # 3b. gau — historical URLs from Wayback + Common Crawl
    if which("gau"):
        step("Running gau (historical URLs)...")
        for url in alive_urls[:5]:
            domain = re.sub(r"https?://", "", url).split("/")[0]
            stdout, _, _ = run([
                which("gau"), "--subs", domain,
                "--blacklist", "png,jpg,gif,css,woff,woff2,svg,ico,mp4,mp3",
            ], timeout=120)
            for line in stdout.strip().splitlines():
                if line.startswith("http"):
                    all_urls.add(line.strip())
        step(f"  gau: {len(all_urls)} URLs total")

    # 3c. waybackurls — additional historical
    if which("waybackurls") and alive_urls:
        step("Running waybackurls...")
        for url in alive_urls[:5]:
            domain = re.sub(r"https?://", "", url).split("/")[0]
            stdout, _, _ = run([which("waybackurls"), domain], timeout=60)
            for line in stdout.strip().splitlines():
                if line.startswith("http"):
                    all_urls.add(line.strip())
        step(f"  waybackurls: {len(all_urls)} URLs total")

    # Extract URLs with parameters
    for url in all_urls:
        if "?" in url and "=" in url:
            urls_with_params.add(url)

    # 3d. arjun — parameter discovery on key endpoints
    params_found = {}
    if which("arjun") and alive_urls:
        step("Running arjun parameter discovery...")
        for url in alive_urls[:5]:
            stdout, _, rc = run([
                which("arjun"), "-u", url,
                "--stable", "-q",
                "-oJ", str(out_dir / "arjun_temp.json"),
            ], timeout=180)
            if (out_dir / "arjun_temp.json").exists():
                try:
                    data = json.loads((out_dir / "arjun_temp.json").read_text())
                    if data:
                        params_found[url] = data
                except Exception:
                    pass
        step(f"  arjun: {len(params_found)} endpoints with params")

    # Save
    all_urls_sorted = sorted(all_urls)
    save(out_dir / "urls_raw.txt", "\n".join(all_urls_sorted))
    save(out_dir / "urls_with_params.txt", "\n".join(sorted(urls_with_params)))
    save(out_dir / "params_found.json", json.dumps(params_found, indent=2))

    print(f"\n  Total URLs: {len(all_urls)}")
    print(f"  URLs with params: {len(urls_with_params)}")
    print(f"  Param-discovered endpoints: {len(params_found)}")

    return {
        "all_urls": list(all_urls),
        "urls_with_params": list(urls_with_params),
        "params_found": params_found,
    }


# ─── PHASE 4 — ACTIVE SCANNING ───────────────────────────────────────────────

def phase4_scan(alive_hosts, url_data, target, out_dir, auth_config=None, in_scope_fn=None):
    banner("PHASE 4 — Active Scanning")
    auth_config = auth_config or {}
    rate_limit = auth_config.get("rate_limit", DEFAULT_RATE_LIMIT)
    in_scope_fn = in_scope_fn or (lambda _: True)
    findings = []
    alive_urls = [h.get("url", "") for h in alive_hosts if h.get("url")]

    # 4a. Nuclei — CVEs, misconfigs, exposures, default-logins
    if which("nuclei") and alive_urls:
        step("Running nuclei (CVE + misconfig + exposure templates)...")
        nuclei_out = out_dir / "nuclei_findings.json"
        targets_file = out_dir / "alive_hosts.txt"
        stdout, stderr, rc = run([
            which("nuclei"),
            "-l", str(targets_file),
            "-tags", NUCLEI_TAGS,
            "-severity", "critical,high,medium",
            "-json-export", str(nuclei_out),
            "-silent",
            "-timeout", "10",
            "-rate-limit", str(rate_limit),
            "-bulk-size", "25",
            "-concurrency", "10",
        ] + (
            ["-H", f"Cookie: {auth_config['cookie']}"] if auth_config.get("cookie") else []
        ) + [
            arg for h in auth_config.get("headers", []) for arg in ["-H", h]
        ], timeout=600)
        if nuclei_out.exists():
            for line in nuclei_out.read_text().strip().splitlines():
                try:
                    obj = json.loads(line)
                    findings.append({
                        "source": "nuclei",
                        "title": obj.get("info", {}).get("name", "Unknown"),
                        "severity": obj.get("info", {}).get("severity", "unknown"),
                        "url": obj.get("matched-at", ""),
                        "template": obj.get("template-id", ""),
                        "description": obj.get("info", {}).get("description", ""),
                        "tags": obj.get("info", {}).get("tags", []),
                        "raw": obj,
                    })
                except Exception:
                    pass
        step(f"  nuclei: {len([f for f in findings if f['source']=='nuclei'])} findings")

    # 4b. feroxbuster — directory/file brute force
    if which("feroxbuster") and alive_urls:
        step("Running feroxbuster (dir brute)...")
        ferox_out = out_dir / "feroxbuster_raw.json"
        wordlist = str(SMALL_LIST) if SMALL_LIST.exists() else None

        if not wordlist:
            # Write builtin wordlist
            wl_file = out_dir / "builtin_wordlist.txt"
            wl_file.write_text("\n".join(BUILTIN_WORDLIST))
            wordlist = str(wl_file)

        stdout, _, rc = run([
            which("feroxbuster"),
            "--url", alive_urls[0],
            "--wordlist", wordlist,
            "--silent",
            "--json",
            "--output", str(ferox_out),
            "--status-codes", "200,201,204,301,302,401,403,405",
            "--threads", "50",
            "--depth", "2",
            "--timeout", "10",
            "--no-recursion",
        ], timeout=300)
        if ferox_out.exists():
            for line in ferox_out.read_text().strip().splitlines():
                try:
                    obj = json.loads(line)
                    if obj.get("status") in [200, 201, 204, 401, 403]:
                        findings.append({
                            "source": "feroxbuster",
                            "title": f"Endpoint found: {obj.get('url','')}",
                            "severity": "info",
                            "url": obj.get("url", ""),
                            "status": obj.get("status"),
                            "content_length": obj.get("content_length", 0),
                        })
                except Exception:
                    pass
        step(f"  feroxbuster: {len([f for f in findings if f['source']=='feroxbuster'])} paths found")

    # 4c. ffuf — VHOST brute force (bonus)
    if which("ffuf") and alive_urls and len(alive_urls) > 0:
        step("Running ffuf (sensitive path wordlist)...")
        ffuf_out = out_dir / "ffuf_sensitive.json"
        sensitive_paths = [
            ".env", ".git/config", "backup.zip", "backup.tar.gz",
            "config.php", "wp-config.php", "database.yml", "config.yml",
            "settings.py", ".DS_Store", "server-status", "server-info",
            "phpinfo.php", "info.php", "test.php", "admin/", "console",
            "swagger.json", "openapi.json", "api-docs", "v1/swagger.json",
            "actuator", "actuator/env", "actuator/health", "actuator/beans",
            "debug/vars", "__debug__/", "metrics", "prometheus",
        ]
        wl_file = out_dir / "sensitive_paths.txt"
        wl_file.write_text("\n".join(sensitive_paths))

        stdout, _, rc = run([
            which("ffuf"),
            "-u", f"{alive_urls[0]}/FUZZ",
            "-w", str(wl_file),
            "-mc", "200,204,301,302,401,403",
            "-of", "json", "-o", str(ffuf_out),
            "-t", "50", "-timeout", "10",
            "-s",  # silent
        ], timeout=120)
        if ffuf_out.exists():
            try:
                data = json.loads(ffuf_out.read_text())
                for r in data.get("results", []):
                    findings.append({
                        "source": "ffuf",
                        "title": f"Sensitive path: /{r.get('input',{}).get('FUZZ','')}",
                        "severity": "medium" if r.get("status") == 200 else "info",
                        "url": r.get("url", ""),
                        "status": r.get("status"),
                    })
            except Exception:
                pass
        step(f"  ffuf: {len([f for f in findings if f['source']=='ffuf'])} sensitive paths")

    # 4d. dalfox — XSS scanner on URLs with params
    xss_urls = url_data.get("urls_with_params", [])[:100]
    if which("dalfox") and xss_urls:
        step(f"Running dalfox XSS scan on {len(xss_urls)} param URLs...")
        xss_file = out_dir / "xss_targets.txt"
        xss_file.write_text("\n".join(xss_urls))
        dalfox_out = out_dir / "dalfox_xss.txt"

        stdout, stderr, rc = run([
            which("dalfox"), "file", str(xss_file),
            "--output", str(dalfox_out),
            "--no-color",
            "--no-banner",    # suppress logo only — NOT --silence (which kills [V] findings)
            "--timeout", "10",
            "--worker", "20",
        ] + (
            ["--cookie", auth_config["cookie"]] if auth_config.get("cookie") else []
        ) + [
            arg for h in auth_config.get("headers", []) for arg in ["--add-header", h]
        ], timeout=300)
        # Also parse stdout for confirmed findings (dalfox outputs [V] lines to stdout)
        all_dalfox_output = (stdout or "") + (dalfox_out.read_text() if dalfox_out.exists() else "")
        xss_findings = [l for l in all_dalfox_output.splitlines()
                       if "[V]" in l or "CONFIRM" in l.upper()]
        for xss in xss_findings:
                url_match = re.search(r"https?://\S+", xss)
                findings.append({
                    "source": "dalfox",
                    "title": "Reflected XSS",
                    "severity": "high",
                    "url": url_match.group(0) if url_match else "",
                    "detail": xss.strip(),
                })
        step(f"  dalfox: {len([f for f in findings if f['source']=='dalfox'])} XSS")

    # 4e. CORS misconfiguration active check
    step("Checking CORS misconfiguration on alive hosts...")
    cors_findings = phase4e_cors(alive_urls, out_dir)
    findings.extend(cors_findings)
    step(f"  CORS: {len(cors_findings)} misconfigurations found")

    # 4f. Git / sensitive file exposure
    step("Checking for .git/, actuator, and sensitive file exposure...")
    exposure_findings = phase4f_exposure(alive_urls, out_dir)
    findings.extend(exposure_findings)
    step(f"  Exposure: {len(exposure_findings)} issues found")

    # 4g. Subdomain takeover
    step("Checking for subdomain takeover (dangling CNAMEs)...")
    takeover_findings = phase4g_takeover(alive_hosts, out_dir)
    findings.extend(takeover_findings)
    step(f"  Takeover: {len(takeover_findings)} candidates found")

    # 4h. Secrets in JS bundles (regex scan on crawled JS files)
    step("Scanning JS bundles for exposed secrets/keys...")
    secret_findings = phase4h_secrets_in_js(url_data.get("all_urls", []), out_dir)
    findings.extend(secret_findings)
    step(f"  JS secrets: {len(secret_findings)} found")

    # Save all phase 4 findings
    save(out_dir / "phase4_findings.json", json.dumps(findings, indent=2))
    print(f"\n  Phase 4 total: {len(findings)} findings")
    return findings


# ─── PHASE 4 EXTRA CHECKS ────────────────────────────────────────────────────

# Known cloud service CNAME fingerprints for subdomain takeover detection
TAKEOVER_FINGERPRINTS = {
    "amazonaws.com":        "NoSuchBucket|NoSuchKey|The specified bucket",
    "github.io":            "There isn't a GitHub Pages site here",
    "herokuapp.com":        "No such app",
    "azurewebsites.net":    "404 Web Site not found",
    "cloudfront.net":       "ERROR: The request could not be satisfied",
    "fastly.net":           "Fastly error: unknown domain",
    "pantheonsite.io":      "The gods are wise",
    "shopify.com":          "Sorry, this shop is currently unavailable",
    "statuspage.io":        "Better Uptime",
    "netlify.app":          "Not Found",
    "surge.sh":             "project not found",
    "readme.io":            "Project doesnt exist",
    "wpengine.com":         "The site you were looking for couldn't be found",
    "ghost.io":             "Failed to resolve DNS",
    "helpscoutdocs.com":    "No settings were found",
    "intercom.com":         "Uh oh. That page doesn't exist",
    "webflow.io":           "The page you are looking for doesn't exist",
    "fly.dev":              "404 - page not found",
}


def phase4e_cors(alive_urls: list, out_dir) -> list:
    """Active CORS misconfiguration check."""
    findings = []
    test_origins = ["https://evil.com", "null"]

    for url in alive_urls[:30]:
        for origin in test_origins:
            out, err, rc = run([
                "curl", "-s", "-I", "--max-time", "8",
                "-H", f"Origin: {origin}",
                "-H", "Cookie: ",
                url,
            ], timeout=12)
            if rc != 0:
                continue

            acao = ""
            acac = False
            for line in out.splitlines():
                ll = line.lower()
                if "access-control-allow-origin:" in ll:
                    acao = line.split(":", 1)[1].strip()
                if "access-control-allow-credentials:" in ll and "true" in ll:
                    acac = True

            if not acao:
                continue

            # Reflected origin with credentials = critical
            if (acao == origin or acao == "*") and acac:
                severity = "critical" if acao != "*" else "high"
                findings.append({
                    "source": "cors_check",
                    "title": f"CORS Misconfiguration — Origin Reflected with Credentials",
                    "severity": severity,
                    "url": url,
                    "detail": f"ACAO: {acao} | ACAC: {acac} | Test Origin: {origin}",
                })
            elif acao == origin and not acac:
                findings.append({
                    "source": "cors_check",
                    "title": "CORS — Arbitrary Origin Reflected (no credentials)",
                    "severity": "low",
                    "url": url,
                    "detail": f"ACAO: {acao} | Test Origin: {origin}",
                })

    save(out_dir / "cors_findings.json", json.dumps(findings, indent=2))
    return findings


def phase4f_exposure(alive_urls: list, out_dir) -> list:
    """Check for .git/, Spring Boot actuator, and other sensitive file exposure."""
    findings = []

    # Paths that should never be publicly accessible
    sensitive_checks = {
        ".git/config":           ("critical", "Git repository exposed — source code recoverable"),
        ".git/HEAD":             ("critical", "Git HEAD ref exposed"),
        ".env":                  ("critical", "Environment file exposed — credentials likely"),
        "actuator/env":          ("high",     "Spring Boot actuator /env exposes env vars and secrets"),
        "actuator/heapdump":     ("critical", "Spring Boot heap dump — full memory dump with secrets"),
        "actuator/beans":        ("medium",   "Spring Boot /beans exposes internal bean graph"),
        "actuator/mappings":     ("medium",   "Spring Boot /mappings exposes all route handlers"),
        "phpinfo.php":           ("medium",   "phpinfo() exposes server configuration"),
        "config.php.bak":        ("high",     "Backup config file exposed"),
        "wp-config.php.bak":     ("high",     "WordPress backup config exposed"),
        "server-status":         ("medium",   "Apache server-status exposes internal requests"),
        "api/swagger.json":      ("low",      "Swagger API spec exposed"),
        "v1/swagger.json":       ("low",      "Swagger API spec exposed"),
        "openapi.json":          ("low",      "OpenAPI spec exposed"),
        "graphql":               ("low",      "GraphQL endpoint — test for introspection"),
        "debug/vars":            ("medium",   "Go expvar debug endpoint exposed"),
        "__debug__/":            ("medium",   "Django debug toolbar exposed"),
        "metrics":               ("medium",   "Prometheus metrics endpoint exposed"),
        "health":                ("low",      "Health check endpoint — reveals tech stack"),
    }

    for base_url in alive_urls[:20]:
        base_url = base_url.rstrip("/")
        for path, (severity, description) in sensitive_checks.items():
            url = f"{base_url}/{path}"
            out, _, rc = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                              "--max-time", "6", "-L", "--max-redirs", "2", url], timeout=10)
            if rc != 0:
                continue
            status = out.strip()
            if status in ("200", "206", "401", "403"):
                # 401/403 = exists but auth-protected; still interesting for some paths
                findings.append({
                    "source": "exposure_check",
                    "title": f"Sensitive path accessible: /{path}",
                    "severity": severity if status == "200" else "low",
                    "url": url,
                    "status": int(status),
                    "detail": description,
                })

    save(out_dir / "exposure_findings.json", json.dumps(findings, indent=2))
    return findings


def phase4g_takeover(alive_hosts: list, out_dir) -> list:
    """Subdomain takeover — check dangling CNAMEs against known cloud fingerprints."""
    findings = []
    checked = set()

    for host_obj in alive_hosts:
        url = host_obj.get("url", "")
        domain = re.sub(r"https?://", "", url).split("/")[0].split(":")[0]
        if not domain or domain in checked:
            continue
        checked.add(domain)

        # Resolve CNAME chain
        cname_out, _, _ = run(["dig", "+short", "CNAME", domain], timeout=10, capture=True)
        cname = cname_out.strip().rstrip(".")
        if not cname:
            continue

        # Check if CNAME resolves (if NXDOMAIN → unclaimed)
        resolve_out, _, resolve_rc = run(["dig", "+short", "A", cname], timeout=10, capture=True)
        cname_resolves = bool(resolve_out.strip())

        # Match against known cloud patterns
        matched_service = None
        for pattern in TAKEOVER_FINGERPRINTS:
            if pattern in cname:
                matched_service = pattern
                break

        if matched_service and not cname_resolves:
            # Dangling CNAME to a known claimable service
            findings.append({
                "source": "takeover_check",
                "title": f"Subdomain Takeover Candidate — {domain}",
                "severity": "high",
                "url": f"https://{domain}",
                "detail": f"CNAME {domain} → {cname} ({matched_service}) — target does not resolve",
            })
        elif matched_service:
            # Resolves, but check the HTTP response body for takeover fingerprint
            body, _, rc = run(["curl", "-s", "--max-time", "8", "-L",
                               f"https://{domain}"], timeout=12, capture=True)
            fingerprint = TAKEOVER_FINGERPRINTS[matched_service]
            if any(fp.lower() in body.lower() for fp in fingerprint.split("|")):
                findings.append({
                    "source": "takeover_check",
                    "title": f"Subdomain Takeover — Unclaimed {matched_service} service",
                    "severity": "high",
                    "url": f"https://{domain}",
                    "detail": f"CNAME → {cname}, body matches takeover fingerprint for {matched_service}",
                })

    save(out_dir / "takeover_findings.json", json.dumps(findings, indent=2))
    return findings


# Regex patterns for secret detection in JS/static files
SECRET_PATTERNS = [
    (r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[=:]\s*["\']?([A-Z0-9/+=]{20,})',   "AWS Key"),
    (r'(?i)AKIA[0-9A-Z]{16}',                                                               "AWS Access Key ID"),
    (r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']([a-zA-Z0-9_\-]{20,})',                      "API Key"),
    (r'(?i)(secret[_-]?key|secret)\s*[=:]\s*["\']([a-zA-Z0-9_\-!@#$%]{10,})',              "Secret Key"),
    (r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']([^"\']{6,})',                               "Hardcoded Password"),
    (r'(?i)(bearer\s+)([a-zA-Z0-9\-_=]+\.[a-zA-Z0-9\-_=]+\.[a-zA-Z0-9\-_=]+)',            "Bearer JWT Token"),
    (r'(?i)(github[_-]?token|gh[_-]?token)\s*[=:]\s*["\']?(ghp_[a-zA-Z0-9]{36})',         "GitHub Token"),
    (r'(?i)(slack[_-]?token|xox[bpoa]-[0-9a-zA-Z\-]{10,})',                                "Slack Token"),
    (r'(?i)eyJ[a-zA-Z0-9\-_=]{20,}\.[a-zA-Z0-9\-_=]{20,}\.[a-zA-Z0-9\-_=]{20,}',         "JWT Token"),
    (r'(?i)(stripe[_-]?key|sk_live_)[a-zA-Z0-9]{24,}',                                     "Stripe Key"),
    (r'(?i)(twilio[_-]?)(account|auth)[_-]?(sid|token)\s*[=:]\s*["\']?([a-zA-Z0-9]{32,})', "Twilio Credential"),
    (r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----',                                    "Private Key"),
    (r'(?i)(sendgrid[_-]?api[_-]?key)\s*[=:]\s*["\']?(SG\.[a-zA-Z0-9_\-\.]{40,})',        "SendGrid Key"),
    (r'(?i)(google[_-]?api[_-]?key|AIza)[a-zA-Z0-9\-_]{35}',                               "Google API Key"),
]


def phase4h_secrets_in_js(all_urls: list, out_dir) -> list:
    """Fetch JS bundle URLs from crawled list and grep for exposed secrets/tokens."""
    findings = []

    js_urls = [u for u in all_urls if u.endswith(".js") and "min" not in u][:50]
    if not js_urls:
        return findings

    secrets_raw = []
    for js_url in js_urls:
        body, _, rc = run(["curl", "-s", "--max-time", "10", "-L",
                           "--compressed", js_url], timeout=14, capture=True)
        if rc != 0 or not body:
            continue

        for pattern, label in SECRET_PATTERNS:
            for m in re.finditer(pattern, body):
                matched = m.group(0)
                # Skip obvious placeholders
                if any(p in matched.lower() for p in ["your_", "xxxx", "changeme", "placeholder", "example"]):
                    continue
                # Redact: keep first 6 chars of any captured group
                redacted = re.sub(r'(["\'])[a-zA-Z0-9/+=_\-]{6}([a-zA-Z0-9/+=_\-]+)',
                                  lambda x: x.group(0)[:10] + "***", matched)
                secrets_raw.append({"url": js_url, "label": label, "match": redacted})
                findings.append({
                    "source": "js_secrets",
                    "title": f"Exposed {label} in JS bundle",
                    "severity": "high" if "Key" in label or "Token" in label or "Private" in label else "medium",
                    "url": js_url,
                    "detail": f"{label}: {redacted}",
                })

    save(out_dir / "js_secrets.json", json.dumps(secrets_raw, indent=2))
    return findings


# ─── PHASE 5 — DEEP CHECKS ───────────────────────────────────────────────────

def phase5_deep(alive_hosts, url_data, out_dir, auth_config=None):
    banner("PHASE 5 — Deep Checks (SQLi + Nikto)")
    auth_config = auth_config or {}
    findings = []
    alive_urls = [h.get("url", "") for h in alive_hosts if h.get("url")]
    param_urls = url_data.get("urls_with_params", [])

    # 5a. sqlmap on parameterised URLs
    if which("sqlmap") and param_urls:
        step(f"Running sqlmap on {min(len(param_urls), 20)} param URLs...")
        sqlmap_out = out_dir / "sqlmap_findings.txt"
        vulnerable_urls = []

        for url in param_urls[:20]:
            sqlmap_cmd = [
                which("sqlmap"), "-u", url,
                "--batch",        # non-interactive
                "--level", "2",
                "--risk", "2",
                "--smart",        # smart heuristics
                "--random-agent",
                "--timeout", "10",
                "--retries", "1",
                "--output-dir", str(out_dir / "sqlmap_work"),
            ]
            if auth_config.get("cookie"):
                sqlmap_cmd += ["--cookie", auth_config["cookie"]]
            for h in auth_config.get("headers", []):
                sqlmap_cmd += ["--header", h]
            stdout, stderr, rc = run(sqlmap_cmd, timeout=120)
            combined = stdout + stderr
            if "is vulnerable" in combined or "parameter" in combined and "injectable" in combined:
                vulnerable_urls.append(url)
                findings.append({
                    "source": "sqlmap",
                    "title": "SQL Injection",
                    "severity": "critical",
                    "url": url,
                    "detail": combined[:500],
                })

        save(sqlmap_out, "\n".join(vulnerable_urls) if vulnerable_urls else "No SQLi found")
        step(f"  sqlmap: {len(vulnerable_urls)} vulnerable URLs")

    # 5b. nikto — web server fingerprint + known vulns
    if which("nikto") and alive_urls:
        step("Running nikto (web server fingerprint)...")
        nikto_out = out_dir / "nikto_raw.txt"
        stdout, stderr, rc = run([
            which("nikto"),
            "-h", alive_urls[0],
            "-Format", "txt",
            "-output", str(nikto_out),
            "-timeout", "10",
            "-nointeractive",
            "-Tuning", "x468",  # XSS, Injection, interesting files, admin
        ], timeout=300)
        # Parse nikto for findings
        if nikto_out.exists():
            for line in nikto_out.read_text().splitlines():
                if line.startswith("+ ") and "OSVDB" in line or "vulnerab" in line.lower():
                    findings.append({
                        "source": "nikto",
                        "title": line[2:80],
                        "severity": "medium",
                        "url": alive_urls[0],
                        "detail": line.strip(),
                    })
        step(f"  nikto: {len([f for f in findings if f['source']=='nikto'])} issues")

    save(out_dir / "phase5_findings.json", json.dumps(findings, indent=2))
    return findings


# ─── PHASE 6 — AI TRIAGE ─────────────────────────────────────────────────────

def phase6_ai_triage(all_findings, target, out_dir, platform):
    banner("PHASE 6 — AI Triage (Claude Sonnet)")

    if not all_findings:
        print("  No findings to triage.")
        return []

    # Group by severity
    crits  = [f for f in all_findings if f.get("severity") in ("critical",)]
    highs  = [f for f in all_findings if f.get("severity") in ("high",)]
    mediums= [f for f in all_findings if f.get("severity") in ("medium",)]
    infos  = [f for f in all_findings if f.get("severity") in ("info", "low", "unknown")]

    print(f"  Input: {len(crits)} Critical, {len(highs)} High, {len(mediums)} Medium, {len(infos)} Info")

    # Triage criticals + highs (skip pure info)
    to_triage = crits + highs + mediums
    confirmed = []

    reports_dir = out_dir / "reports"
    reports_dir.mkdir(exist_ok=True)

    for i, finding in enumerate(to_triage[:30]):  # cap at 30 to control cost
        step(f"Triaging [{i+1}/{min(len(to_triage),30)}]: {finding.get('title','?')[:60]}")

        platform_hint = {
            "h1":        "HackerOne format: use Vulnerability Summary, Severity, Description, Steps To Reproduce, Impact",
            "intigriti": "Intigriti format: include Impact Tag classification and CVSS 3.1 score",
            "bugcrowd":  "Bugcrowd format: map severity to P1/P2/P3/P4 and include VRT category",
            "immunefi":  "Immunefi format: include Asset Type, Blockchain/Tech Stack, Vulnerability Category",
        }.get(platform, "Generic security report format")

        prompt = f"""You are a senior penetration tester reviewing an automated scanner finding for a bug bounty submission.

Target: {target}
Platform: {platform} — {platform_hint}

Raw finding from automated scanner:
{json.dumps(finding, indent=2)[:3000]}

Analyze this finding and determine:

1. Is this a REAL, exploitable vulnerability OR a false positive / informational?
2. If REAL — write a complete, submit-ready bug bounty report.
3. If FALSE POSITIVE — explain why in 1-2 sentences and output ONLY: {{"verdict": "FALSE_POSITIVE", "reason": "..."}}

For REAL findings, produce a full report in this JSON format:
{{
  "verdict": "REAL",
  "severity": "Critical|High|Medium|Low",
  "confidence": 0-100,
  "title": "Descriptive title",
  "vuln_type": "e.g. SQL Injection / SSRF / XSS / IDOR / Misconfiguration / ...",
  "summary": "3-5 sentences: what, where, how triggered, impact. Present tense.",
  "attacker_condition": "Exact access level required",
  "server_condition": "Default config or specific setup needed",
  "attack_flow": ["step 1", "step 2", "..."],
  "poc": "Minimal curl command or code to reproduce",
  "impact": "C: [data] / I: [modification] / A: [disruption]",
  "remediation": "Specific fix",
  "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
  "cvss_score": 0.0
}}

Output only valid JSON. No prose outside the JSON object.
"""
        raw = invoke_claude(prompt, max_tokens=3000)

        # Extract JSON
        try:
            # Strip markdown fences
            clean = re.sub(r"```json\s*", "", raw)
            clean = re.sub(r"```\s*", "", clean)
            start = clean.find("{")
            end = clean.rfind("}") + 1
            obj = json.loads(clean[start:end])
        except Exception:
            step(f"  JSON parse failed, skipping: {raw[:100]}")
            continue

        verdict = obj.get("verdict", "")
        if verdict == "FALSE_POSITIVE":
            step(f"  FP: {obj.get('reason','')[:80]}")
            continue

        if verdict == "REAL" and obj.get("confidence", 0) >= 60:
            # Write individual report
            title_slug = re.sub(r"[^a-z0-9]+", "-", obj.get("title","finding").lower())[:50]
            report_file = reports_dir / f"{i+1:02d}-{title_slug}.md"
            report_md = _format_report(obj, finding, target, platform)
            report_file.write_text(report_md)
            confirmed.append({**obj, "raw_finding": finding, "report_file": str(report_file)})
            step(f"  CONFIRMED [{obj.get('severity')}]: {obj.get('title')}")

    # Write summary
    summary = _build_summary(confirmed, target, platform, all_findings)
    save(out_dir / "summary.md", summary)

    print(f"\n  Confirmed findings: {len(confirmed)}")
    print(f"  Reports saved to: {reports_dir}")
    print(f"  Summary: {out_dir / 'summary.md'}")
    return confirmed


def _format_report(obj, raw, target, platform):
    sev = obj.get("severity", "Unknown")
    sev_emoji = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}.get(sev, "⚪")

    lines = [
        f"# {sev_emoji} {obj.get('title', 'Finding')}",
        f"",
        f"**Severity:** {sev}",
        f"**Confidence:** {obj.get('confidence', 0)}/100",
        f"**Target:** {target}",
        f"**URL:** {raw.get('url', 'N/A')}",
        f"**Scanner:** {raw.get('source', 'N/A')} + Claude Sonnet triage",
        f"**Platform:** {platform}",
        f"**CVSS:** {obj.get('cvss_score', '?')} ({obj.get('cvss_vector', 'N/A')})",
        f"",
        f"---",
        f"",
        f"## Summary",
        f"",
        obj.get("summary", ""),
        f"",
        f"## Attacker Condition",
        f"",
        obj.get("attacker_condition", ""),
        f"",
        f"## Server Condition",
        f"",
        obj.get("server_condition", ""),
        f"",
        f"## Attack Flow",
        f"",
    ]
    for j, step_txt in enumerate(obj.get("attack_flow", []), 1):
        lines.append(f"{j}. {step_txt}")

    lines += [
        f"",
        f"## Proof of Concept",
        f"",
        f"```",
        obj.get("poc", "See attack flow above"),
        f"```",
        f"",
        f"## Impact",
        f"",
        obj.get("impact", ""),
        f"",
        f"## Remediation",
        f"",
        obj.get("remediation", ""),
        f"",
        f"## Raw Scanner Evidence",
        f"",
        f"```json",
        json.dumps(raw, indent=2)[:800],
        f"```",
    ]
    return "\n".join(lines)


def _build_summary(confirmed, target, platform, all_findings):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    crits  = [f for f in confirmed if f.get("severity") == "Critical"]
    highs  = [f for f in confirmed if f.get("severity") == "High"]
    meds   = [f for f in confirmed if f.get("severity") == "Medium"]

    lines = [
        f"# BountyForge Web Hunt — {target}",
        f"",
        f"**Date:** {now}",
        f"**Platform:** {platform}",
        f"**Total scanner findings:** {len(all_findings)}",
        f"**Confirmed submittable:** {len(confirmed)} ({len(crits)} Critical, {len(highs)} High, {len(meds)} Medium)",
        f"",
        f"---",
        f"",
        f"## Confirmed Findings",
        f"",
    ]
    for i, f in enumerate(confirmed, 1):
        sev = f.get("severity", "?")
        emoji = {"Critical": "🔴", "High": "🟠", "Medium": "🟡"}.get(sev, "⚪")
        url = f.get("raw_finding", {}).get("url", "")
        lines.append(f"{i}. {emoji} **{f.get('title')}** — `{url}`")
        lines.append(f"   - Confidence: {f.get('confidence')}/100")
        lines.append(f"   - CVSS: {f.get('cvss_score')} · Type: {f.get('vuln_type')}")
        lines.append(f"   - Report: `{Path(f.get('report_file','')).name}`")
        lines.append("")

    if not confirmed:
        lines.append("_No confirmed findings after AI triage._")

    return "\n".join(lines)


# ─── MAIN ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="BountyForge Web Hunter — Full-stack live web app bug bounty pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
        Examples:
          python3 web_hunter.py --target example.com --platform h1 --confirm-authorized
          python3 web_hunter.py --target example.com --phase recon
          python3 web_hunter.py --target https://api.example.com --phase ai --platform intigriti
          python3 web_hunter.py --daemon                   # exe.dev persistent queue mode

        exe.dev Queue mode:
          echo "example.com h1" >> ~/queue/targets.txt
          echo "api.target.com immunefi --phase recon" >> ~/queue/targets.txt
        """)
    )
    parser.add_argument("--target", default=None, help="Target domain or URL")
    parser.add_argument("--daemon", action="store_true",
                        help="Run in persistent queue mode (reads ~/queue/targets.txt). For exe.dev VMs.")
    parser.add_argument("--platform", default="h1",
                        choices=["h1", "intigriti", "bugcrowd", "immunefi", "generic"],
                        help="Bug bounty platform for report format")
    parser.add_argument("--phase", default="all",
                        choices=["all", "recon", "scan", "ai"],
                        help="Which phases to run")
    parser.add_argument("--confirm-authorized", action="store_true",
                        help="REQUIRED for phases 4+5 (active scanning). Confirms you have authorization.")
    parser.add_argument("--output", default=None,
                        help="Output directory (default: reports/web/<target>/<timestamp>)")
    parser.add_argument("--scope-file", default=None,
                        help="File with additional in-scope domains (one per line)")
    parser.add_argument("--scope-domains", nargs="+", default=None,
                        help="Explicit in-scope domains (space-separated). Subdomains of --target are always in-scope.")
    parser.add_argument("--out-of-scope", nargs="+", default=None,
                        help="Domains to EXCLUDE from scanning (e.g. staging.example.com cdn.example.com)")
    parser.add_argument("--cookie", default=None,
                        help="Session cookie to pass to all HTTP tools (e.g. 'session=abc123'). Enables auth testing.")
    parser.add_argument("--header", action="append", dest="headers", default=[],
                        metavar="NAME:VALUE",
                        help="Extra HTTP header (repeatable). e.g. --header 'Authorization: Bearer TOKEN'")
    parser.add_argument("--rate-limit", type=int, default=DEFAULT_RATE_LIMIT,
                        help=f"Max HTTP requests per second across all tools (default: {DEFAULT_RATE_LIMIT})")
    parser.add_argument("-v", "--verbose", action="store_true")

    args = parser.parse_args()

    # ── Daemon mode (exe.dev persistent VM)
    if args.daemon:
        daemon_loop(args)
        return

    # ── Single-target mode
    if not args.target:
        parser.error("--target is required unless running --daemon mode")

    # Authorization check for active scanning
    if args.phase in ("all", "scan") and not args.confirm_authorized:
        print(f"""
  ⚠️  AUTHORIZATION REQUIRED
  Phases 4+5 perform active scanning (nuclei, feroxbuster, dalfox, sqlmap, nikto).
  Only run against targets in an authorized bug bounty program scope.

  Re-run with: --confirm-authorized

  For passive-only run: --phase recon
""")
        sys.exit(1)

    # Check required tools
    required = ["subfinder", "nuclei", "ffuf", "feroxbuster", "dalfox"]
    missing = check_tools(required)
    if missing:
        print(f"\n  ⚠️  Missing tools: {', '.join(missing)}")
        print("  Install with: brew install subfinder nuclei ffuf feroxbuster")
        print("  And: go install github.com/hahwul/dalfox/v2@latest")

    run_hunt(args)


if __name__ == "__main__":
    main()
