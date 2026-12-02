#!/usr/bin/env python3
"""
Shelley — Automated Endpoint Scanner API
=========================================
Runs on your remote scanner VM (configured via BOUNTY_FORGE_HOST).
Acts as a lightweight Burp-like automated scanner:
  - Submit a URL or raw HTTP request
  - Runs: httpx fingerprint → param extraction → dalfox XSS → nuclei templates → sqlmap
  - AI triage via exe.dev LLM gateway (169.254.169.254) or Anthropic/Bedrock
  - Returns platform-formatted bug report
"""

import asyncio
import json
import os
import re
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, urlencode, parse_qs

# ── FastAPI ──────────────────────────────────────────────────────────────────
try:
    from fastapi import FastAPI, HTTPException, BackgroundTasks
    from fastapi.responses import HTMLResponse, JSONResponse
    from pydantic import BaseModel
    import uvicorn
except ImportError:
    import sys
    subprocess.run([sys.executable, "-m", "pip", "install", "fastapi", "uvicorn[standard]", "pydantic"], check=True)
    from fastapi import FastAPI, HTTPException, BackgroundTasks
    from fastapi.responses import HTMLResponse, JSONResponse
    from pydantic import BaseModel
    import uvicorn

# ── Config ────────────────────────────────────────────────────────────────────
REPORTS_DIR = Path(os.environ.get("SHELLEY_REPORTS_DIR", Path.home() / "shelley_reports"))
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

LLM_GATEWAY = "http://169.254.169.254/gateway/llm/anthropic"
NOTIFY_EMAIL = os.environ.get("NOTIFY_EMAIL", "")

# Tool paths (prefer ~/go/bin for projectdiscovery tools)
def which(name: str) -> Optional[str]:
    go_bin = Path.home() / "go" / "bin" / name
    if go_bin.exists():
        return str(go_bin)
    local_bin = Path.home() / ".local" / "bin" / name
    if local_bin.exists():
        return str(local_bin)
    r = subprocess.run(["which", name], capture_output=True, text=True)
    return r.stdout.strip() or None

HTTPX    = which("httpx")
DALFOX   = which("dalfox")
NUCLEI   = which("nuclei")
SQLMAP   = which("sqlmap") or "/usr/bin/sqlmap"
KATANA   = which("katana")
GAU      = which("gau")
FFUF     = which("ffuf")

# ── State (in-memory) ─────────────────────────────────────────────────────────
scans: dict[str, dict] = {}   # scan_id → {status, url, findings, report, created_at}

# ── App ────────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="Shelley Scanner",
    description="Automated Burp-like endpoint scanner — powered by exe.dev",
    version="1.0.0"
)

# ── Models ────────────────────────────────────────────────────────────────────
class ScanRequest(BaseModel):
    url: str
    platform: str = "h1"              # h1 | intigriti | bugcrowd | generic
    confirm_authorized: bool = False   # must be True to run active scanners
    cookie: str = ""                   # optional session cookie
    headers: dict = {}                 # optional extra headers
    scope: list[str] = []              # optional extra in-scope domains
    phases: list[str] = []            # empty = all phases; or subset: ["recon","xss","sqli","nuclei","ai"]

class RawRequestScan(BaseModel):
    raw_http: str                      # paste a raw HTTP request (Burp-style)
    base_url: str                      # e.g. https://api.example.com
    platform: str = "h1"
    confirm_authorized: bool = False
    cookie: str = ""

# ── HTML Dashboard ────────────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
async def dashboard():
    rows = ""
    for sid, s in sorted(scans.items(), key=lambda x: x[1]["created_at"], reverse=True):
        status_emoji = {"pending": "⏳", "running": "🔄", "done": "✅", "error": "❌"}.get(s["status"], "?")
        n_findings = len(s.get("findings", []))
        rows += f"""
        <tr>
          <td><a href="/scans/{sid}">{sid[:8]}</a></td>
          <td><code>{s.get('url','')[:60]}</code></td>
          <td>{status_emoji} {s['status']}</td>
          <td>{n_findings}</td>
          <td>{s['platform']}</td>
          <td>{time.strftime('%H:%M:%S', time.localtime(s['created_at']))}</td>
        </tr>"""

    return f"""<!DOCTYPE html>
<html><head><title>Shelley Scanner</title>
<style>
  body {{ font-family: monospace; background: #111; color: #ddd; padding: 20px; }}
  h1 {{ color: #00ff88; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ border: 1px solid #333; padding: 8px; text-align: left; }}
  th {{ background: #1a1a1a; color: #00ff88; }}
  tr:hover {{ background: #1a1a1a; }}
  a {{ color: #00aaff; }}
  .btn {{ background: #00ff88; color: #111; border: none; padding: 8px 16px;
          cursor: pointer; font-family: monospace; font-size: 14px; }}
  input, select {{ background: #222; color: #ddd; border: 1px solid #444;
                   padding: 6px; font-family: monospace; width: 100%; }}
  .form-row {{ margin: 8px 0; }}
  label {{ color: #aaa; font-size: 12px; }}
</style>
</head>
<body>
<h1>🔍 Shelley — Bug Bounty Scanner</h1>
<p style="color:#888">Automated endpoint scanner | Set BOUNTY_FORGE_HOST in .env for external links</p>

<h2>New Scan</h2>
<form id="scanForm">
  <div class="form-row"><label>Target URL *</label><input id="url" placeholder="https://api.example.com/endpoint?user=1" /></div>
  <div class="form-row"><label>Platform</label>
    <select id="platform"><option value="h1">HackerOne</option><option value="intigriti">Intigriti</option>
    <option value="bugcrowd">Bugcrowd</option><option value="generic">Generic</option></select></div>
  <div class="form-row"><label>Cookie (optional)</label><input id="cookie" placeholder="session=abc123; auth=xyz" /></div>
  <div class="form-row">
    <input type="checkbox" id="authorized" style="width:auto">
    <label style="display:inline"> I confirm this target is authorized (required for active scanning)</label>
  </div>
  <br>
  <button class="btn" type="button" onclick="startScan()">▶ Start Scan</button>
  &nbsp;
  <button class="btn" type="button" style="background:#ff6644" onclick="window.location='/raw'">📋 Paste Raw HTTP Request</button>
</form>

<br><br>
<h2>Active Scans</h2>
<table>
  <tr><th>ID</th><th>URL</th><th>Status</th><th>Findings</th><th>Platform</th><th>Started</th></tr>
  {rows if rows else '<tr><td colspan="6" style="color:#666">No scans yet</td></tr>'}
</table>

<script>
async function startScan() {{
  const url = document.getElementById('url').value.trim();
  if (!url) {{ alert('URL required'); return; }}
  const r = await fetch('/scan', {{
    method: 'POST',
    headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify({{
      url: url,
      platform: document.getElementById('platform').value,
      cookie: document.getElementById('cookie').value,
      confirm_authorized: document.getElementById('authorized').checked
    }})
  }});
  const d = await r.json();
  if (d.scan_id) {{ window.location = '/scans/' + d.scan_id; }}
  else {{ alert(JSON.stringify(d)); }}
}}
</script>
</body></html>"""

# ── Raw HTTP paste page ────────────────────────────────────────────────────────
@app.get("/raw", response_class=HTMLResponse)
async def raw_page():
    return """<!DOCTYPE html>
<html><head><title>Shelley — Paste Request</title>
<style>
  body { font-family: monospace; background: #111; color: #ddd; padding: 20px; }
  h1 { color: #00ff88; }
  textarea { background: #1a1a1a; color: #ddd; border: 1px solid #444; padding: 8px;
             width: 100%; font-family: monospace; font-size: 13px; }
  input, select { background: #222; color: #ddd; border: 1px solid #444; padding: 6px; font-family: monospace; }
  .btn { background: #00ff88; color: #111; border: none; padding: 8px 16px; cursor: pointer; font-family: monospace; }
  .form-row { margin: 8px 0; }
  label { color: #aaa; font-size: 12px; }
</style>
</head>
<body>
<h1>📋 Paste Raw HTTP Request</h1>
<p style="color:#888">Paste a request from Burp/DevTools/curl. Shelley will extract all params and run XSS + SQLi + nuclei on them.</p>

<div class="form-row"><label>Base URL (scheme + host) *</label>
  <input id="base_url" placeholder="https://api.example.com" style="width:400px">
</div>
<div class="form-row"><label>Raw HTTP Request *</label>
  <textarea id="raw" rows="20" placeholder="GET /api/users?id=1&name=test HTTP/1.1\nHost: api.example.com\nCookie: session=abc\nAuthorization: Bearer xxx\n\n"></textarea>
</div>
<div class="form-row"><label>Platform</label>
  <select id="platform"><option value="h1">HackerOne</option><option value="intigriti">Intigriti</option>
  <option value="bugcrowd">Bugcrowd</option><option value="generic">Generic</option></select>
</div>
<div class="form-row">
  <input type="checkbox" id="authorized" style="width:auto">
  <label style="display:inline"> Authorized target</label>
</div>
<br>
<button class="btn" onclick="submit()">▶ Run Scan</button>
&nbsp;<a href="/" style="color:#00aaff">← Back</a>

<script>
async function submit() {
  const base_url = document.getElementById('base_url').value.trim();
  const raw = document.getElementById('raw').value.trim();
  if (!base_url || !raw) { alert('Base URL and raw request required'); return; }
  const r = await fetch('/scan/raw', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      base_url: base_url,
      raw_http: raw,
      platform: document.getElementById('platform').value,
      confirm_authorized: document.getElementById('authorized').checked
    })
  });
  const d = await r.json();
  if (d.scan_id) { window.location = '/scans/' + d.scan_id; }
  else { alert(JSON.stringify(d)); }
}
</script>
</body></html>"""

# ── Scan Detail Page ───────────────────────────────────────────────────────────
@app.get("/scans/{scan_id}", response_class=HTMLResponse)
async def scan_detail(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(404, "Scan not found")
    s = scans[scan_id]
    report_html = s.get("report", "").replace("\n", "<br>").replace("  ", "&nbsp;&nbsp;")
    findings_json = json.dumps(s.get("findings", []), indent=2)
    status_color = {"done": "#00ff88", "running": "#ffaa00", "error": "#ff4444", "pending": "#888"}.get(s["status"], "#888")
    n = len(s.get("findings", []))
    crits = sum(1 for f in s.get("findings", []) if f.get("severity", "").lower() in ("critical",))
    highs = sum(1 for f in s.get("findings", []) if f.get("severity", "").lower() == "high")
    phases_done = s.get("phases_done", [])

    # Live poll script
    poll_script = ""
    if s["status"] in ("running", "pending"):
        poll_script = f"""
<script>
setTimeout(function() {{ window.location.reload(); }}, 5000);
</script>"""

    return f"""<!DOCTYPE html>
<html><head><title>Scan {scan_id[:8]}</title>
<style>
  body {{ font-family: monospace; background: #111; color: #ddd; padding: 20px; }}
  h1, h2 {{ color: #00ff88; }}
  pre {{ background: #1a1a1a; padding: 16px; overflow-x: auto; font-size: 13px; white-space: pre-wrap; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 12px; }}
  .critical {{ background: #660000; color: #ff8888; }}
  .high {{ background: #664400; color: #ffaa55; }}
  .medium {{ background: #555500; color: #ffff77; }}
  .low {{ background: #1a3a1a; color: #88ff88; }}
  a {{ color: #00aaff; }}
  .phase {{ display: inline-block; padding: 2px 6px; margin: 2px; background: #1a2a1a; color: #88ff88; font-size: 11px; }}
</style>
{poll_script}
</head>
<body>
<a href="/">← All Scans</a>
<h1>Scan {scan_id[:8]}</h1>
<p><strong>URL:</strong> <code>{s.get('url', '')}</code></p>
<p><strong>Status:</strong> <span style="color:{status_color}">{'🔄' if s['status']=='running' else '✅' if s['status']=='done' else '❌' if s['status']=='error' else '⏳'} {s['status'].upper()}</span>
   &nbsp;|&nbsp; <strong>Platform:</strong> {s.get('platform','').upper()}
   &nbsp;|&nbsp; <strong>Findings:</strong> {n} ({crits} critical, {highs} high)
</p>
<p><strong>Phases completed:</strong> {' '.join(f'<span class="phase">{p}</span>' for p in phases_done) or '<span style="color:#666">none yet</span>'}</p>

{'<p style="color:#ffaa00">⏳ Auto-refreshing every 5 seconds...</p>' if s['status'] in ('running','pending') else ''}

<h2>Report</h2>
<pre>{s.get('report', s.get('log','Scan not started yet...'))}</pre>

<h2>Raw Findings JSON</h2>
<pre>{findings_json}</pre>

<h2>Download</h2>
<a href="/scans/{scan_id}/report.md">📄 Download Report (.md)</a>
&nbsp;|&nbsp;
<a href="/scans/{scan_id}/findings.json">📊 Download Findings (.json)</a>
</body></html>"""

# ── Download endpoints ─────────────────────────────────────────────────────────
@app.get("/scans/{scan_id}/report.md")
async def download_report(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(404)
    return HTMLResponse(
        content=scans[scan_id].get("report", "No report yet"),
        media_type="text/plain",
        headers={"Content-Disposition": f"attachment; filename=report-{scan_id[:8]}.md"}
    )

@app.get("/scans/{scan_id}/findings.json")
async def download_findings(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(404)
    return JSONResponse(content=scans[scan_id].get("findings", []))

# ── Start Scan endpoint ────────────────────────────────────────────────────────
@app.post("/scan")
async def start_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    scan_id = str(uuid.uuid4())
    scans[scan_id] = {
        "scan_id": scan_id,
        "url": req.url,
        "platform": req.platform,
        "status": "pending",
        "findings": [],
        "report": "",
        "log": "Queued...",
        "phases_done": [],
        "created_at": time.time(),
    }
    background_tasks.add_task(run_scan, scan_id, req)
    return {"scan_id": scan_id, "status": "started", "url": f"/scans/{scan_id}"}

# ── Start Raw HTTP Scan ────────────────────────────────────────────────────────
@app.post("/scan/raw")
async def start_raw_scan(req: RawRequestScan, background_tasks: BackgroundTasks):
    # Parse raw HTTP request into a ScanRequest
    url, cookie, headers = parse_raw_http(req.raw_http, req.base_url)
    scan_req = ScanRequest(
        url=url,
        platform=req.platform,
        confirm_authorized=req.confirm_authorized,
        cookie=cookie or req.cookie,
        headers=headers,
    )
    return await start_scan(scan_req, background_tasks)

# ── API: list scans ────────────────────────────────────────────────────────────
@app.get("/api/scans")
async def list_scans():
    return list(scans.values())

@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str):
    if scan_id not in scans:
        raise HTTPException(404)
    return scans[scan_id]

# ── Health check ───────────────────────────────────────────────────────────────
@app.get("/health")
async def health():
    tools = {
        "httpx": bool(HTTPX),
        "dalfox": bool(DALFOX),
        "nuclei": bool(NUCLEI),
        "sqlmap": bool(which("sqlmap")),
        "katana": bool(KATANA),
        "gau": bool(GAU),
        "ffuf": bool(FFUF),
    }
    return {"status": "ok", "tools": tools, "reports_dir": str(REPORTS_DIR)}

# ─────────────────────────────────────────────────────────────────────────────
# SCANNER ENGINE
# ─────────────────────────────────────────────────────────────────────────────

def log_scan(scan_id: str, msg: str):
    scans[scan_id]["log"] = scans[scan_id].get("log", "") + f"\n{msg}"
    print(f"[{scan_id[:8]}] {msg}")


async def run_scan(scan_id: str, req: ScanRequest):
    s = scans[scan_id]
    s["status"] = "running"
    workdir = REPORTS_DIR / scan_id
    workdir.mkdir(parents=True, exist_ok=True)

    phases_to_run = set(req.phases) if req.phases else {"fingerprint", "params", "nuclei", "xss", "sqli", "ai"}
    all_findings = []

    try:
        # ── Phase 1: Fingerprint ─────────────────────────────────────────
        if "fingerprint" in phases_to_run and HTTPX:
            log_scan(scan_id, "Phase 1: Fingerprinting with httpx...")
            fp = await run_cmd([HTTPX, "-u", req.url, "-json",
                                "-title", "-tech-detect", "-status-code",
                                "-content-length", "-response-time"], timeout=30)
            if fp:
                try:
                    fp_data = json.loads(fp.splitlines()[0])
                    s["fingerprint"] = fp_data
                    log_scan(scan_id, f"  Status: {fp_data.get('status-code')} | Tech: {fp_data.get('tech', [])}")
                except Exception:
                    pass
            s["phases_done"].append("fingerprint")

        # ── Phase 2: Param extraction & URL discovery ────────────────────
        param_urls = []
        if "params" in phases_to_run:
            log_scan(scan_id, "Phase 2: Extracting parameters...")
            param_urls = extract_param_urls(req.url)
            # Also try katana for JS-rendered params
            if KATANA:
                base = f"{urlparse(req.url).scheme}://{urlparse(req.url).netloc}"
                katana_out = await run_cmd([KATANA, "-u", base, "-d", "2",
                                            "-jc", "-silent", "-timeout", "15"], timeout=45)
                if katana_out:
                    for line in katana_out.splitlines():
                        if "?" in line:
                            param_urls.append(line.strip())
            param_urls = list(set(param_urls))[:20]   # cap at 20
            log_scan(scan_id, f"  Found {len(param_urls)} parameterised URLs")
            (workdir / "param_urls.txt").write_text("\n".join(param_urls))
            s["phases_done"].append("params")

        # ── Phase 3: Nuclei ──────────────────────────────────────────────
        if "nuclei" in phases_to_run and req.confirm_authorized and NUCLEI:
            log_scan(scan_id, "Phase 3: Running nuclei templates...")
            nuclei_args = [
                NUCLEI, "-u", req.url,
                "-tags", "cve,misconfig,default-login,exposure,token,auth-bypass",
                "-severity", "critical,high,medium",
                "-json-export", str(workdir / "nuclei.json"),
                "-silent", "-no-color",
                "-timeout", "20", "-rate-limit", "20",
            ]
            if req.cookie:
                nuclei_args += ["-H", f"Cookie: {req.cookie}"]
            await run_cmd(nuclei_args, timeout=120)
            nuclei_findings = load_nuclei_findings(workdir / "nuclei.json")
            all_findings.extend(nuclei_findings)
            log_scan(scan_id, f"  Nuclei: {len(nuclei_findings)} findings")
            s["phases_done"].append("nuclei")

        elif "nuclei" in phases_to_run and not req.confirm_authorized:
            log_scan(scan_id, "Phase 3: Skipped nuclei (confirm_authorized=false)")

        # ── Phase 4: XSS with dalfox ─────────────────────────────────────
        if "xss" in phases_to_run and req.confirm_authorized and DALFOX and param_urls:
            log_scan(scan_id, f"Phase 4: Running dalfox XSS on {min(len(param_urls), 5)} URLs...")
            xss_findings = []
            for purl in param_urls[:5]:
                dalfox_args = [DALFOX, "url", purl, "--format", "json",
                               "--silence", "--no-spinner", "--timeout", "15"]
                if req.cookie:
                    dalfox_args += ["--cookie", req.cookie]
                out = await run_cmd(dalfox_args, timeout=60)
                if out:
                    for line in out.splitlines():
                        if line.strip().startswith("{"):
                            try:
                                f = json.loads(line)
                                xss_findings.append({
                                    "severity": "High",
                                    "title": f"XSS — {f.get('param', purl)}",
                                    "url": purl,
                                    "tool": "dalfox",
                                    "poc": f.get("poc", ""),
                                    "evidence": f,
                                })
                            except Exception:
                                pass
            all_findings.extend(xss_findings)
            log_scan(scan_id, f"  Dalfox: {len(xss_findings)} XSS findings")
            s["phases_done"].append("xss")

        # ── Phase 5: SQLi with sqlmap (fast mode) ────────────────────────
        if "sqli" in phases_to_run and req.confirm_authorized and param_urls:
            log_scan(scan_id, f"Phase 5: Running sqlmap on top param URL...")
            top_url = param_urls[0] if param_urls else req.url
            sqli_args = [
                "python3", SQLMAP, "-u", top_url,
                "--batch", "--smart", "--level", "2", "--risk", "2",
                "--output-dir", str(workdir / "sqlmap"),
                "--forms", "--timeout=10", "--retries=1",
            ]
            if req.cookie:
                sqli_args += ["--cookie", req.cookie]
            out = await run_cmd(sqli_args, timeout=120)
            if out and ("sql injection" in out.lower() or "vulnerable" in out.lower()):
                all_findings.append({
                    "severity": "Critical",
                    "title": f"SQL Injection — {top_url}",
                    "url": top_url,
                    "tool": "sqlmap",
                    "evidence": out[-2000:],
                })
            log_scan(scan_id, f"  sqlmap: {'possible SQLi found' if out and 'vulnerable' in out.lower() else 'no SQLi found'}")
            s["phases_done"].append("sqli")

        # ── Phase 6: Sensitive path probe with ffuf ───────────────────────
        if "ffuf" in phases_to_run and req.confirm_authorized and FFUF:
            log_scan(scan_id, "Phase 6: Probing sensitive paths...")
            base = f"{urlparse(req.url).scheme}://{urlparse(req.url).netloc}"
            wordlist = create_sensitive_wordlist(workdir)
            ffuf_args = [
                FFUF, "-u", f"{base}/FUZZ",
                "-w", str(wordlist),
                "-mc", "200,201,202,301,302,401,403",
                "-o", str(workdir / "ffuf.json"),
                "-of", "json",
                "-c", "-s",
                "-rate", "30",
            ]
            await run_cmd(ffuf_args, timeout=60)
            ffuf_findings = load_ffuf_findings(workdir / "ffuf.json", base)
            all_findings.extend(ffuf_findings)
            log_scan(scan_id, f"  ffuf: {len(ffuf_findings)} sensitive paths")
            s["phases_done"].append("ffuf")

        # ── Phase 7: AI Triage ────────────────────────────────────────────
        s["findings"] = all_findings
        if "ai" in phases_to_run and all_findings:
            log_scan(scan_id, f"Phase 7: AI triage on {len(all_findings)} findings...")
            report = await ai_triage(req.url, all_findings, req.platform, scan_id)
            s["report"] = report
            log_scan(scan_id, "AI triage complete.")
            # Save report to disk
            report_path = workdir / f"report-{req.platform}.md"
            report_path.write_text(report)
            s["report_path"] = str(report_path)
        elif not all_findings:
            s["report"] = f"# Scan Complete — No Findings\n\n**URL:** {req.url}\n\nNo vulnerabilities detected.\n"
            log_scan(scan_id, "No findings — scan complete.")
        else:
            # No AI phase — just dump raw findings
            s["report"] = json.dumps(all_findings, indent=2)

        s["status"] = "done"
        # Optional email notification
        if NOTIFY_EMAIL:
            send_email_notify(NOTIFY_EMAIL, scan_id, req.url, all_findings)

    except Exception as e:
        s["status"] = "error"
        s["log"] = (s.get("log", "") or "") + f"\n\nERROR: {e}"
        log_scan(scan_id, f"SCAN ERROR: {e}")
        import traceback; traceback.print_exc()


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────

async def run_cmd(args: list, timeout: int = 60) -> str:
    """Run a command asynchronously, return stdout."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return stdout.decode("utf-8", errors="replace")
    except asyncio.TimeoutError:
        return ""
    except FileNotFoundError:
        return ""
    except Exception as e:
        print(f"run_cmd error {args[0]}: {e}")
        return ""


def extract_param_urls(url: str) -> list[str]:
    """Return the URL itself (if parameterised) + common param variations."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    if not params:
        return []
    results = [url]
    # Try each param individually as a test target
    for k in params:
        single = url.replace(f"{k}={params[k][0]}", f"{k}=SHELLEY_TEST")
        results.append(single)
    return list(set(results))


def parse_raw_http(raw: str, base_url: str) -> tuple[str, str, dict]:
    """Parse a raw HTTP request string → (full_url, cookie_header, headers_dict)."""
    lines = raw.strip().split("\n")
    method_line = lines[0] if lines else ""
    parts = method_line.split(" ")
    path = parts[1] if len(parts) > 1 else "/"
    url = base_url.rstrip("/") + path

    headers = {}
    cookie = ""
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
            if k.strip().lower() == "cookie":
                cookie = v.strip()
    return url, cookie, headers


def load_nuclei_findings(path: Path) -> list[dict]:
    if not path.exists():
        return []
    results = []
    for line in path.read_text().splitlines():
        if line.strip():
            try:
                j = json.loads(line)
                results.append({
                    "severity": j.get("info", {}).get("severity", "info").title(),
                    "title": j.get("info", {}).get("name", j.get("template-id", "?")),
                    "url": j.get("matched-at", ""),
                    "tool": "nuclei",
                    "template": j.get("template-id", ""),
                    "evidence": j.get("extracted-results", []),
                    "description": j.get("info", {}).get("description", ""),
                })
            except Exception:
                pass
    return results


def load_ffuf_findings(path: Path, base: str) -> list[dict]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text())
        results = []
        for r in data.get("results", []):
            status = r.get("status")
            if status in (200, 201, 202):
                sev = "Medium" if any(p in r.get("url","").lower() for p in [".env", ".git", "swagger", "actuator", "phpinfo", "backup", "dump"]) else "Low"
                results.append({
                    "severity": sev,
                    "title": f"Sensitive path exposed: {r.get('input', {}).get('FUZZ', '')}",
                    "url": r.get("url", ""),
                    "tool": "ffuf",
                    "status_code": status,
                    "content_length": r.get("length", 0),
                })
        return results
    except Exception:
        return []


def create_sensitive_wordlist(workdir: Path) -> Path:
    paths = [
        ".env", ".env.local", ".env.production", ".git/config", ".git/HEAD",
        "swagger.json", "swagger.yaml", "openapi.json", "openapi.yaml",
        "api-docs", "api-docs.json", "actuator", "actuator/health",
        "phpinfo.php", "info.php", "test.php", "debug.php",
        "backup.zip", "backup.sql", "database.sql", "dump.sql",
        "admin", "admin/login", "wp-admin", "wp-login.php",
        "robots.txt", "sitemap.xml", ".htaccess", ".htpasswd",
        "config.json", "config.yaml", "settings.py", "secrets.yaml",
        "v1/users", "v1/admin", "v2/users", "v2/admin",
        "api/v1/users", "api/v1/admin", "api/admin",
        "__pycache__/settings.cpython-39.pyc", "node_modules/.bin/",
        "vendor/autoload.php", "composer.json", "package.json",
    ]
    wl = workdir / "sensitive_paths.txt"
    wl.write_text("\n".join(paths))
    return wl


async def ai_triage(url: str, findings: list[dict], platform: str, scan_id: str) -> str:
    """Send findings to LLM gateway for triage + report generation."""
    findings_text = json.dumps(findings, indent=2)

    platform_fmt = {
        "h1": "HackerOne (## Title, ## Description, ## Steps to Reproduce, ## Impact, CVSS 3.1)",
        "intigriti": "Intigriti (## Summary, ## Steps to Reproduce, ## Impact, Impact Tag, CVSS 3.1)",
        "bugcrowd": "Bugcrowd (P1/P2/P3/P4, VRT category, ## Description, ## Steps, ## Impact)",
        "generic": "Generic security report (## Summary, ## Technical Details, ## PoC, ## Impact, ## Remediation)",
    }.get(platform, "HackerOne")

    prompt = f"""You are a world-class bug bounty researcher. I ran automated scanners against: {url}

Here are the raw tool findings:

```json
{findings_text}
```

For EACH finding with severity Critical or High (and notable Mediums):

1. Verify it is a real, exploitable vulnerability (not a false positive)
2. Assess the true severity (don't inflate — a missing header is Low, not Critical)
3. If real, write a complete {platform_fmt} formatted report

For each verified finding, output:

---
## [SEVERITY] Finding: [Title]

**Reportable:** YES / NO (and why if NO)
**True Severity:** Critical / High / Medium / Low
**Confidence:** 0-100

### Summary
[3-5 sentences. Present tense. What, where, how triggered, impact. No hedging.]

### Root Cause
[Exact URL, parameter, header, or code path]

### Attack Flow
1. Attacker does X
2. Server responds with Y
3. Attacker achieves Z

### Proof of Concept
```
[curl command or HTTP request]
```

### Impact
**Attacker Condition:** [what access level / position needed]
**Server Condition:** [default config or specific setup needed]
**CIA Impact:**
- Confidentiality: [what data can be read]
- Integrity: [what can be modified]
- Availability: [disruption possible]

### Remediation
[Specific fix]

### CVSS 3.1
AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N (Base Score: X.X)

---

At the end, output a summary table:
| Title | Severity | Reportable | Confidence |
|-------|----------|------------|------------|

If ALL findings are false positives or informational, say so clearly and explain why.
"""

    # Try exe.dev LLM gateway first (free on VM), then skip if unavailable
    try:
        import urllib.request
        body = json.dumps({
            "model": "claude-sonnet-4-5",
            "max_tokens": 4000,
            "messages": [{"role": "user", "content": prompt}]
        }).encode()
        req_obj = urllib.request.Request(
            f"{LLM_GATEWAY}/v1/messages",
            data=body,
            headers={
                "Content-Type": "application/json",
                "anthropic-version": "2023-06-01",
                "x-api-key": "shelley-vm-key",
            },
            method="POST"
        )
        with urllib.request.urlopen(req_obj, timeout=120) as resp:
            data = json.loads(resp.read())
            text = data["content"][0]["text"]
            return f"# Shelley AI Report\n**URL:** {url}\n**Platform:** {platform.upper()}\n**Scan ID:** {scan_id}\n\n---\n\n{text}"
    except Exception as e:
        print(f"LLM gateway error: {e}")
        # Fallback: return structured raw findings
        lines = [f"# Shelley Scan Report\n**URL:** {url}\n**Platform:** {platform.upper()}\n\n---\n"]
        for f in findings:
            sev = f.get("severity", "?")
            lines.append(f"## [{sev}] {f.get('title', '?')}")
            lines.append(f"**Tool:** {f.get('tool', '?')}  \n**URL:** {f.get('url', url)}")
            if f.get("poc"):
                lines.append(f"\n**PoC:** `{f['poc']}`")
            lines.append("")
        lines.append(f"\n> ⚠️ AI triage unavailable ({e}). Review findings manually.")
        return "\n".join(lines)


def send_email_notify(email: str, scan_id: str, url: str, findings: list):
    """Send scan complete email via exe.dev gateway."""
    crits = sum(1 for f in findings if f.get("severity", "").lower() == "critical")
    highs = sum(1 for f in findings if f.get("severity", "").lower() == "high")
    subject = f"Shelley scan complete — {url[:40]} ({crits}C {highs}H {len(findings)} total)"
    scanner_host = os.environ.get("BOUNTY_FORGE_HOST", "localhost:8000")
    body = f"Scan ID: {scan_id}\nURL: {url}\nFindings: {len(findings)} ({crits} critical, {highs} high)\n\nView: https://{scanner_host}/scans/{scan_id}"
    try:
        import urllib.request
        data = json.dumps({"to": email, "subject": subject, "body": body}).encode()
        req = urllib.request.Request(
            "http://169.254.169.254/gateway/email/send",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        urllib.request.urlopen(req, timeout=10)
    except Exception:
        pass


# ─────────────────────────────────────────────────────────────────────────────
# ENTRYPOINT
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    port = int(os.environ.get("SHELLEY_PORT", 80))
    host = os.environ.get("SHELLEY_HOST", "0.0.0.0")
    print(f"Shelley starting on {host}:{port}")
    print(f"Reports dir: {REPORTS_DIR}")
    print(f"Tools: httpx={bool(HTTPX)}, dalfox={bool(DALFOX)}, nuclei={bool(NUCLEI)}, sqlmap={bool(which('sqlmap'))}")
    uvicorn.run(app, host=host, port=port, log_level="info")
