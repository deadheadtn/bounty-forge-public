<p align="center">
  <img src="docs/banner.jpg" alt="BountyForge" width="100%" />
</p>

# BountyForge — AI-Assisted Vulnerability Research Pipeline

[![CI](https://github.com/deadheadtn/bounty-forge-public/actions/workflows/ci.yml/badge.svg)](https://github.com/deadheadtn/bounty-forge-public/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![AWS Bedrock](https://img.shields.io/badge/LLM-AWS%20Bedrock%20%7C%20Anthropic-orange.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Automated vulnerability research pipeline combining static code auditing (`workflow.py`), live web hunting (`web_hunter.py`), a FastAPI endpoint scanner service (`shelley.py`), and a Burp Suite MCP bridge (`bountyforge_local/burp_bridge.py`) triaged by AI models via AWS Bedrock (with optional Anthropic / `exe.dev` gateway fallback).

> **Authorized targets only.** Active scanning (`--confirm-authorized` / Phases 4–5) must strictly be used against programs with explicit scope permission.

---

## Architecture

```mermaid
flowchart LR
    Host["runner.py (Host CLI)"] -->|docker exec| Kali["Kali Linux Container"]
    Kali --> Code["workflow.py (Semgrep + Chunker)"]
    Kali --> Web["web_hunter.py (subfinder · httpx · katana · nuclei · dalfox · sqlmap)"]
    Burp["Burp Suite Pro MCP (:9876)"] -->|SSE| Bridge["bountyforge_local/burp_bridge.py"]
    Bridge -->|SSH queue| Shelley["shelley.py (FastAPI Scanner API)"]
    Code --> Bedrock["AWS Bedrock / Claude Sonnet & Haiku"]
    Web --> Bedrock
    Shelley --> Bedrock
    Bedrock --> Reports["reports/ (Markdown + JSON)"]
```

---

## Repository Layout

```text
bounty-forge-public/
├── Dockerfile                      # Kali Linux image with full Go/Python recon toolchain
├── runner.py                       # Host-side container driver (docker exec, no SSH needed)
├── workflow.py                     # Static code audit pipeline (source repos & Solidity)
├── web_hunter.py                   # Live web bug bounty pipeline (6-phase recon & triage)
├── shelley.py                      # FastAPI automated endpoint scanner service
├── METHODOLOGY.md                  # End-to-end audit process & false-positive kill-gates
├── bountyforge_local/
│   ├── burp_bridge.py              # Local Burp Suite MCP -> remote scanner bridge
│   └── README.md                   # Two-machine runbook & operations guide
├── .github/workflows/ci.yml        # Automated Python syntax & validation workflow
├── .env.example                    # Environment variables template
└── LICENSE
```

---

## Quick Start

### 1. Configure Environment

```bash
cp .env.example .env
aws configure   # Required for Bedrock inference (bedrock:InvokeModel)
```

| Variable | Default | Purpose |
|---|---|---|
| `AWS_REGION` | `us-east-1` | AWS Bedrock region for cross-region Claude inference |
| `ANTHROPIC_API_KEY` | *(optional)* | Direct Anthropic API fallback if not using Bedrock |
| `BOUNTY_FORGE_HOST` | `scanner.example.com` | Remote scanner VM host for `shelley.py` / `burp_bridge.py` |
| `DISCORD_WEBHOOK` | *(optional)* | Webhook URL for real-time confirmed-finding alerts |
| `NOTIFY_EMAIL` | *(optional)* | Optional notification address |

### 2. Build the Docker Image

```bash
python3 runner.py build
# First build installs Go recon tools + nuclei templates (~10-15 min)
```

### 3. Live Web Hunt (Authorized Targets Only)

```bash
python3 runner.py web --target example.com --platform h1
python3 runner.py web --target example.com --platform intigriti --phase recon
python3 runner.py web --target example.com --scope-file scope.txt --platform bugcrowd
```

### 4. Static Source-Code Audit

```bash
git clone https://github.com/org/target-app /tmp/target-app
python3 runner.py code --repo /tmp/target-app --platform intigriti
python3 runner.py code --repo /tmp/defi-protocol --solidity --platform immunefi
```

### 5. Container Utilities & Direct Execution

```bash
python3 runner.py shell          # Interactive shell inside the container
python3 runner.py logs           # Tail container output
python3 runner.py stop           # Stop container

# Direct host execution without Docker:
pip3 install boto3 semgrep arjun
python3 workflow.py /path/to/repo --platform intigriti
python3 web_hunter.py --target example.com --platform h1 --confirm-authorized
```

---

## Pipelines & Verification Gates

### Static Code Pipeline (`workflow.py`)

```text
Stage 0  Semgrep       SAST scan (p/owasp-top-ten, p/secrets, lang-specific)
Stage 1  Preprocess    Walk repo, chunk files (~16k chars), tag role (auth/api/data/general)
Stage 2  Finding       High-recall dual-prompt routing (Claude Haiku via Bedrock)
Stage 3  Semi-Triage   Domain-aware kill-gates -> REAL / NEEDS_VALIDATION / FALSE_POSITIVE
Stage 4  Final Triage  Deep validation (Claude Sonnet) -> platform-formatted Markdown report
```

> **Read [METHODOLOGY.md](METHODOLOGY.md) first.** It defines the end-to-end process (`Scope -> Recon -> Discovery -> Triage -> Validation -> Report`) and the strict kill-gates that hold unproven assumptions as `NEEDS VALIDATION`.

**Dual-prompt routing (Stage 2):**
- `auth` / `api_handler` chunks -> IDOR / RBAC / Privilege Escalation prompt
- `data_layer` / `file_handling` / `general` chunks -> SQLi / SSRF / XSS / Command Injection prompt

### Live Web Pipeline (`web_hunter.py`)

```text
Phase 1  Subdomain Enum      subfinder + crt.sh
Phase 2  Probe & Tech        httpx alive host & stack fingerprinting
Phase 3  URL Discovery       katana + gau + waybackurls + arjun
Phase 4  Active Scan         nuclei + feroxbuster + ffuf + dalfox
Phase 5  Deep Checks         sqlmap + nikto
Phase 6  AI Triage           Claude Sonnet rating, deduplication & report generation
```

### Burp Suite Bridge (`bountyforge_local/burp_bridge.py`) & `shelley.py`

See [bountyforge_local/README.md](bountyforge_local/README.md) for running the local Burp Suite Pro MCP SSE bridge (`127.0.0.1:9876`) with the FastAPI endpoint scanner service (`shelley.py`).

---

## Model Mapping

| Stage | Static (`workflow.py`) | Live Web (`web_hunter.py`) |
|---|---|---|
| Finding / Recon | `us.anthropic.claude-haiku-4-5-20251001-v1:0` | Tooling (`nuclei`, `dalfox`, `sqlmap`) |
| Semi-Triage | `us.anthropic.claude-haiku-4-5-20251001-v1:0` | Rule filtering & deduplication |
| Final Triage | `us.anthropic.claude-sonnet-4-6` (Bedrock) | `us.anthropic.claude-sonnet-4-6` (Bedrock / Anthropic) |

High-volume chunk screening uses Haiku; Sonnet runs only on candidate findings needing deep verification.

---

## Cost Estimate (Static Audit)

| Repo size | Chunks | Stage 2 (GLM-4.7) | Stage 3 (GLM-5) | Stage 4 (Claude) |
|-----------|--------|--------------------|------------------|-------------------|
| Small — 10k LOC | ~50 | 50× | ~15× | ~5× |
| Medium — 100k LOC | ~500 | 500× | ~150× | ~30× |
| Large — 500k LOC | ~2500 | 2500× | ~500× | ~80× |

---

## Output

```
reports/
├── web/<target>/<timestamp>/
│   ├── subdomains.txt
│   ├── alive_hosts.txt
│   ├── fingerprint.json
│   ├── nuclei_findings.json
│   ├── dalfox_xss.txt
│   ├── sqlmap_findings.txt
│   ├── all_findings.json
│   ├── summary.md               ← executive summary
│   └── reports/01-finding.md   ← one file per confirmed vuln
└── code/<repo>/<timestamp>/
    ├── semgrep-results.json
    ├── summary_TIMESTAMP.md
    └── 01_Finding_Title_TIMESTAMP.md
```

---

## Bug Bounty Hunting — What to Look For

> A red-team checklist of high-value vulnerability classes, ordered by ROI for bug bounty.

### Tier 1 — Critical / High (submit immediately)

**Broken Access Control / IDOR**
- Can you access another user's resource by changing a numeric ID (`/api/invoices/1337`)?
- Does the server check ownership or just authentication?
- UUIDs don't prevent IDOR — test by creating two accounts and swapping object IDs
- Batch endpoints (`/api/users/bulk`) often skip per-object authorization checks

**Authentication Bypass**
- JWT: `alg=none` attack, key confusion (RS256 → HS256 with public key), missing `aud`/`iss` validation
- Password reset: predictable tokens, token reuse after use, no expiry, host header injection (`Host: attacker.com`)
- OAuth: open redirect in `redirect_uri`, `state` parameter not validated (CSRF), implicit flow token leakage in referrer
- MFA bypass: response manipulation (`"mfa_required": false`), backup codes brute-force, race conditions on OTP

**Server-Side Request Forgery (SSRF)**
- Any URL input the server fetches: webhooks, integrations, PDF generators, image fetchers, import-from-URL features
- Target: `http://169.254.169.254/` (AWS IMDS), `http://localhost/admin`, internal hostnames
- Bypasses: DNS rebinding, `http://127.1/`, `http://[::1]/`, `http://0/`, decimal IP (`http://2130706433/`), redirect chains

**Remote Code Execution**
- Deserialization: Java (`ObjectInputStream`), PHP (`unserialize()`), Python (`pickle`), Ruby (`Marshal`)
- Template injection: Jinja2 `{{7*7}}`, Twig, Freemarker, Velocity — look for user input in template strings
- Command injection: `exec()`, `system()`, `subprocess`, backticks — look for shell=True with user data
- File upload: bypass extension checks, polyglot files (GIF+PHP), path traversal in filename, SSRF via SVG/XML

**SQL Injection**
- Error-based: single quote `'`, `' OR '1'='1`, watch for DB errors leaking info
- Blind boolean: change behavior with `AND 1=1` vs `AND 1=2`
- Time-based: `; WAITFOR DELAY '0:0:5'--` (MSSQL), `AND SLEEP(5)` (MySQL)
- Second-order: data stored then used unsanitized in a later query
- ORM misuse: raw queries inside ORM code (`WHERE id = #{userInput}`)

---

### Tier 2 — High (strong impact, harder to exploit)

**Privilege Escalation**
- Vertical: can a `viewer` role call an `admin` API endpoint? Test every endpoint regardless of UI visibility
- Horizontal: same-tier user accessing peer resources (check `org_id`, `team_id`, `workspace_id` isolation)
- Role assignment: can a user assign themselves a higher role? Check POST /users/me/role, PATCH /profile
- Mass assignment: JSON body params that shouldn't be user-writable (`"role": "admin"`, `"is_verified": true`)

**Business Logic**
- Negative quantities in cart/transfers — does the server validate sign?
- Skip payment step — complete order by replaying a success callback without paying
- Race conditions: double-spend, coupon reuse, simultaneous requests to pass a one-time check
- State machine bypass: jump from `pending` to `approved` skipping `review`

**XXE (XML External Entity)**
- Any XML input: file upload (DOCX/XLSX/SVG), SOAP endpoints, RSS/Atom parsers
- Blind XXE via DNS OOB when direct exfil is blocked
- SVG files uploaded as images are a common XXE entry point

**Path Traversal / LFI**
- `../../../etc/passwd` and URL-encoded variants (`%2e%2e/`, `..%2f`)
- File download endpoints: `?file=report.pdf` → `?file=../../etc/shadow`
- ZIP slip: archive extraction without path sanitization

---

### Tier 3 — Medium (still worth submitting)

**Cross-Site Scripting (XSS)**
- Stored XSS in profile fields, comments, notifications — higher impact than reflected
- DOM XSS: `location.hash`, `document.write`, `innerHTML` with user-controlled data
- CSP bypass: `script-src 'unsafe-inline'`, JSONP endpoints on whitelisted origins, open redirects on CDNs

**Subdomain Takeover**
- Dangling CNAME pointing to deprovisioned cloud service (S3, Heroku, GitHub Pages, Fastly)
- Check every subdomain from Phase 1: `dig CNAME sub.target.com` → `<something>.s3.amazonaws.com` → try to claim it

**Open Redirect**
- `?next=`, `?redirect=`, `?return_to=`, `?url=` — redirect to `https://evil.com`
- Upgrade to account takeover if the redirect carries an OAuth token in the URL

**Information Disclosure**
- `.git/` exposed — `git clone https://target.com/.git` to reconstruct source
- `/actuator/env`, `/actuator/heapdump` — Spring Boot exposed endpoints
- API keys, tokens, secrets in JS bundles (look in `gau`/`waybackurls` output)
- Stack traces, verbose error messages exposing internal paths/versions

**CORS Misconfiguration**
- `Origin: https://attacker.com` — does the response reflect it with `Access-Control-Allow-Credentials: true`?
- `Origin: null` accepted — exploitable from sandboxed iframes

---

### Workflow Tips from Practice

**Recon is the multiplier** — more scope = more attack surface. Run Phase 1 broadly, then focus Phase 4-5 on the most interesting subdomains (admin panels, API gateways, staging environments).

**Follow the data, not the UI** — the frontend only shows what's intended. Proxy all traffic through Burp/Caido. Look for API calls the UI makes that aren't documented.

**Second accounts are mandatory** — create `attacker@` and `victim@` accounts on every target. Every authorization test needs both.

**Chain findings** — a low-severity open redirect + a medium SSRF might chain to a critical. An XSS on a subdomain + a CORS misconfiguration on the main domain can escalate. Think in chains, not individual bugs.

**Read the changelog / commit history** — security fixes in open source targets telegraph where vulnerabilities exist. A commit titled "fix: validate user ownership" tells you exactly where to look for the pre-fix pattern elsewhere.

**Nuclei is signal, not verdict** — nuclei findings need manual confirmation before submitting. A nuclei hit on a misconfiguration template is a starting point, not a report.

**Rate-limit sensitive endpoints yourself** — before running aggressive tooling, manually check if the program has rate-limiting rules. Getting banned voids your scope.

---

## Legal

Only run against targets explicitly listed in an authorized bug bounty program scope. Active scanning (Phases 4+5, `--confirm-authorized`) must only be used against in-scope targets. The authors assume no liability for unauthorized use.

## License

[MIT](LICENSE)
