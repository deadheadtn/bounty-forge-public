# vuln-workflow — AI Bug Bounty Pipeline

Automated vulnerability research pipeline combining static code analysis and live web hunting, triaged by AI models via AWS Bedrock. Inspired by se1en / CyKor (Feb + Jun 2026 blog posts).

**No external API keys needed** — everything runs through AWS Bedrock.

---

## Repository Layout

```
vuln-workflow/
├── Dockerfile          # Kali Linux image with full toolchain
├── runner.py           # Host-side driver (docker exec, no SSH needed)
├── workflow.py         # Static code audit pipeline (source repos)
├── web_hunter.py       # Live web bug bounty pipeline (live targets)
└── reports/            # All output lands here (host-mounted volume)
```

---

## Quick Start

### 1. Build the Docker image

```bash
python3 runner.py build
# First build takes ~10-15 min (Go tools + nuclei templates)
```

### 2. Live web hunt (authorized targets only)

```bash
python3 runner.py web --target example.com --platform h1
python3 runner.py web --target example.com --platform intigriti --phase recon
python3 runner.py web --target example.com --scope-file scope.txt --platform bugcrowd
```

### 3. Static source-code audit

```bash
# Clone the target repo first, then point at it
git clone https://github.com/org/target-app /tmp/target-app
python3 runner.py code --repo /tmp/target-app --platform intigriti
```

### 4. Manual shell (for ad-hoc tool use)

```bash
python3 runner.py shell          # bash inside the container
python3 runner.py logs           # tail container output
python3 runner.py stop           # teardown
```

### Without Docker (direct)

```bash
pip3 install boto3 semgrep arjun
python3 workflow.py /path/to/repo --platform intigriti
python3 web_hunter.py --target example.com --platform h1 --confirm-authorized
```

---

## Architecture

### Static Code Pipeline — `workflow.py`

```
Stage 0  Semgrep         SAST scan (p/owasp-top-ten, p/secrets, lang-specific)
Stage 1  Preprocess      Walk repo, chunk files (~1k tokens), tag by role
Stage 2  Finding         GLM-4.7 — dual-prompt routing, high recall
Stage 3  Semi-Triage     Domain-aware gates → REAL / NEEDS_VALIDATION / FALSE_POSITIVE
Stage 4  Final Triage    Claude Sonnet — reference-parity + assumption validation,
                         then platform-formatted report. Unproven assumptions are
                         held as "NEEDS VALIDATION" and never written as findings.
```

> **Read [METHODOLOGY.md](METHODOLOGY.md) first.** It defines the end-to-end process
> (Scope → Recon → Discovery → Triage → **Validation** → Report) and the kill-gates that
> prevent invalid/by-design submissions from reaching a program. Stage 3/4 in the code
> enforce those gates: reference-implementation parity, by-design detection, and
> runtime-semantics verification.

**Dual-prompt routing (Stage 2):**
- `auth` / `api_handler` chunks → IDOR/RBAC/PrivEsc prompt
- `data_layer` / `file_handling` / `general` → SQLi/SSRF/XSS/CmdInjection prompt

### Live Web Pipeline — `web_hunter.py`

```
Phase 1  Subdomain enum     subfinder + crt.sh
Phase 2  Probe & fingerprint httpx — alive hosts, status codes, tech stack
Phase 3  URL discovery       katana + gau + waybackurls + arjun
Phase 4  Active scan         nuclei + feroxbuster + ffuf + dalfox
Phase 5  Deep checks         sqlmap + nikto
Phase 6  AI triage           Claude Sonnet — rate, deduplicate, write reports
```

### Docker + runner.py

```
Host (runner.py)
  └── docker exec → vuln-runner (persistent Kali container)
        ├── volume: ./reports → /reports
        └── volume: ~/.aws   → /root/.aws (read-only, for Bedrock)
```

No SSH. `docker exec` is the control plane. Reports land on the host via bind mount.

---

## Model Mapping

| Stage | Original (se1en) | This workflow |
|-------|-----------------|---------------|
| Finding | GLM-4.7 | `zai.glm-4.7` (Bedrock) |
| Semi-Triage | GLM-5 | `zai.glm-5` (Bedrock) |
| Final Triage | GPT-5 / Codex | `us.anthropic.claude-sonnet-4-6` (Bedrock) |

GLM models handle the high-volume cheap passes. Claude only touches the final small set.

---

## Environment

- AWS credentials: `aws configure` or IAM role with `bedrock:InvokeModel` permission
- Region: `us-east-1` (GLM + Anthropic cross-region inference)
- Python 3.9+ with `boto3` (host-side runner only)

```bash
pip3 install boto3
aws configure
```

Optional — Discord alerts on confirmed findings:

```bash
DISCORD_WEBHOOK=https://discord.com/api/webhooks/... python3 web_hunter.py --target ...
```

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
