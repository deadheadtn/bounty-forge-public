"""
AI Vulnerability Detection Workflow
Inspired by se1en / CyKor blog posts (Feb & Jun 2026)

Stage 0 — Recon: Semgrep + auth model mapping (open source web mode)
Stage 1 — Preprocessing: Chunk repo, tag chunks by role (auth/api/data/general)
Stage 2 — Finding (GLM-4.7 / cheap): Dual-prompt routing, high recall
Stage 3 — Semi-Triage (GLM-5 / medium): Kill obvious false positives
Stage 4 — Final Triage (Claude Sonnet / expensive): Deep verification + report

All models via AWS Bedrock — no external API keys needed.
Alerts via Discord (optional). Reports saved locally in reports/.

Modes:
  default   — web app / open source (Go, TS, PHP, Python, Ruby, Java)
  --solidity — EVM smart contracts (.sol files)
  --platform — intigriti | h1 | bugcrowd | immunefi (report format)
"""

import os
import re
import sys
import json
import time
import shutil
import argparse
import textwrap
import subprocess
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional

# boto3 is NOT imported at module level — lazy-imported inside invoke_model()
# to avoid NoCredentialsError crashing the script before Stage 0-1 (purely local)

# ─── CONFIG ──────────────────────────────────────────────────────────────────

FINDING_MODEL    = "us.anthropic.claude-haiku-4-5-20251001-v1:0"  # Stage 2 — cheap, wide net
TRIAGE_MODEL     = "us.anthropic.claude-haiku-4-5-20251001-v1:0"  # Stage 3 — medium, kill FPs
FINAL_MODEL      = "us.anthropic.claude-sonnet-4-6"               # Stage 4 — expensive, deep verify

MAX_CHUNK_CHARS  = 16_000  # ~4k tokens — wider window captures multi-function vuln chains
CHUNK_OVERLAP    = 500     # chars of overlap between chunks to preserve cross-boundary context
MAX_FILE_BYTES   = 500_000 # Skip files bigger than this (generated/binary)
REGION           = "us-east-1"

# File extensions to scan
SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".rb", ".go",
    ".java", ".cs", ".rs", ".c", ".cpp", ".h", ".swift",
    ".vue", ".svelte", ".html", ".erb", ".ejs", ".twig",
    ".sol",  # Solidity (smart contract mode)
    ".env", ".yaml", ".yml", ".toml", ".ini", ".conf", ".config",
    ".json", ".xml", ".properties",
}

# Skip these directories
SKIP_DIRS = {
    "node_modules", ".git", "__pycache__", "vendor", "dist",
    "build", ".next", "coverage", "test", "tests", "spec",
    "fixtures", "mocks", "__tests__", ".venv", "venv",
    "testdata", "e2e", "cypress", "playwright", "storybook",
    "generated", "pb", "proto",
}

# Skip these file patterns (generated / test files)
SKIP_FILE_PATTERNS = [
    r".*_test\.go$", r".*\.test\.ts$", r".*\.spec\.ts$", r".*\.test\.js$",
    r".*\.pb\.go$", r".*\.gen\.go$", r"mock_.*\.go$", r".*_mock\.go$",
    r".*\.t\.sol$", r".*Test.*\.sol$", r".*Mock.*\.sol$",  # Solidity test/mock
]

# Auth-adjacent path keywords — route to IDOR/RBAC/JWT prompt instead of general
AUTH_PATH_KEYWORDS = [
    "permission", "auth", "role", "access", "middleware", "guard",
    "acl", "policy", "authorize", "token", "session", "privilege",
    "rbac", "iam", "identity", "principal", "ownership",
    "jwt", "oauth", "sso", "saml", "login", "signup", "register",
    "password", "credential", "mfa", "2fa", "totp", "verify",
]

# API handler path keywords
API_PATH_KEYWORDS = [
    "api", "route", "handler", "controller", "endpoint", "router",
    "http", "rest", "grpc", "graphql", "webhook",
]

# Data layer path keywords
DATA_PATH_KEYWORDS = [
    "store", "repo", "repository", "database", "query", "sql",
    "dao", "model", "schema", "migration", "orm",
]

# File handling path keywords
FILE_PATH_KEYWORDS = [
    "upload", "file", "render", "template", "export", "import",
    "attachment", "media", "asset", "download",
]

# Secrets / config file keywords — matched against filename (not directory path)
# These are file-level signals, not directory signals
SECRETS_FILENAMES = {
    ".env", ".env.local", ".env.production", ".env.staging", ".env.test",
    "application.yml", "application.yaml", "appsettings.json",
    "settings.py", "config.py", "local_settings.py",
    "database.yml", "database.yaml", "wp-config.php",
    "secrets.yml", "secrets.yaml", "credentials.json",
    "vault.yaml", "vault.yml", ".npmrc", ".pypirc",
}

SECRETS_PATH_KEYWORDS = [
    "secret", "credential", "vault", "keystore",
]

DISCORD_WEBHOOK = os.environ.get("DISCORD_WEBHOOK", "")  # optional

# ─── BEDROCK CLIENT ──────────────────────────────────────────────────────────

_bedrock_client = None

def _get_bedrock_client():
    """Lazy-init boto3 Bedrock client — only called when AI stages actually run."""
    global _bedrock_client
    if _bedrock_client is None:
        import boto3
        _bedrock_client = boto3.client("bedrock-runtime", region_name=REGION)
    return _bedrock_client


def check_aws_creds() -> bool:
    """Verify AWS credentials are configured before attempting Bedrock calls."""
    result = subprocess.run(
        ["aws", "sts", "get-caller-identity"],
        capture_output=True, text=True, timeout=10
    )
    if result.returncode != 0:
        print("[!] WARNING: AWS credentials not configured or AWS CLI missing.")
        print("    Stages 2-4 (AI analysis) will be skipped.")
        print("    Set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY or configure ~/.aws/credentials")
        return False
    return True


def invoke_model(model_id: str, prompt: str, max_tokens: int = 2048) -> str:
    """Universal Bedrock invoke via boto3 (no subprocess, no temp files)."""
    import boto3
    client = _get_bedrock_client()

    if model_id.startswith("us.anthropic.") or model_id.startswith("anthropic."):
        body = {
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }
    else:
        # Amazon Nova, AI21, Cohere, and others use messages format
        body = {
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": max_tokens,
        }

    response = client.invoke_model(
        modelId=model_id,
        body=json.dumps(body),
        contentType="application/json",
        accept="application/json",
    )

    result = json.loads(response["body"].read())

    # Extract text from various response shapes
    if "content" in result:        # Anthropic
        return result["content"][0]["text"]
    if "choices" in result:        # OpenAI-style
        return result["choices"][0]["message"]["content"]
    if "output" in result:         # Amazon Nova
        return result["output"]["message"]["content"][0]["text"]
    return str(result)


# ─── DATACLASSES ─────────────────────────────────────────────────────────────

@dataclass
class VulnCandidate:
    file_path: str
    chunk_index: int
    title: str
    vuln_type: str
    attacker_condition: str
    server_condition: str
    security_impact: str
    raw_finding: str
    confidence: int = 0
    stage2_pass: bool = False
    stage3_pass: bool = False
    final_report: str = ""
    # Stage 3 -> Stage 4 validation routing
    needs_validation: bool = False   # verdict was NEEDS_VALIDATION, not REAL
    must_verify: str = ""            # the exact assumption Stage 4 must prove
    gate_failed: str = ""            # gate that flagged it, if any


# ─── STAGE 1: PREPROCESSING ──────────────────────────────────────────────────

CONFIG_EXTENSIONS = {".env", ".yaml", ".yml", ".toml", ".ini", ".conf", ".config", ".json", ".xml", ".properties"}

def collect_files(repo_path: Path) -> list[Path]:
    """Walk repo, skip noise dirs/patterns, return in-scope source files."""
    skip_re = [re.compile(p) for p in SKIP_FILE_PATTERNS]
    files = []
    for f in repo_path.rglob("*"):
        if f.is_file() and f.suffix in SCAN_EXTENSIONS:
            # Skip noise directories
            if any(skip in f.parts for skip in SKIP_DIRS):
                continue
            # Config/secret files get a larger size limit — they're rarely huge
            size_limit = MAX_FILE_BYTES * 2 if f.suffix in CONFIG_EXTENSIONS else MAX_FILE_BYTES
            if f.stat().st_size > size_limit:
                continue
            # Skip generated/test file patterns
            name = f.name
            if any(r.match(name) for r in skip_re):
                continue
            files.append(f)
    return sorted(files)


def tag_chunk(filepath: str) -> str:
    """Tag a chunk by its role in the codebase for prompt routing."""
    fp = filepath.lower()
    fname = Path(filepath).name.lower()
    # Secrets/config files — matched on filename or strong path keywords
    if fname in SECRETS_FILENAMES or any(k in fp for k in SECRETS_PATH_KEYWORDS):
        return "secrets"
    if any(k in fp for k in AUTH_PATH_KEYWORDS):
        return "auth"
    if any(k in fp for k in API_PATH_KEYWORDS):
        return "api_handler"
    if any(k in fp for k in DATA_PATH_KEYWORDS):
        return "data_layer"
    if any(k in fp for k in FILE_PATH_KEYWORDS):
        return "file_handling"
    return "general"


def chunk_file(path: Path, repo_root: Path) -> list[tuple[str, str, str]]:
    """Split a file into overlapping chunks of MAX_CHUNK_CHARS.
    Returns list of (rel_path, tag, chunk_text).
    Overlap of CHUNK_OVERLAP chars preserves context at boundaries."""
    try:
        content = path.read_text(errors="ignore")
    except Exception:
        return []

    rel_path = str(path.relative_to(repo_root))
    tag = tag_chunk(rel_path)
    chunks = []
    start = 0
    while start < len(content):
        end = start + MAX_CHUNK_CHARS
        chunk = content[start:end]
        header = f"=== FILE: {rel_path} | OFFSET: {start} ===\n"
        chunks.append((rel_path, tag, header + chunk))
        if end >= len(content):
            break
        start = end - CHUNK_OVERLAP  # overlap preserves context at boundaries
    return chunks


# ─── STAGE 2: FINDING (GLM-4.7) — Dual-Prompt Routing ───────────────────────

# Prompt A: Auth/RBAC/IDOR/JWT/OAuth (for auth + api_handler tagged chunks)
FINDING_PROMPT_AUTH = """\
You are a security researcher specializing in authentication and authorization vulnerabilities.

Analyze this code chunk from {repo_name} ({language}) for ALL of the following:

ACCESS CONTROL:
1. IDOR — user can access/modify another user's resources via predictable IDs (numeric, UUID, etc.)
2. Missing authorization check — endpoint accessible without login or role verification
3. RBAC scope mismatch — permission check passes but doesn't verify the right resource/scope
4. Horizontal privilege escalation — same-level user can act on peer's resources
5. Vertical privilege escalation — lower-privilege role can reach higher-privilege action
6. Tenant/org isolation escape — user in org A can reach org B's data
7. Mass assignment — user-controlled JSON field sets privileged attribute (role, is_admin, verified)

JWT / TOKEN SECURITY:
8. JWT algorithm confusion — accepts alg=none, or RS256 public key used as HS256 secret
9. Missing JWT claim validation — no aud, iss, exp, or sub check
10. Insecure token storage or logging — JWT/bearer token written to logs or returned in URL
11. JWT secret weak or hardcoded — secret is a short string constant in code

PASSWORD RESET / ACCOUNT RECOVERY:
12. Predictable reset token — sequential ID, timestamp, or weak PRNG
13. Reset token not invalidated after use — old tokens still work
14. Host header injection in reset email — password reset URL built from Host header
15. No expiry on reset tokens — tokens valid indefinitely

OAUTH / SSO:
16. Missing state parameter — CSRF in OAuth flow
17. Open redirect_uri — accepts arbitrary domains, leaks auth code
18. Implicit flow token leakage — access token in URL fragment or referrer header
19. Account linking confusion — attacker links their OAuth to victim account

MFA:
20. MFA bypass via response manipulation — server trusts client-supplied mfa_required=false
21. OTP brute-force — no rate limit or lockout on verification endpoint
22. Backup code reuse — single-use codes can be replayed

CRITICAL: For each finding, you MUST specify all three fields explicitly:
- attacker_condition: exact privilege level + what they already control
- server_condition: default config vs non-default (plugin/flag required?)
- security_impact: C/I/A — which data exposed, which data modified, availability impact

Output a JSON array. If no findings, output [].

{{"findings": [
  {{
    "title": "Brief descriptive title",
    "vuln_type": "IDOR|Missing Auth|RBAC Scope Mismatch|PrivEsc|Tenant Escape|MassAssignment|JWT AlgConfusion|JWT Weak Secret|JWT Missing Claim|Reset Token|Host Header Injection|OAuth CSRF|OAuth Open Redirect|MFA Bypass|OTP Brute Force",
    "attacker_condition": "Exact privilege level (Anonymous/Viewer/Editor/Admin) + what they control",
    "server_condition": "default config OR specific plugin/flag required",
    "security_impact": "C: [data exposed] / I: [data modified] / A: [availability impact]",
    "snippet": "Exact relevant 2-5 code lines",
    "false_positive_risk": "Main reason this might be intentional or already mitigated"
  }}
]}}

File: {filepath}
```{language}
{chunk}
```
"""

# Prompt B: General web vulnerabilities (data_layer, file_handling, general)
FINDING_PROMPT_GENERAL = """\
You are a security researcher auditing {repo_name} ({language}) for web vulnerabilities.

Analyze this code chunk for ALL of the following:

INJECTION:
1. SQL Injection (direct) — unsanitized user input concatenated into queries
2. SQL Injection (second-order) — user input stored then used unsanitized in a later query
3. Command Injection — user input passed to exec(), system(), subprocess with shell=True, backticks
4. Template Injection (SSTI) — user input rendered inside a template string (Jinja2, Twig, Freemarker, Mako, Pebble, Velocity). Look for render(user_input), Template(user_input), or dynamic template construction
5. XXE — user-controlled XML/SVG/DOCX parsed without disabling external entities
6. LDAP Injection — user input inserted into LDAP filter strings

REQUEST FORGERY / REDIRECT:
7. SSRF — user-controlled URL fetched server-side (webhooks, URL import, proxy endpoints, image fetch)
8. Open Redirect — user-controlled destination in redirect/302 response
9. CORS misconfiguration — Origin reflected verbatim, null origin accepted, or overly broad wildcard with credentials

FILE OPERATIONS:
10. Path Traversal — user-controlled path components without sanitization (`../`)
11. Unsafe file upload — missing extension validation, MIME spoofing, path traversal in filename
12. Zip slip — archive extraction writes files outside intended directory

DESERIALIZATION / PARSING:
13. Unsafe deserialization — Java ObjectInputStream, PHP unserialize(), Python pickle.loads(), Ruby Marshal.load() on user data
14. Prototype pollution (JS) — recursive merge or object assign with user-controlled key `__proto__`

OUTPUT:
15. XSS stored — user input saved to DB, rendered unescaped in HTML later
16. XSS reflected — user input echoed directly into HTML response
17. DOM XSS — user input reaches innerHTML, document.write, location.href without sanitization

LOGIC:
18. Rate limit bypass — no throttle on sensitive operations (login, OTP, password reset, payment)
19. Business logic — negative quantities, integer overflow, state machine bypass, replay attack
20. Race condition — TOCTOU in critical operations (debit, coupon use, file write)

CRITICAL: For each finding specify:
- attacker_condition: exact access level and inputs needed
- server_condition: default config vs specific plugin/flag/env required
- security_impact: C/I/A — what data exposed, what modified, disruption possible

Output a JSON array. If no findings, output [].

{{"findings": [
  {{
    "title": "Brief descriptive title",
    "vuln_type": "SQLi|SQLi-2ndOrder|CmdInjection|SSTI|XXE|LDAPi|SSRF|Redirect|CORS|PathTraversal|FileUpload|ZipSlip|Deserial|ProtoPollution|XSS-Stored|XSS-Reflected|XSS-DOM|RateLimit|BusinessLogic|RaceCondition|Other",
    "attacker_condition": "Exact access level and required inputs",
    "server_condition": "default config OR specific plugin/flag/env required",
    "security_impact": "C: [data exposed] / I: [data modified] / A: [disruption possible]",
    "snippet": "Exact relevant 2-5 code lines",
    "false_positive_risk": "Main reason this might be intentional or already mitigated"
  }}
]}}

File: {filepath}
```{language}
{chunk}
```
"""

# Prompt C: Secrets / hardcoded credentials (for config + env files)
FINDING_PROMPT_SECRETS = """\
You are a security researcher scanning configuration files and source code for hardcoded secrets and credential exposure.

Analyze this file chunk from {repo_name} for:
1. Hardcoded API keys — AWS, GCP, Azure, Stripe, Twilio, SendGrid, GitHub, Slack tokens in code or config
2. Hardcoded passwords or database credentials — DB_PASSWORD, password=, secret= set to a real value
3. Private keys / certificates — PEM-encoded RSA/EC keys, SSH private keys
4. JWT secrets — jwt_secret, JWT_SECRET set to a weak or static string
5. Encryption keys — AES keys, HMAC secrets hardcoded as string constants
6. OAuth client secrets — client_secret hardcoded (not env var)
7. Internal URLs / endpoints — internal service addresses, admin URLs that shouldn't be in code
8. Debug / dev credentials left in production config — admin:admin, password: test, secret: changeme

For each finding:
- Only flag REAL values, not template placeholders like "YOUR_API_KEY" or "<your_secret>"
- Note whether this is in a committed config file (high risk) vs example/template file (lower risk)
- Identify the secret type and minimum impact if exposed

Output a JSON array. If no findings, output [].

{{"findings": [
  {{
    "title": "Brief descriptive title",
    "vuln_type": "HardcodedSecret|HardcodedPassword|PrivateKey|WeakJWTSecret|HardcodedOAuthSecret|InternalURL|DevCredential",
    "attacker_condition": "Anyone with read access to source code or repo",
    "server_condition": "File committed to VCS OR deployed in production image",
    "security_impact": "C: [service accessible] / I: [what attacker can do] / A: [disruption]",
    "snippet": "The line with the secret (redact the actual value after first 4 chars)",
    "false_positive_risk": "Is this a placeholder/example, or an actual value?"
  }}
]}}

File: {filepath}
```
{chunk}
```
"""

# Language detection by extension
LANG_MAP = {
    ".go": "Go", ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript",
    ".jsx": "JavaScript", ".py": "Python", ".php": "PHP", ".rb": "Ruby",
    ".java": "Java", ".cs": "C#", ".rs": "Rust", ".vue": "Vue",
    ".sol": "Solidity", ".swift": "Swift", ".html": "HTML",
}


def stage2_find(chunks: list[tuple[str, str, str]], repo_name: str = "target", verbose: bool = False) -> list[VulnCandidate]:
    """Run GLM-4.7 across all chunks with dual-prompt routing, collect raw candidates."""
    candidates = []
    total = len(chunks)

    for idx, (rel_path, tag, chunk_text) in enumerate(chunks):
        if verbose:
            print(f"  [Finding {idx+1}/{total}] [{tag}] {rel_path[:55]}", end="\r")

        # Route to the right prompt based on chunk tag
        lang = LANG_MAP.get(Path(rel_path).suffix, "code")
        if tag == "secrets":
            prompt = FINDING_PROMPT_SECRETS.format(
                repo_name=repo_name, filepath=rel_path, chunk=chunk_text,
            )
        elif tag in ("auth", "api_handler"):
            prompt = FINDING_PROMPT_AUTH.format(
                repo_name=repo_name, language=lang,
                filepath=rel_path, chunk=chunk_text,
            )
        else:
            prompt = FINDING_PROMPT_GENERAL.format(
                repo_name=repo_name, language=lang,
                filepath=rel_path, chunk=chunk_text,
            )

        try:
            response = invoke_model(FINDING_MODEL, prompt, max_tokens=2048)
            # Extract JSON — handle both array [] and wrapped {"findings": [...]} formats
            # Try wrapped format first
            start = response.find('"findings"')
            if start != -1:
                arr_start = response.find("[", start)
                arr_end = response.rfind("]") + 1
                items_raw = response[arr_start:arr_end] if arr_start != -1 else "[]"
            else:
                arr_start = response.find("[")
                arr_end = response.rfind("]") + 1
                items_raw = response[arr_start:arr_end] if arr_start != -1 else "[]"

            try:
                items = json.loads(items_raw)
            except json.JSONDecodeError:
                continue

            for item in items:
                if not isinstance(item, dict):
                    continue
                c = VulnCandidate(
                    file_path=rel_path,
                    chunk_index=idx,
                    title=item.get("title", "Unknown"),
                    vuln_type=item.get("vuln_type", "Other"),
                    attacker_condition=item.get("attacker_condition", ""),
                    server_condition=item.get("server_condition", ""),
                    security_impact=item.get("security_impact", ""),
                    raw_finding=json.dumps(item),
                )
                candidates.append(c)
        except Exception as e:
            if verbose:
                print(f"\n  [WARN] Chunk {idx} error: {e}")
            continue

        time.sleep(0.1)  # Light rate limiting

    if verbose:
        print()
    return candidates


# ─── STAGE 3: SEMI-TRIAGE (GLM-5) ────────────────────────────────────────────

SEMI_TRIAGE_PROMPT = """\
You are a senior security researcher performing false-positive triage. The target may be a web
application OR smart-contract / protocol code (Rust/Move/Cairo/Solidity). Apply the gates that fit.

A candidate is REAL only if it survives EVERY applicable gate below.

UNIVERSAL KILL-GATES (apply to all targets):
1. REFERENCE PARITY — If this code is a port of a canonical/reference implementation (e.g. a
   cross-chain protocol with an EVM reference), would the reference behave the SAME way? If the
   reference does the same thing, this is almost certainly BY DESIGN -> FALSE_POSITIVE.
2. BY-DESIGN / INTENDED OPERATIONAL PATTERN — Is this the documented deployment pattern (e.g.
   "initialize with 1 attester, raise threshold post-deploy")? Operator-misconfiguration risk is
   NOT a code vulnerability -> FALSE_POSITIVE (or informational at best).
3. RUNTIME / PLATFORM SEMANTICS — Does the claim depend on an asserted runtime behavior (storage
   TTL/eviction, integer overflow, signature/ordering semantics, reentrancy)? If that behavior has
   NOT been verified against docs/reference, the finding is UNPROVEN. Mark verdict NEEDS_VALIDATION,
   not REAL.
4. ATTACKER CONDITION REALISTIC — "Viewer role" realistic; "must own the DB" or "compromised admin
   key" alone (no code defect) is usually not.
5. MATERIAL IMPACT — Affects other users / funds / protocol integrity, not just self.

WEB-APP GATES (apply only if target is a web app):
6. Could a parent middleware/framework layer already block this (global auth, ORM parameterization)?
7. Does exploiting require a highly unlikely race or exact volatile state?

CANDIDATE:
Title: {title}
Type: {vuln_type}
File: {file_path}
Attacker Condition: {attacker_condition}
Server Condition: {server_condition}
Security Impact: {security_impact}
Code: {raw_finding}

Output JSON only (no prose). verdict is one of REAL, NEEDS_VALIDATION, FALSE_POSITIVE:
{{"verdict": "REAL|NEEDS_VALIDATION|FALSE_POSITIVE", "confidence": 0-100, "gate_failed": "which gate or null", "must_verify": "for NEEDS_VALIDATION: the exact assumption to prove in Stage 4, else null", "reason": "one line"}}
"""


def stage3_semi_triage(candidates: list[VulnCandidate], verbose: bool = False) -> list[VulnCandidate]:
    """GLM-5 removes obvious false positives."""
    survivors = []
    total = len(candidates)

    for idx, c in enumerate(candidates):
        if verbose:
            print(f"  [Semi-triage {idx+1}/{total}] {c.title[:50]}", end="\r")

        prompt = SEMI_TRIAGE_PROMPT.format(
            title=c.title,
            vuln_type=c.vuln_type,
            file_path=c.file_path,
            attacker_condition=c.attacker_condition,
            server_condition=c.server_condition,
            security_impact=c.security_impact,
            raw_finding=c.raw_finding[:500],
        )
        try:
            response = invoke_model(TRIAGE_MODEL, prompt, max_tokens=512)
            start = response.find("{")
            end = response.rfind("}") + 1
            if start == -1:
                continue
            result = json.loads(response[start:end])
            verdict = result.get("verdict")
            # REAL and NEEDS_VALIDATION both advance to Stage 4. NEEDS_VALIDATION
            # carries the assumption that Stage 4 must prove before it can be reported,
            # and is flagged so it can never be auto-written as a confident finding.
            if verdict in ("REAL", "NEEDS_VALIDATION"):
                c.stage2_pass = True
                c.confidence = result.get("confidence", 50)
                c.needs_validation = (verdict == "NEEDS_VALIDATION")
                c.must_verify = result.get("must_verify") or ""
                c.gate_failed = result.get("gate_failed") or ""
                survivors.append(c)
        except Exception as e:
            if verbose:
                print(f"\n  [WARN] Semi-triage error on '{c.title}': {e}")
            continue

        time.sleep(0.1)

    if verbose:
        print()
    return survivors


# ─── STAGE 4: FINAL TRIAGE (Claude Sonnet) ────────────────────────────────────

FINAL_TRIAGE_PROMPT = """\
You are a principal security engineer writing a complete bug bounty submission. The target may be a
web application OR smart-contract / protocol code. Severity is EARNED by validation, never assumed.

Candidate from semi-triage:
Title: {title}
Type: {vuln_type}
File: {file_path}
Attacker Condition: {attacker_condition}
Server Condition: {server_condition}
Security Impact: {security_impact}
Raw Finding: {raw_finding}
Needs validation: {needs_validation}
Assumption that MUST be proven before reporting: {must_verify}

STAGE 4 VALIDATION (do this BEFORE writing any report):
- REFERENCE PARITY: If this is ported code, compare against the canonical reference implementation.
  If the reference behaves the same, output FALSE POSITIVE (by design).
- ASSUMPTION CHECK: For every runtime/config/semantics assumption (especially "{must_verify}"),
  state how it is verified (doc, reference diff, or live test). If a load-bearing assumption is
  UNVERIFIED, you MUST output NEEDS VALIDATION (below) — do NOT write a confident report.
- VALIDATION TIER: A = empirically reproduced (live PoC / passing exploit test);
  B = statically airtight against verified semantics; C = depends on unverified assumptions.
  Only Tier A or B may be written as a submission. Tier C -> output NEEDS VALIDATION.

If a load-bearing assumption is unverified, output ONLY:
---
## NEEDS VALIDATION: {title}
**Unverified assumption:** [what must be proven]
**How to verify:** [exact test / reference diff / doc to check]
**Why it's not submittable yet:** [one line]
---

First, EXPLICITLY state all three:
1. ATTACKER CONDITION: exact privilege level, network position, required inputs
2. SERVER CONDITION: default config, or specific plugin/flag/env required?
3. CIA IMPACT: Confidentiality (what data?), Integrity (what modified?), Availability (disruption?)

Then produce a full {platform}-formatted bug report:

---
## {title}

**Severity:** Critical | High | Medium | Low
**Type:** [CWE-ID] / {vuln_type}
**File:** {file_path}
**Attacker Condition:** [from above]
**Server Condition:** [from above]

### Summary
[3-5 sentences. Present tense. What, where, how triggered, impact. No hedging.]

### Root Cause
[Exact code path, why the check fails or is absent]

### Attack Flow
1. [Actor + action]
2. [HTTP request or code trigger]
3. [Observed vs expected outcome]

### Proof of Concept
```
[Minimal HTTP request, curl command, or code to reproduce]
```

### Impact
Confidentiality: [specific data exposed]
Integrity: [specific data modified]
Availability: [disruption possible]

### Remediation
[Specific code fix — show the corrected function/check]

### CVSS 3.1
[AV:?/AC:?/PR:?/UI:?/S:?/C:?/I:?/A:? — Base Score: X.X]
---

If NOT exploitable after full analysis, output ONLY:
---
## FALSE POSITIVE: {title}
**Reason:** [Why this does not survive full context]
---
"""


def stage4_final_triage(candidates: list[VulnCandidate], platform: str = "intigriti", verbose: bool = False) -> list[VulnCandidate]:
    """Claude Sonnet does deep final verification and produces platform-formatted reports."""
    confirmed = []
    total = len(candidates)

    platform_notes = {
        "intigriti": "Include 'Impact Tag:' classification marker. Format for Intigriti submission.",
        "h1": "Include CVSS 3.1 vector string. Format for HackerOne submission.",
        "bugcrowd": "Map severity to P1/P2/P3/P4 alongside standard severity. Include VRT category.",
        "immunefi": "Include Asset Type, Blockchain/Tech Stack, Vulnerability Category metadata.",
        "generic": "Standard security report format.",
    }
    platform_hint = platform_notes.get(platform, platform_notes["generic"])

    for idx, c in enumerate(candidates):
        if verbose:
            print(f"  [Final triage {idx+1}/{total}] {c.title[:50]}")

        prompt = FINAL_TRIAGE_PROMPT.format(
            title=c.title,
            vuln_type=c.vuln_type,
            file_path=c.file_path,
            attacker_condition=c.attacker_condition,
            server_condition=c.server_condition,
            security_impact=c.security_impact,
            raw_finding=c.raw_finding[:800],
            platform=f"{platform} ({platform_hint})",
            needs_validation="YES" if c.needs_validation else "no",
            must_verify=c.must_verify or "(none flagged — still run reference-parity + assumption checks)",
        )
        try:
            response = invoke_model(FINAL_MODEL, prompt, max_tokens=4000)
            c.final_report = response
            # A report is only "confirmed" if it is neither a false positive nor
            # held for validation. NEEDS VALIDATION items are kept but never counted
            # as submittable findings.
            head = response[:160]
            c.stage3_pass = ("FALSE POSITIVE" not in head) and ("NEEDS VALIDATION" not in head)
            if c.stage3_pass:
                confirmed.append(c)
                if DISCORD_WEBHOOK:
                    notify_discord(c)
        except Exception as e:
            if verbose:
                print(f"  [WARN] Final triage error: {e}")
            continue

        time.sleep(0.3)

    return confirmed


# ─── DISCORD ALERT ────────────────────────────────────────────────────────────

def notify_discord(c: VulnCandidate):
    """Send a Discord notification for a confirmed finding."""
    import urllib.request
    msg = {
        "content": (
            f"🚨 **New Finding: {c.title}**\n"
            f"Type: `{c.vuln_type}` | File: `{c.file_path}`\n"
            f"Confidence: {c.confidence}%\n"
            f"Impact: {c.security_impact[:200]}"
        )
    }
    data = json.dumps(msg).encode()
    req = urllib.request.Request(
        DISCORD_WEBHOOK, data=data,
        headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        urllib.request.urlopen(req, timeout=5)
    except Exception:
        pass


# ─── REPORT GENERATION ────────────────────────────────────────────────────────

def save_reports(confirmed: list[VulnCandidate], repo_path: Path, output_dir: Path):
    """Save individual reports + summary to output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = time.strftime("%Y%m%d_%H%M%S")

    # Summary file
    summary_path = output_dir / f"summary_{timestamp}.md"
    with open(summary_path, "w") as f:
        f.write(f"# Vulnerability Scan Summary\n")
        f.write(f"**Target:** `{repo_path}`\n")
        f.write(f"**Date:** {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"**Confirmed Findings:** {len(confirmed)}\n\n")
        f.write("---\n\n")
        for i, c in enumerate(confirmed, 1):
            f.write(f"## Finding {i}: {c.title}\n")
            f.write(f"**Type:** {c.vuln_type} | **File:** `{c.file_path}` | **Confidence:** {c.confidence}%\n\n")
            f.write(c.final_report + "\n\n---\n\n")

    print(f"\n📄 Summary saved: {summary_path}")

    # Per-finding files
    for i, c in enumerate(confirmed, 1):
        safe_title = "".join(ch for ch in c.title if ch.isalnum() or ch in "_ -")[:40]
        report_path = output_dir / f"{i:02d}_{safe_title}_{timestamp}.md"
        with open(report_path, "w") as f:
            f.write(f"# {c.title}\n\n")
            f.write(f"**File:** `{c.file_path}`\n")
            f.write(f"**Type:** {c.vuln_type}\n")
            f.write(f"**Confidence:** {c.confidence}%\n\n")
            f.write(c.final_report)
        print(f"   → {report_path.name}")

    return summary_path


# ─── MAIN ─────────────────────────────────────────────────────────────────────

def run(repo_path: str, output_dir: str = "reports", platform: str = "intigriti",
        skip_semgrep: bool = False, verbose: bool = True):
    repo = Path(repo_path).resolve()
    if not repo.exists():
        print(f"ERROR: Path not found: {repo}")
        sys.exit(1)

    repo_name = repo.name
    out = Path(output_dir).resolve()

    print("=" * 56)
    print("  AI Vulnerability Detection Workflow (Open Source)")
    print(f"  Stage 0: Semgrep  ->  Stage 1: Preprocess")
    print(f"  Stage 2: Find (Haiku 4.5)  ->  Stage 3: Semi-Triage")
    print(f"  Stage 4: Final (Claude)  ->  Report ({platform})")
    print("=" * 56)
    print(f"Target  : {repo}")
    print(f"Output  : {out}")
    print(f"Platform: {platform}")
    print(f"Models  : {FINDING_MODEL} -> {TRIAGE_MODEL} -> {FINAL_MODEL}")
    print()

    # Stage 0 — Semgrep recon (parallel with chunking, saves to output dir)
    semgrep_path = out / "semgrep-results.json"
    if not skip_semgrep and shutil.which("semgrep"):
        print("Stage 0: Running Semgrep (p/golang p/typescript p/owasp-top-ten p/secrets)...")
        out.mkdir(parents=True, exist_ok=True)
        semgrep_langs = []
        for ext, lang in LANG_MAP.items():
            if list(repo.rglob(f"*{ext}")):
                semgrep_langs.append({"Go": "p/golang", "TypeScript": "p/typescript",
                    "JavaScript": "p/javascript", "Python": "p/python",
                    "PHP": "p/php", "Ruby": "p/ruby", "Java": "p/java"}.get(lang, ""))
        semgrep_configs = list(filter(None, set(semgrep_langs))) + ["p/owasp-top-ten", "p/secrets"]
        semgrep_cmd = ["semgrep", "scan", "--json", f"--output={semgrep_path}"]
        for cfg in semgrep_configs:
            semgrep_cmd += ["--config", cfg]
        semgrep_cmd += ["--exclude", "vendor,node_modules,dist,build,*_test.go,*.test.ts", str(repo)]
        result = subprocess.run(semgrep_cmd, capture_output=True, text=True, timeout=300)
        if semgrep_path.exists():
            try:
                sg = json.loads(semgrep_path.read_text())
                sg_count = len(sg.get("results", []))
                print(f"   Semgrep: {sg_count} findings -> {semgrep_path}")
            except Exception:
                print(f"   Semgrep: results at {semgrep_path}")
        else:
            print(f"   Semgrep: no output (exit {result.returncode})")
        print()
    else:
        if not shutil.which("semgrep"):
            print("Stage 0: Semgrep not found — skipping (install with: pip install semgrep)")
        else:
            print("Stage 0: Semgrep skipped (--skip-semgrep)")
        print()

    # Stage 1 — Collect & chunk
    print("Stage 1: Collecting and chunking files...")
    files = collect_files(repo)
    print(f"   Found {len(files)} in-scope source files")

    all_chunks = []
    for f in files:
        all_chunks.extend(chunk_file(f, repo))

    # Count chunk tags
    tag_counts: dict = {}
    for _, tag, _ in all_chunks:
        tag_counts[tag] = tag_counts.get(tag, 0) + 1
    tag_summary = " | ".join(f"{t}:{n}" for t, n in sorted(tag_counts.items()))
    print(f"   Split into {len(all_chunks)} chunks (max {MAX_CHUNK_CHARS} chars each)")
    print(f"   Tag distribution: {tag_summary}\n")

    # Stage 2 — Finding
    print(f"Stage 2: Finding candidates with {FINDING_MODEL} (dual-prompt routing)...")
    # Verify AWS credentials once before hitting any Bedrock endpoints
    aws_ok = check_aws_creds()
    if not aws_ok:
        print("SKIPPING Stages 2-4: No AWS credentials. Run Semgrep results only.")
        return
    candidates = stage2_find(all_chunks, repo_name=repo_name, verbose=verbose)
    print(f"   -> {len(candidates)} raw candidates found\n")

    if not candidates:
        print("CLEAN: No candidates found — target appears clean.")
        return

    # Stage 3 — Semi-triage
    print(f"Stage 3: Semi-triage with {TRIAGE_MODEL} (5-gate FP elimination)...")
    survivors = stage3_semi_triage(candidates, verbose=verbose)
    eliminated = len(candidates) - len(survivors)
    print(f"   -> {len(survivors)} survivors ({eliminated} false positives eliminated)\n")

    if not survivors:
        print("WARN: Stage 3 returned no survivors — passing all Stage 2 candidates to Stage 4 as fallback.")
        survivors = candidates  # graceful degrade: skip FP filter rather than producing nothing

    if not survivors:
        print("CLEAN: All candidates eliminated as false positives.")
        return

    # Stage 4 — Final triage
    print(f"Stage 4: Final triage with {FINAL_MODEL} (platform: {platform})...")
    confirmed = stage4_final_triage(survivors, platform=platform, verbose=verbose)
    print(f"\n   -> {len(confirmed)} CONFIRMED vulnerabilities\n")

    if not confirmed:
        print("CLEAN: No vulnerabilities survived final triage.")
        return

    # Save reports
    print("Saving reports...")
    summary = save_reports(confirmed, repo, out)

    print()
    print("=" * 56)
    print("  SCAN COMPLETE")
    print(f"  Chunks scanned   : {len(all_chunks)}")
    print(f"  Raw candidates   : {len(candidates)}")
    print(f"  After semi-triage: {len(survivors)}")
    print(f"  Confirmed vulns  : {len(confirmed)}")
    print("=" * 56)
    print("  ALWAYS manually reproduce before submitting!")
    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="AI vulnerability detection workflow for open source web apps (Grafana, Nextcloud, etc.)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              # Grafana on Intigriti (default)
              python3 workflow.py /path/to/grafana

              # Nextcloud on HackerOne
              python3 workflow.py /path/to/nextcloud --platform h1 --output reports/nextcloud

              # Airflow on Bugcrowd, skip semgrep
              python3 workflow.py /path/to/airflow --platform bugcrowd --skip-semgrep

              # With Discord alerts
              DISCORD_WEBHOOK=https://discord.com/api/webhooks/... python3 workflow.py /path/to/repo

              # Smart contracts (Immunefi)
              python3 workflow.py /path/to/solidity-repo --platform immunefi
        """)
    )
    parser.add_argument("repo", help="Path to the repository to scan")
    parser.add_argument("--output", default="reports", help="Output directory for reports (default: reports)")
    parser.add_argument(
        "--platform", default="intigriti",
        choices=["intigriti", "h1", "bugcrowd", "immunefi", "generic"],
        help="Target platform format for reports (default: intigriti)"
    )
    parser.add_argument(
        "--skip-semgrep", action="store_true",
        help="Skip Stage 0 Semgrep scan (faster, but misses static analysis)"
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress progress output")
    args = parser.parse_args()

    run(
        args.repo,
        output_dir=args.output,
        platform=args.platform,
        skip_semgrep=args.skip_semgrep,
        verbose=not args.quiet,
    )
