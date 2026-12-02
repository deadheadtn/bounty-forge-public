# Vulnerability Research Methodology — Recon → Discovery → Validation → Report

> A well-rounded, evidence-driven process. The goal is **not** to maximize findings — it is to
> maximize *valid, paid* findings while protecting your HackerOne signal/reputation score.
> Every invalid or "informational" report you submit lowers your invite rate to private programs.
>
> This doc was written after a real failure: a 5-finding batch where, on deep review, 2 were
> invalid (matched canonical reference behavior / wrong runtime semantics), 2 were out of scope
> (closed program), and 1 was by-design. The validation gates below exist to catch exactly those.

---

## The Pipeline at a Glance

```
0. SCOPE        Confirm program is OPEN, asset is in-scope, test method is allowed
1. RECON        Map the attack surface (assets, versions, dependencies, reference impls)
2. DISCOVERY    Generate candidate findings (SAST + AI + manual)
3. TRIAGE       Kill false positives with domain-aware gates
4. VALIDATION   Prove the finding empirically — this is the stage that was missing
5. REPORT       Write only what survived validation, with a confidence ledger
```

The cardinal rule: **a finding does not exist until Stage 4 proves it.** Stages 2–3 produce
*hypotheses*. Confident "Critical" language belongs only after Stage 4.

---

## Stage 0 — Scope Gate (do this FIRST, every time)

Before any work, confirm in writing:

- [ ] **Program is currently OPEN.** Check start/end dates. (We wasted effort on arc.network — its program ran Apr 9–Jun 1 2026 and had already closed.)
- [ ] **Asset is explicitly in-scope.** The exact repo / domain / contract, at the right version.
- [ ] **Test method is allowed.** Some programs forbid testing the live/public testnet and require a *local* node. Read the policy. (arc.network required local-node testing; live-testnet findings were out of scope by rule.)
- [ ] **You are submitting to the right program.** Don't submit an arc.network RPC finding to Circle BBP — different programs, different scope.
- [ ] **Severity/reward table** noted, and any "known issues / out-of-scope" list read.

If any box is unchecked, stop. No finding here is worth a policy violation or a wasted submission.

---

## Stage 1 — Recon / Surface Mapping

Goal: know the target better than the gates can guess.

### For source-code / protocol targets
- **Enumerate every in-scope asset and its version** (git HEAD, tag, deployed commit).
- **Identify the reference implementation.** Cross-chain protocols (CCTP, bridges, token standards)
  almost always have a canonical implementation (usually EVM/Solidity). Clone it. You will diff
  against it constantly in Stage 4. *This single step would have killed our denylist finding.*
- **Map the trust boundaries:** who can call what, what is attester/admin-gated, what is permissionless.
- **List the runtime/platform semantics the code relies on:** storage TTL/archival, integer overflow
  behavior, reentrancy model, signature scheme, account model. Write these down — you will verify
  any finding that depends on them.
- **Read the tests.** Test names reveal intended behavior (`test_..._fails_when_caller_is_denylisted`
  tells you the denylist is *caller-side by design* — not a recipient-side gap).
- **Read the changelog / commit history** for "fix:" commits that telegraph weak spots.

### For live-web targets
- Phase 1 subdomain enum → Phase 2 probe/fingerprint → Phase 3 URL discovery (see `web_hunter.py`).
- Recon breadth is the multiplier; depth of testing comes later and only on the interesting hosts.
- Create **two accounts** (`attacker@`, `victim@`) on every target — every authz test needs both.

---

## Stage 2 — Discovery (high recall, low precision — that's fine)

Cast wide. This stage is *supposed* to over-produce.

- SAST (semgrep), AI finding pass (cheap model, dual-prompt routing), manual review of the
  highest-value sinks (auth, value transfer, message/attestation handling, deserialization).
- For each candidate capture, in structured form:
  - **Title, type (CWE), exact file:line**
  - **Attacker condition** (privilege, position, inputs)
  - **Server/runtime condition** (default config? specific flag? specific runtime behavior?)
  - **Hypothesized impact** (CIA)
  - **Assumptions it depends on** ← new, mandatory field (see Stage 4)

Do not assign severity yet. Everything here is a hypothesis.

---

## Stage 3 — Triage (kill false positives with DOMAIN-AWARE gates)

The classic web gates (middleware, ORM, roles) do not apply to smart-contract / protocol code.
Route candidates to the right gate set.

### Universal kill-gates (all targets)
1. **Reference-implementation parity.** Does the canonical/reference implementation behave the
   same way? If yes → almost certainly *by design*, not a bug. (Killer for cross-chain ports.)
2. **By-design / intended operational pattern.** Is this the documented deployment pattern?
   (e.g. "init with 1 attester, raise threshold post-deploy" is standard CCTP — not a vuln.)
3. **Runtime/platform semantics.** Does the finding depend on a claimed runtime behavior
   (storage eviction, overflow, ordering)? If you have not *verified* that behavior, the finding
   is unproven — flag for Stage 4, do not pass as REAL.
4. **Attacker condition realistic?** ("compromised admin key" alone is usually operational risk.)
5. **Material impact for this program?** (affects other users / funds / protocol integrity.)

### Web-app gates (add for web targets)
- Parent middleware / framework layer already blocks it? (global auth, ORM parameterization)
- Volatile-state / unlikely-race dependency?

A candidate passes Stage 3 only if it survives **every** applicable gate. Output a verdict plus
**which gate it depended on most** — that tells Stage 4 what to prove.

---

## Stage 4 — Validation (THE stage that was missing)

> No finding is real until it is empirically demonstrated or proven by airtight static reasoning
> against verified semantics. This is where confident severity is earned.

For each surviving candidate, build a **Validation Ledger**:

| Field | Requirement |
|---|---|
| **Claim** | One sentence: what an attacker achieves. |
| **Assumptions** | Every runtime/config/semantics assumption the claim rests on. |
| **Assumption checks** | For each: how it was verified (doc link, reference diff, or live test). |
| **Reference diff** | Side-by-side with the canonical implementation. Same behavior ⇒ likely invalid. |
| **PoC** | Live reproduction (preferred) or a test that *passes on vulnerable code and fails when fixed*. |
| **Residual doubt** | What you could NOT verify. If this is non-trivial, severity is capped. |

### Validation tiers (set severity language by tier)
- **Tier A — Empirically reproduced.** Live PoC or passing exploit test. → submit with confidence.
- **Tier B — Statically airtight.** No runtime dependency; proven by code reading + verified semantics. → submit, note it's static.
- **Tier C — Depends on unverified semantics/assumptions.** → DO NOT SUBMIT. Verify first or drop.

Our failed batch in Tier-C terms:
- *denylist bypass* — reference diff showed EVM behaves identically ⇒ **invalid**.
- *nonce TTL replay* — depended on "Soroban returns false for evicted key"; Soroban actually
  *archives* (restore returns the value) ⇒ **unverified → invalid until a live testnet proves otherwise**.
- *threshold=1* — by-design gate ⇒ **informational**.

If you cannot reach Tier A or B, the finding is not ready. Holding it costs nothing; submitting
it costs reputation.

---

## Stage 5 — Report

Only Tier-A / Tier-B findings get written as submissions. Each report includes:

- Severity justified by the **validation tier**, not the hypothesis.
- Root cause at exact file:line.
- **Reference-parity note**: explicitly state how this differs from the canonical implementation
  (triagers ask this first for ported code).
- PoC (live repro or fix-sensitive test).
- Impact in concrete CIA terms.
- Remediation as a code diff.
- **Assumptions/residual-doubt appendix** — being upfront about limits builds triager trust and
  reduces "needs more info" round-trips.

For anything Tier-C or by-design, keep a local note (not a submission) explaining why it was held.

---

## Anti-Patterns (things that cost us last time)

- ❌ Writing "Critical" before Stage 4. Severity is *earned at validation*, not claimed at discovery.
- ❌ Auditing ported code without cloning the reference implementation.
- ❌ Asserting runtime behavior (storage eviction, overflow) without verifying it.
- ❌ Treating "operator could misconfigure" as a code vulnerability.
- ❌ Batch-submitting to "see what sticks" — signal damage is real and compounding.
- ❌ Working on a program without confirming it's open and the test method is allowed.

---

## Quick Checklist (print this)

```
[ ] S0  Program open? Asset in-scope? Test method allowed? Right program?
[ ] S1  Reference impl cloned? Runtime semantics listed? Tests read?
[ ] S2  Candidates captured with attacker/server condition + assumptions
[ ] S3  Survives reference-parity, by-design, runtime-semantics, realism, impact gates
[ ] S4  Validation ledger complete; reached Tier A (repro) or Tier B (static-airtight)
[ ] S5  Report states reference-parity delta + PoC + assumptions appendix
```
