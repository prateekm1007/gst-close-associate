# AGENTS.md — GST Close Associate (version 1.1, R10)

Practical working rules for any human or AI contributor. The binding engineering
constitution is `ENGINEERING_CONSTITUTION.md`; this file is the short version.
Updated at R10: statutory retention, Section 16 time limits, purpose-specific
evidence, MFA step-up/account recovery, session revocation, PII redaction,
destructive-operation controls, mandatory PR/review release process, external
production gates and supply-chain pinning.

## Repository & branches
- `main` is protected: mandatory CI `test (3.11/3.12/3.13)` checks (strict) +
  >=1 independent approving review; `enforce_admins` is ON — there is no
  administrator bypass. Never work directly on `main`, never push/fast-forward
  `main` directly.
- One branch per release round (`r<n>`), cut from the exact previous release SHA.
  Never rewrite history, never force-push. A release reaches `main` only via a
  pull request from its release branch after CI is green on that branch, with
  at least one independent approving review. Verify live rules before release
  with `release_check.py` (requires an authorised GH token; UNVERIFIED is not a pass).
- Preserve R1–Rn reports and audit registers; supersede, never edit history.

## Hard rules (financial system)
1. **Deterministic code owns money.** Arithmetic, matching, eligibility gates,
   state transitions and evidence hashes are pure deterministic code (`gst_engine.py`,
   `Decimal`). No LLM output ever enters a financial write path.
2. **AI is bounded.** `ai_worker.py` may explain, extract, draft and propose.
   It has no resolve/approve/file tools — by construction, not by prompt.
3. **No silent eligibility.** Uncertain data (missing IMS/category/POS, unverified
   evidence, duplicates) is conditional/ineligible with structured blockers,
   never claim-ready. Five ITC layers stay separate; layer 5 binds only via a
   CA approval snapshot hash.
4. **Fail closed.** Production startup, backups, and approval gates refuse
   unsafe configurations instead of degrading silently.
5. **Evidence is bytes + hash**, stored server-side, bound to firm/client/job/
   exception, integrity re-checked at verification and retrieval. A string
   reference is not proof.
6. **Tenant isolation everywhere.** Every query is firm-scoped from the server
   session; staff see only assigned clients. Test cross-tenant access on every
   new endpoint, including exports/downloads/evidence.
7. **Tests are the spec for fixes.** Every defect gets a regression test with
   hand-calculated expected values (never derived from the code under test).
   Never weaken an assertion to get green; when a rule legitimately changes,
   update the expectation with the authority cited in the test.
8. **Honest status.** Synthetic fixtures, fake providers, and template AI are
   labelled as such everywhere (reports, UI, package notes). External gates
   (host attestation, real providers, genuine portal exports, CA pilot) stay
   explicitly open until real evidence exists.
9. **Audit everything financial.** Append-only hash-chained audit log (chain
   v2 for new entries, v1 history verifiable and never rewritten); external
   checkpoints exported outside the DB directory (`GST_CHECKPOINT_DIR`);
   verify after restore. Firm-facing views never expose global chain volume.
10. **No scope creep.** No TDS/ITR/other professions until the Phase 7 gate
    (authorised CA data, 50 workflows, 2 cycles, paid pilot) passes.
11. **Statutory retention is absolute (Section 36).** One resolver keeps records
    until expiry of 72 months from the applicable annual-return DUE date
    (per-FY notified table incl. extensions, stored separately from actual
    filing dates; exact calendar date, deletion only after expiry), extended
    by the later of proceedings-final-disposal + 1 year, document
    `retention_until`, and legal holds. Statutory dates are PER-FY records via
    the CA+step-up API backed by REAL verified+substantively-reviewed evidence
    (audited prev→new; fake refs rejected; approvals on affected FY jobs
    invalidated atomically); read failures fail closed, never 'no date exists'.
    Deletions serialize with date writes on the DB write lock and purge
    evidence via durable intents (filesystem failure leaves rows intact for
    retry; extensions landing before the locked recheck always win).
    One FY's value never affects another FY. Sweeps, purges and client deletion all
    honour it; protected clients are archived/soft-deleted, never destroyed.
12. **Section 16 time limits are per-invoice against an explicit filing date.**
    16(4) deadline = 30 Nov following the invoice FY or annual-return
    furnishing date, whichever earlier; evaluated at the intended due date
    (approval) and ACTUAL filing date (filing re-evaluation compared
    invoice-by-invoice, never aggregate-only), never period-end; unavailable
    date fails closed. A user-entered filing date counts ONLY with a verified
    FILING_RECEIPT (integrity + CA substantive review, meta matching the ack);
    otherwise it is ignored and audited. 16(5) is statutory (FY17-18..20-21,
    return filed ≤30-Nov-2021, no evidence doc required). 16(6) needs the
    s.16(4) non-restriction on the cancellation ORDER date, the invoice inside
    [effective cancellation, revocation order], and either filing window
    (16(4) deadline or 30 days after revocation ORDER), with structured
    S16_EXCEPTION evidence + CA substantive review (retrospective effective
    dates are valid). The claim return period is the ACTUAL filing period —
    quarterly for QRMP, monthly otherwise; canonical `YYYY-MM` periods only
    (suffixes/padding rejected); missing/malformed periods fail closed.
    Expired/undated invoices get `ITC_TIME_LIMIT_REVIEW`.
13. **Purpose-specific evidence only.** RCM/Import-BoE/Import-IGST/ISD each
    need their own bound, structurally valid (real PDF/PNG/JPEG parser),
    integrity-verified, CA-substantively-reviewed documents. Generic evidence
    unlocks nothing; no engine fallback. Filing re-runs reconciliation.
14. **Filenames & downloads are header-safe.** One shared policy rejects
    CR/LF/NUL/C0+C1/DEL/Unicode format controls (incl. bidi overrides) and
    separators on every upload/webhook path, preserves legitimate Unicode,
    and downloads use RFC 6266 `filename*` + ASCII fallback + `nosniff` +
    allowlisted content types. Never interpolate raw filenames.
15. **Account ceremonies need step-up.** MFA reset (own: current TOTP/recovery;
    another CA's: + distinct second CA + reason + notification + session
    revocation + re-enrolment), destructive previews/bulk deletion, and
    webhook-secret rotation all require fresh step-up. Password change revokes
    other sessions; password reset is rate-limited, token-capped, hash-only at
    rest, role-aware policy (CA >=12), single-use, session-revoking, and its
    (jobless) delivery actually dispatches: ENC1 payloads decrypt only in
    memory at dispatch, undecryptable/expired fail closed, and no token is
    created unless delivery can be queued atomically through a configured
    provider (parsed-scheme HTTPS with valid authority mandatory in
    production — uppercase HTTP, malformed authorities and ALL redirects
    refused; step-up factors are consumed
    durably even when later checks reject); the SCHEDULER dispatches
    the outbox automatically every tick (no manual CA trigger). Login does
    equalised ~600k KDF work on every failure path (unknown/legacy/current/
    empty-hash); stored hashes are versioned
    `v2$pbkdf2-sha256$600k` with legacy verify + rehash-on-login.
16. **PII never reaches providers raw.** Field-aware + pattern redaction for
    PAN/Aadhaar/IFSC/bank accounts/Indian mobiles/emails/GSTINs before any AI
    call; only counts of redactions are recorded. Webhook tenant identity is
    bound to the stored job/communication and that firm's own credential
    (revocation is a tombstone — global secret never resurrects a revoked firm,
    and no global fallback exists in production);
    callback dedupe is an atomic exact-equality claim, never `LIKE` (only a
    unique conflict means duplicate; locks/IO → 503 for provider retry).
17. **Supply chain pinned.** GitHub Actions pinned to commit SHAs; Dependabot
    watches actions + pip weekly; pip-audit runs in CI.

## How to run
- Demo: `$env:GST_COOKIE_SECURE='0'` (localhost http only) + `python server.py --demo-mode`
- Tests: `python -W error::ResourceWarning -m unittest discover -s tests -v` (slow: real TOTP windows)
- Release-rule verification: `GH_TOKEN=... python release_check.py`
- Backup: `python backup.py --key-file <outside-data-dir key>`
- Verify chain: `python audit_verify.py --db <db> [--checkpoint <external.json>]`
- Encryption gate: `python encryption_check.py --data-dir ... --db-path ... --encrypted-root ...`
