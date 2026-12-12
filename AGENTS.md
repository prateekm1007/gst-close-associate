# AGENTS.md — GST Close Associate (version 1.1, R10)

Practical working rules for any human or AI contributor. The binding engineering
constitution is `ENGINEERING_CONSTITUTION.md`; this file is the short version.
Updated at R10: statutory retention, Section 16 time limits, purpose-specific
evidence, MFA step-up/account recovery, session revocation, PII redaction,
destructive-operation controls, mandatory PR/review release process, external
production gates and supply-chain pinning.

## Repository & branches
- `main` is protected: mandatory CI `test (3.10/3.11/3.12)` checks (strict) +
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
    >=72 months from the annual-return due date, extended by document
    `retention_until`, proceedings and legal holds. Sweeps, purges and client
    deletion all honour it; protected clients are archived/soft-deleted, never
    destroyed. Manual purge never overrides retention.
12. **Section 16(4) time limits are per-invoice.** Deadline = 30 Nov following
    the invoice FY or annual-return date, whichever earlier. Expired/undated
    invoices get `ITC_TIME_LIMIT_REVIEW`, never silent claim-ready. 16(5)
    historical relief / 16(6) cancellation-revocation apply only when
    evidenced + CA-reviewed per invoice with recorded provenance.
13. **Purpose-specific evidence only.** RCM/Import-BoE/Import-IGST/ISD each
    need their own bound, structurally valid (real PDF/PNG/JPEG parser),
    integrity-verified, CA-substantively-reviewed documents. Generic evidence
    unlocks nothing; no engine fallback. Filing re-runs reconciliation.
14. **Filenames & downloads are header-safe.** One shared policy rejects
    CR/LF/NUL/controls/separators on every upload/webhook path, preserves
    Unicode, and downloads use RFC 6266 `filename*` + ASCII fallback +
    `nosniff` + allowlisted content types. Never interpolate raw filenames.
15. **Account ceremonies need step-up.** MFA reset (own: current TOTP/recovery;
    another CA's: + distinct second CA + reason + notification + session
    revocation + re-enrolment), destructive previews/bulk deletion, and
    webhook-secret rotation all require fresh step-up. Password change revokes
    other sessions; password reset is rate-limited, token-capped, hash-only at
    rest, role-aware policy (CA >=12), single-use, session-revoking. Login does
    dummy-KDF work for unknown accounts; stored hashes are versioned
    `v2$pbkdf2-sha256$600k` with legacy verify + rehash-on-login.
16. **PII never reaches providers raw.** Field-aware + pattern redaction for
    PAN/Aadhaar/IFSC/bank accounts/Indian mobiles/emails/GSTINs before any AI
    call; only counts of redactions are recorded. Webhook tenant identity is
    bound to the stored job/communication and that firm's own credential;
    callback dedupe is an atomic exact-equality claim, never `LIKE`.
17. **Supply chain pinned.** GitHub Actions pinned to commit SHAs; Dependabot
    watches actions + pip weekly; pip-audit runs in CI.

## How to run
- Demo: `$env:GST_COOKIE_SECURE='0'` (localhost http only) + `python server.py --demo-mode`
- Tests: `python -W error::ResourceWarning -m unittest discover -s tests -v` (slow: real TOTP windows)
- Release-rule verification: `GH_TOKEN=... python release_check.py`
- Backup: `python backup.py --key-file <outside-data-dir key>`
- Verify chain: `python audit_verify.py --db <db> [--checkpoint <external.json>]`
- Encryption gate: `python encryption_check.py --data-dir ... --db-path ... --encrypted-root ...`
