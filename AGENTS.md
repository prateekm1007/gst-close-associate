Read constitution.md in full. Paste the PREFLIGHT block into the PR description before any code change.
# AGENTS.md — GST Close Associate (version 1.2, R10)

Practical working rules for every human or AI contributor. The binding domain
constitution is ENGINEERING_CONSTITUTION.md; the SINGLE canonical execution
constitution is constitution.md (CODER_CONSTITUTION.md v1.0 is superseded by it
and retained for history only). This file is the operational summary.

## Mandatory pre-code read — STOP until complete

Before ANY implementation, refactor, migration, test edit, dependency change,
CI change or release action, read all three files in full, in this order:

1. constitution.md (single canonical execution constitution, v2.0).
2. AGENTS.md (this complete file).
3. ENGINEERING_CONSTITUTION.md (complete domain and product invariants).

Then inspect the exact current branch/PR head, relevant release report, source
call paths, migrations, scheduler behaviour and tests. Prior chat summaries,
commit messages, stale reports and previous branch snapshots are not evidence
of the current implementation. Produce the short Execution Contract required
by constitution.md (PREFLIGHT block in the PR description, D-1 invariants)
before coding. A skipped read is a stop-the-line violation, not an acceptable
shortcut.

## Repository & branches
- main is protected: mandatory CI test (3.11/3.12/3.13) checks (strict) +
  at least one independent approving review; enforce_admins is ON — there is no
  administrator bypass. Never work directly on main or push/fast-forward main.
- One branch per release round (r<n>), cut from the exact previous release SHA.
  Never rewrite history or force-push. A release reaches main only via a pull
  request from its release branch after CI is green and at least one
  independent approving review is recorded for the exact final head.
- Verify live rules before release with release_check.py. An UNVERIFIED result
  is not a pass. Preserve R1–Rn reports and audit registers; supersede history
  with a dated addendum instead of rewriting it.
- For the current R10 delivery, stay on r10 and PR #1. Do not create R11,
  push to main, rewrite history or bypass review unless the Owner explicitly
  changes the release strategy.

## Hard rules (financial system)
1. **Deterministic code owns money.** Arithmetic, matching, eligibility gates,
   state transitions and evidence hashes are deterministic code using Decimal.
   No LLM output enters a financial write path.
2. **AI is bounded.** ai_worker.py may explain, extract, draft and propose. It
   has no capability to resolve, approve or file — by construction, not prompt.
3. **No silent eligibility.** Uncertain data (missing IMS/category/POS,
   unverified evidence, duplicates) is conditional/ineligible with structured
   blockers, never claim-ready. Five ITC layers stay separate; layer 5 binds
   only through a CA approval snapshot hash.
4. **Fail closed.** Production startup, backups, migrations, encryption
   readiness and approval gates refuse unsafe configurations instead of
   degrading silently.
5. **Evidence is bytes + hash**, stored server-side and bound to
   firm/client/job/exception. Re-check integrity at verification and retrieval.
   A string reference or hash alone is not proof of authenticity or eligibility.
6. **Tenant isolation everywhere.** Every query is firm-scoped from
   server-authenticated identity; staff see only assigned clients. Test
   cross-tenant access on every new endpoint, export, download and evidence path.
7. **Tests are the spec for fixes.** Every defect gets a regression test with
   hand-calculated expected values independent of the code under test. Never
   weaken an assertion to get green.
8. **Honest status.** Synthetic fixtures, fake providers and template AI are
   labelled as such. Host attestation, real providers, genuine portal exports
   and the CA pilot remain open until real evidence exists.
9. **Audit financial activity.** Keep the append-only hash-chained audit log,
   export checkpoints outside the DB directory, verify after restore and show
   firm-scoped counts only.
10. **No scope creep.** No TDS/ITR or other professions until the Phase 7 gate
    (authorised CA data, 50 workflows, 2 cycles and paid pilot) passes.
11. **Statutory retention is absolute (Section 36).** One resolver keeps
    records until expiry of 72 months from the applicable annual-return DUE
    date (per-FY notified table incl. extensions, stored separately from actual
    filing dates; exact calendar date, deletion only after expiry), extended by
    proceedings-final-disposal + 1 year, document retention_until and legal
    holds. Statutory dates require CA step-up and real verified and
    substantively-reviewed evidence; changes are audited and affected
    approvals invalidated atomically. Read failures fail closed. Deletions
    serialize with statutory-date writes and use durable intents for every file
    class and deletion route. Failed file operations retain metadata for retry.
    Protected clients are archived/soft-deleted, never destroyed.
12. **Section 16 time limits are per-invoice against an explicit filing date.**
    Apply 16(4), 16(5) and 16(6) to each invoice and actual filing period;
    missing or malformed periods/dates fail closed. User-entered filing dates
    count only when bound to a verified FILING_RECEIPT with CA substantive
    review. QRMP return periods are quarterly; never substitute PMT-06 months
    for returns. Preserve order/effective/revocation dates separately.
13. **Purpose-specific evidence only.** RCM, Import-BoE, Import-IGST, ISD and
    statutory exceptions require their own correctly bound, genuinely parsed,
    integrity-verified and substantively-reviewed evidence. Generic evidence
    unlocks nothing. Filing re-runs reconciliation.
14. **Filenames and downloads are header-safe.** Use the shared filename policy
    on every upload/webhook path; use safe RFC 6266 content disposition,
    allowlisted content types and nosniff for downloads.
15. **Account ceremonies require step-up.** MFA reset, destructive previews,
    bulk deletion and webhook-secret rotation require the required fresh
    authorisation. Password changes/reset revoke sessions, consume factors
    durably and preserve token/outbox guarantees. The scheduler dispatches
    account-security messages automatically; no manual CA trigger is required.
16. **PII never reaches providers raw.** Apply structured field-aware and
    text-pattern redaction before any AI/provider request. Verify the actual
    serialized wire payload. Never log secret values. Webhook identity is
    bound to the stored tenant/job/communication and that firm's credential;
    revoked credentials remain tombstoned. Callback dedupe is atomic and
    exact-equality, never substring or LIKE matching.
17. **Transaction ownership is explicit.** A helper must not commit or roll
    back a caller-owned transaction. Every critical recheck and protected
    destructive effect share the required DB lock. Filesystem failure never
    causes metadata to be deleted as if successful. Follow constitution.md (D-7).
18. **Semantic types are server-controlled.** Idempotency keys and event IDs
    are untrusted request data; they never prove privileged event/message type.
    Legacy migration requires genuine record linkage and recipient/tenant checks.
19. **Migrations authenticate and fail closed.** A configured encryption key
    is not enough: authenticate every active encrypted credential at readiness.
    No silent exception handling around security migrations.
20. **End-to-end means production entry points.** Test scheduler-created work,
    real provider adapters with fake HTTP providers, normal approval gates,
    retries and persisted outcomes. Do not use helper-only shortcuts or
    override=true to force an E2E test to pass.
21. **Supply chain pinned.** GitHub Actions are pinned to immutable commit
    SHAs; Dependabot watches actions and pip; pip-audit runs in CI.

## How to run
- Demo: GST_COOKIE_SECURE=0 for localhost HTTP only, then python server.py --demo-mode.
- Tests: python -W error::ResourceWarning -m unittest discover -s tests -v.
- Release-rule verification: GH_TOKEN=<approved secret injection> python release_check.py.
- Backup: python backup.py --key-file <outside-data-dir key>.
- Verify chain: python audit_verify.py --db <db> [--checkpoint <external.json>].
- Encryption gate: python encryption_check.py --data-dir ... --db-path ... --encrypted-root ....
