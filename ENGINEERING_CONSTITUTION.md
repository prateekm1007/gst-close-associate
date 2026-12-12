# Engineering Constitution — GST Close Associate (version 1.1, R10)

Amended at R10 to codify statutory retention, Section 16 time limits, purpose-
specific evidence eligibility, account-security ceremonies, destructive-operation
controls, PII redaction and mandatory PR-based release discipline. Prior R5
articles remain in force except where this version explicitly strengthens them.

Concise and binding. Where this conflicts with a feature request, this document
wins until amended by a reviewed change that says so explicitly.

## Article 1 — Financial correctness is deterministic
1.1 All monetary arithmetic uses `Decimal`; tax-head comparisons are per-head
(CGST/SGST/IGST/cess never netted). 1.2 One unified eligibility gate decides
claim-readiness for every channel (normal, RCM, import, ISD); verified evidence
never overrides invalid arithmetic, identity, duplicate, cross-period-claim or
other financial blockers. 1.3 The five ITC layers (reported → potential →
evidence-verified → claim-ready → CA-approved) are separate numbers with
invoice-level provenance; CA approval binds an immutable snapshot hash and is
invalidated by any underlying change. 1.4 Rule sets are versioned and
effective-dated (`RULE_SET_VERSION`, calendar extensions); statutory tables
(state categories, due days) live in one place and cite their source.

## Article 2 — Security defaults fail closed
2.1 No default credentials; demo mode is explicit; first CA bootstraps securely
with forced password change + MFA. 2.2 Server-resolved identity only (sessions,
CSRF, RBAC + client assignments, central permission matrix); header/body role
claims are ignored. 2.3 Backups are encrypted by default; plaintext requires an
explicit dev-only flag and is refused in production however activated. 2.4
Encryption at rest for live storage is a deployment attestation verified by
`encryption_check.py` on actual resolved paths (DB/WAL/SHM/evidence/temp/
backups, symlink-resolved, keys never beside data). 2.5 Uploads are size/type/
structure-limited before parsing; bodies are size-limited before reading.

## Article 3 — Evidence and audit integrity
3.1 Evidence = stored bytes + server SHA-256 + firm/client/job/exception binding
+ version + uploader/verifier + retention/legal-hold semantics. 3.2 Four-eyes:
designated high-risk evidence cannot be verified by its uploader; CA-owned
categories are CA-verified. Integrity, completeness, substantive review and CA
approval are separate audited states. 3.3 The audit log is hash-chained;
checkpoints are retained outside the DB and verified by prefix recomputation.
Tamper-evident is claimed; WORM is claimed only if immutable storage is used.

## Article 4 — Bounded AI
4.1 AI tools: explain, extract, draft, propose — nothing else. 4.2 Citations
must resolve to registered official sources (id/version/effective date) or
verified internal evidence IDs; fabricated/unknown/stale citations are rejected
to deterministic fallback + human review. 4.3 HTTPS-only model transport, PII
redacted before provider calls, tenant-scoped context, every decision audited.
Template mode is labelled honestly when no model is configured.

## Article 5 — Honest measurement and claims
5.1 Interventions and time are measured (audit-derived counts, explicit timing
events); proxies are labelled proxies; estimated savings stay null until a real
baseline study. 5.2 Synthetic results are labelled synthetic; external gates
(host attestation, real providers, genuine portal exports, paid pilot) are
never marked complete on code support alone. 5.3 Reports cite exact SHAs, run
IDs and line-level evidence; failures are reported, not hidden.

## Article 6 — Release discipline
6.1 Protected main; CI (test matrix, lint, dependency scan, docs checks) must be
green; releases cut from exact SHAs on release branches; history never rewritten.
6.2 Golden fixtures are checksummed; expected values are hand-derived and
changes require cited authority. 6.3 No expansion (TDS/ITR/new professions)
until the Phase 7 real-world gate passes.
6.4 (R10) Releases reach `main` ONLY through a pull request from the release
branch with mandatory CI checks green and at least one independent approving
review; direct pushes/fast-forwards to `main` are prohibited, administrator
enforcement is on, and `release_check.py` verifies the live protection rules
(checks, reviews, enforce_admins, no force-push/delete) before release.

## Article 7 — Statutory retention (Section 36)
7.1 Records (invoices, evidence, workpapers, imported originals, filing
substantiation) are retained at least 72 months from the annual-return due
date for the relevant financial year (31 December following the FY), extended
to the latest of: any document's explicit `retention_until`, any proceedings
window, and legal hold (indefinite while held). One central resolver
(`statutory_retention_deadline`) governs scheduled sweeps, manual purges and
client deletion; no path may override it. 7.2 Where statutory records remain,
client deletion archives/soft-deletes the client — it never destroys records.
7.3 Every permitted deletion is audit-logged; repeat sweeps are idempotent.

## Article 8 — ITC time limits (Section 16(4)/(5)/(6))
8.1 Eligibility is evaluated against each invoice's own date: the Section
16(4) deadline is 30 November following the invoice's financial year or the
annual-return furnishing date, whichever is earlier
(`gst_engine.s16_deadline`). 8.2 Time-expired or undated invoices carry the
structured `ITC_TIME_LIMIT_REVIEW` blocker and are never silently claim-ready.
8.3 Historical Section 16(5) relief and Section 16(6) cancellation/revocation
windows apply only when specifically evidenced AND CA-reviewed per invoice
(provenance recorded with rule version `GST-RULES-2026.1`); they are never a
general extension. Missing revocation evidence fails closed.

## Article 9 — Evidence eligibility is purpose-specific
9.1 RCM requires `RCM_TAX_PAYMENT` evidence; Import requires BOTH
`IMPORT_BOE` (matching BoE reference) and `IMPORT_IGST_PAYMENT` (date, valid
payment reference, amount, tax-head consistency); ISD requires
`ISD_DISTRIBUTION` (matching distribution reference). Generic or wrong-purpose
evidence unlocks none of these; there is no generic fallback in the engine.
9.2 Every purpose-specific document passes real structural validation for its
declared type (PDF/PNG/JPEG parsers, not magic-prefix checks), integrity
verification, and a separate CA substantive-review stage. A hash match proves
integrity of stored bytes, never authenticity or structure. 9.3 Filing re-runs
reconciliation inside the serialized transaction and invalid evidence at
filing invalidates approval and reopens affected resolutions.

## Article 10 — Account security ceremonies
10.1 MFA reset always requires fresh step-up (password + current TOTP/recovery
code); resetting another CA additionally requires a distinct second CA
approver with step-up, a recorded reason, target notification, session
revocation and mandatory re-enrolment. 10.2 Password change revokes other
sessions and is audited/notified. 10.3 Password reset is rate-limited by
account and IP, caps active tokens and outbox growth, stores only token
hashes, never writes raw tokens to outbox/audit/logs, enforces one role-aware
password policy (CA >= 12 chars) in every password-setting path, and revokes
all sessions on completion. 10.4 Login performs equivalent KDF work for
unknown accounts (dummy hash); passwords use a versioned KDF format
(`v2$pbkdf2-sha256$<iters>$...`, 600,000 iterations) with legacy verification
and transparent rehash on successful login.

## Article 11 — Destructive-operation controls
11.1 Bulk purge and client deletion require fresh step-up, a preview issuing
a short-lived single-use confirmation token bound to the exact scope
(firm/job/client counts), and — for bulk scope — a distinct second CA
approval. 11.2 Period bounds are validated; the Article 7 retention resolver
runs before any deletion; legal holds always block. 11.3 Preview, confirmation,
approvals and outcomes are audit-logged. No single unconfirmed request may
erase retained financial records.

## Article 12 — PII minimisation and webhook identity
12.1 Before any external AI/provider call, India-specific PII (GSTIN, PAN,
Aadhaar, IFSC, bank-account fields, Indian mobiles incl. spaced/+91 forms,
emails) is redacted by structured field-aware AND text-pattern rules; only
redaction counts (never originals) are recorded; monetary values and invoice
numbers are not false-positive targets. 12.2 Inbound webhooks bind tenant
identity cryptographically: the firm is resolved from the stored job/
communication (body `firm_id` must agree, never selects), verified with that
firm's own credential (rotation/revocation via audited admin ceremony), and
attachments must pass the shared filename policy plus real structural
validation with server-recomputed size/hash before any workflow effect.
12.3 Callback deduplication uses an atomic unique claim (provider, tenant,
event, type) with exact equality — never substring/LIKE matching.

## Article 13 — Audit chain versioning
13.1 New audit entries use chain_version 2 (canonical structured serialization
with unambiguous field boundaries); v1 pipe-format history stays verifiable
and is never rewritten. 13.2 Checkpoints are exported to an independent
location outside the DB directory (`GST_CHECKPOINT_DIR`) and verified by
`audit_verify.py`; firm-facing responses expose firm-scoped counts only.
13.3 The chain is tamper-evident; immutability/WORM is claimed only when
genuinely used.

## Article 14 — Supply chain
14.1 GitHub Actions are pinned to immutable commit SHAs. 14.2 Dependabot
monitors github-actions and pip dependencies weekly; alerts are reviewed in
CI (pip-audit) and at release time.
