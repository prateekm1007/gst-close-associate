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
review OF THE FINAL HEAD; direct pushes/fast-forwards to `main` are prohibited,
administrator enforcement is on, stale approvals are dismissed on new pushes
(`dismiss_stale_reviews` + `require_last_push_approval`), and `release_check.py`
verifies the live protection rules (checks, reviews incl. stale-dismissal,
enforce_admins, no force-push/delete) before release. The committed
`branch_protection_export.json` is the re-exported evidence snapshot.

## Article 7 — Statutory retention (Section 36)
7.1 Records (invoices, evidence, workpapers, imported originals, filing
substantiation) are retained until expiry of 72 months from the applicable
annual-return DUE date for the relevant financial year — exact calendar date
(never truncated), resolved per FY from the notified-due-date table in
`ANNUAL_RETURN_DUE_DATES` (incl. s.44 extensions: FY2017-18→07-02-2020,
FY2018-19→31-12-2020, FY2019-20→31-03-2021, FY2020-21→28-02-2022; otherwise
31 December following the FY, Rule 80) or the client's stored due date.
DUE dates are stored separately from ACTUAL filing dates. Statutory dates are
PER-FY records (`statutory_dates`: annual-return due/filed by FY, proceedings
final-disposal by FY, cancellation/revocation events), managed only through
the authenticated CA + step-up API with reason + a REAL supporting evidence
record (firm+client-bound, integrity-verified, correct purpose, FY/date scope
matching, separately CA-substantively-reviewed — fake references rejected);
every record/correction is audited (actor, previous, new) and atomically
reruns affected FY jobs, invalidating approvals where inputs changed (failure
rolls the date change back). Statutory-date read failures propagate fail-closed
— never treated as 'no date exists'. A value for one FY never
affects another FY's Section 16 or 36 calculation. Deletion is allowed
only AFTER the deadline date has fully expired. 7.2 Proceedings/investigation
proviso: the LATER of the normal deadline and one year after final disposal
of the relevant appeal/revision/proceedings/investigation, and any document's
explicit `retention_until`; legal holds are indefinite. One central resolver
(`statutory_retention_deadline`) governs scheduled sweeps, manual purges and
client deletion; no path may override it. Where statutory records remain,
client deletion archives/soft-deletes the client — it never destroys records.
7.3 Every permitted deletion is audit-logged; repeat sweeps are idempotent.
7.4 Race safety: statutory-date writes and all deletion operations serialize
on the database write lock (BEGIN IMMEDIATE across connections); evidence
purges run recheck-under-lock via durable deletion intents (intent committed
before any filesystem effect, filesystem failure leaves the row intact with a
retryable failed intent, recovery re-drives pending intents). A correction
that lands before the recheck protects the evidence; one that lands after a
lawful completed deletion applies prospectively only.

## Article 8 — ITC time limits (Section 16(4)/(5)/(6))
8.1 Eligibility is evaluated per invoice against an EXPLICIT return-filing/
evaluation date: at approval the intended statutory GSTR-3B due date for the
claim period; at filing the ACTUAL filing date (re-evaluation inside the
filing transaction, compared INVOICE-BY-INVOICE — deadline, exception path,
blockers, amount — never aggregate-only; any invoice-level eligibility change
invalidates approval even if totals coincide). The tax-period end is never
used as a filing-date proxy; when no evaluation date can be established,
eligibility fails closed. A user-entered filing date is NEVER proof of actual
filing: it is honoured only when bound to a verified FILING_RECEIPT
(integrity-verified + CA-substantively-reviewed document whose metadata
matches the job filing + acknowledgement); otherwise the system recording
date is used and the unverified date is ignored and audited.
8.2 Section 16(4) deadline: 30 November following the invoice's financial
year or the relevant annual-return furnishing date, whichever is earlier
(`gst_engine.s16_deadline`). Time-expired or undated invoices carry the
structured `ITC_TIME_LIMIT_REVIEW` blocker and are never silently claim-ready.
8.3 Section 16(5) is a STATUTORY window (FY2017-18, 2018-19, 2019-20, 2020-21
invoices/debit notes in a s.39 return filed up to 30 Nov 2021) — eligibility
does not depend on any product evidence document; the CA approval gate at
filing remains the separate internal control. Provenance (filing-date basis,
deadline, FY, window applied) is recorded per invoice.
8.4 Section 16(6) applies only where availment was NOT restricted under
s.16(4) on the cancellation ORDER date, the INVOICE pertains to the period
from the effective cancellation date through the revocation ORDER date, the
claim return period overlaps that span, and the return is filed within
window (i) the s.16(4) deadline or (ii) within 30 days after the revocation
ORDER date — whichever is later. No fixed-day proxy may substitute for the
statutory period. The claim RETURN period is the actual filing period:
monthly filers by calendar month, QRMP filers by the full quarter containing
the claim month (GSTR-3B is quarterly; PMT-06 months are not returns).
Claim periods must be canonical `YYYY-MM` (valid month; suffixes/padding
rejected, never trimmed); missing/malformed periods fail closed. Cancellation order date, effective cancellation date
(Section 29(2) permits retrospective specified dates), revocation order date
and filing date are modelled separately; structured invoice-bound
S16_EXCEPTION evidence (validated order metadata) plus separate CA
substantive review are required product controls. Missing dates/evidence or
CA review fails closed. Rule version `GST-RULES-2026.1`.

## Article 9 — Evidence eligibility is purpose-specific
9.1 RCM requires `RCM_TAX_PAYMENT` evidence; Import requires BOTH
`IMPORT_BOE` (matching BoE reference) and `IMPORT_IGST_PAYMENT` (date, valid
payment reference, amount, tax-head consistency); ISD requires
`ISD_DISTRIBUTION` (matching distribution reference). Generic or wrong-purpose
evidence unlocks none of these; there is no generic fallback in the engine.
9.2 Every purpose-specific document passes GENUINE parsing/decoding with
maintained libraries (pypdf strict parsing for PDF; Pillow full decode for
PNG/JPEG) under explicit resource limits (PDF ≤200 pages; images ≤12000px/side
and ≤40M pixels; caller file-size caps), integrity verification, and a
separate CA substantive-review stage. Marker/CRC-only heuristics are never
sufficient. A hash match proves integrity of stored bytes, never authenticity
or structure. 9.3 Filing re-runs
reconciliation inside the serialized transaction and invalid evidence at
filing invalidates approval and reopens affected resolutions.

## Article 10 — Account security ceremonies
10.1 MFA reset always requires fresh step-up (password + current TOTP/recovery
code); successful factor consumption is COMMITTED immediately, so a later
authorization rejection can never roll it back into replayability. Resetting
another CA additionally requires a distinct second CA
approver with step-up, a recorded reason, target notification, session
revocation and mandatory re-enrolment. 10.2 Password change revokes other
sessions and is audited/notified. 10.3 Password reset is rate-limited by
account and IP, caps active tokens and outbox growth, stores only token
hashes, never writes raw tokens to outbox/audit/logs, enforces one role-aware
password policy (CA >= 12 chars) in every password-setting path, and revokes
all sessions on completion. 10.3a (R10 corrective) Account-security messages
(password/MFA reset, jobless) ARE dispatched by the queue (LEFT JOIN — no job
required); reset decryption is gated on the server-controlled msg_type
(only the issuance path can create password_reset messages — caller-supplied
event ids/keys cannot spoof it); an ENC1 payload is decrypted only in memory immediately before
delivery over the configured provider connection (plaintext never persisted),
and undecryptable/expired payloads fail closed with nothing sent. No reset
token is created unless its delivery can be queued atomically in the same
transaction (outbox capacity + encryption configured AND a usable email
provider — URL + secret, parsed-scheme HTTPS mandatory in production
(case-insensitive scheme with valid hostname/authority, no userinfo;
invalid/unsupported schemes refused and ALL provider redirects rejected —
no cross-origin forwarding of credential-bearing payloads — at issuance
and dispatch)), so a created token can
never silently supersede an earlier delivered one; when delivery cannot be
made no token is created and existing usable tokens are preserved. 10.3b The scheduler worker
dispatches the outbox AUTOMATICALLY every tick (same core as the manual route),
including stale-claim recovery — account-security delivery must not depend on a
manual CA trigger. 10.4 Login performs equivalent KDF work (~600k iterations)
on EVERY failure path — unknown, legacy-hash, current and empty-hash accounts
are topped up to the same work; passwords use a versioned KDF format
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
attachments must pass the shared filename policy plus genuine
parsing/decoding validation with server-recomputed size/hash before any
workflow effect. 12.2a Revocation is a TOMBSTONE: a revoked firm's row blocks
ALL authentication for that firm — the global legacy secret never resurrects
it; in production there is no global fallback at all (firms migrate to
per-firm credentials first). 12.2b Per-firm secrets are AES-256-GCM encrypted
at rest (enc1: form) under GST_WEBHOOK_SECRET_ENCRYPTION_KEY, required by the
production gate; startup migrates legacy plaintext actives (tombstones
preserved, values never audited) and production refuses to start while any
active plaintext credential remains.
12.3 Callback deduplication uses an atomic unique claim (provider, tenant,
event, type) with exact equality — never substring/LIKE matching. Only the
unique-constraint conflict means duplicate; lock/IO failures surface as 503
for provider retry, never as silent duplicate drops.

## Article 13 — Audit chain versioning
13.1 New audit entries use chain_version 2 (canonical structured serialization
with unambiguous field boundaries); v1 pipe-format history stays verifiable
and is never rewritten. 13.2 Checkpoints are exported to an independent
location outside the DB directory (`GST_CHECKPOINT_DIR`) and verified by
`audit_verify.py`; firm-facing responses expose firm-scoped counts only.
13.2a Export STATE is recorded per checkpoint (`export_status/error/at`):
pending/failed exports retry every scheduler tick until the external file is
actually written; failures are audited; an internal SQLite checkpoint alone
is never reported as external completion. 13.3 The chain is tamper-evident;
immutability/WORM is claimed only when genuinely used.
13.4 Idempotency claims are durable BEFORE side effects (placeholder row
committed at claim time with a lease + heartbeat thread; persistent store
failure rejects the request with 503 before executing anything; completions
update the placeholder with retry and explicit audit on ultimate failure).
Live leases are never reclaimed at any age. Claims carry ownership tokens
(fencing generations): heartbeat/completion are token-scoped, heartbeat loss
is detected and audited, and a fenced-out worker can never overwrite the
newer receipt. Concurrent first-claim races resolve via unique-conflict
reread (pending/replay/conflict), never an unhandled 500. Expired leases are
reconciled PER ACTION against claim-bound receipts (documents/evidence carry
the idempotency key atomically with their side effect — content-hash matches
alone never prove ownership) before any reclaim; actions without a proven
reconciler stay pending fail-closed rather than risking duplicates. Replays
never re-execute.

## Article 14 — Supply chain
14.1 GitHub Actions are pinned to immutable commit SHAs. 14.2 Dependabot
monitors github-actions and pip dependencies weekly; alerts are reviewed in
CI (pip-audit) and at release time.
