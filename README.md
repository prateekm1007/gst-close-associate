# GST Close Associate — an AI employee for CA firms

An autonomous GST operations employee for small Chartered Accountant firms in India.
Give it a client portfolio and accounting data. It coordinates document collection,
reconciles the purchase register against GSTR-2B, investigates exceptions, drafts
client follow-ups, resumes interrupted work when clients reply, and presents a
**review-ready filing package** for CA approval.

It is *not* a chatbot, task tracker or reminder tool. It owns completion of the
monthly GST close workflow; a human CA owns professional judgement.

## Run it (zero installs, Python 3.10+ stdlib only)

```powershell
cd gst-close-associate
$env:GST_COOKIE_SECURE='0'   # localhost-http demo only; browsers drop Secure cookies over http
python server.py --demo-mode --port 8000   # explicit demo mode (seeded demo accounts)
# open http://127.0.0.1:8000
```

R3 startup is fail-closed: without `--demo-mode` and without bootstrap env vars
(`GST_BOOTSTRAP_CA_EMAIL`, `GST_BOOTSTRAP_CA_PASSWORD` ≥12 chars,
`GST_BOOTSTRAP_FIRM_NAME`) the server refuses to start on an empty database.
Production (`--production` or `GST_ENV=production`) additionally requires TLS
(`--tls-cert/--tls-key`), `GST_ENCRYPTION_ATTESTED=1`, no demo accounts, and
secure cookies. CA accounts must enrol in MFA at first login (enroll-only
session until then); bootstrap accounts must also change password first.

R2 additions: central workflow-transition validator (`apply_transition`, all
status changes routed through it), TOTP MFA + password reset + persistent
login throttling + session revocation, AES-256-GCM encrypted backups
(`backup.py --passphrase/--key-file`, needs `pip install cryptography`),
audit hash checkpoints (`audit_verify.py`, retained outside the DB dir),
provider-independent communications (consent gate, signed delivery queue with
dead-lettering, HMAC inbound webhook), and a synthetic pilot harness
(`python pilot_harness.py` — metrics are labelled SYNTHETIC, not customer data).
At-rest gate: see `deploy/ENCRYPTION.md`; run `encryption_check.py` in
deployment acceptance. **Do not accept real client data until that gate passes
on the target host.**

Login (real password auth, server-side sessions — R1 Phase 4; the old header picker is gone):

| User | Password | Role | Firm / access |
|---|---|---|---|
| `ca@sharmaca.in` | `SharmaCA@123` | CA reviewer | Sharma & Co (all its clients) |
| `staff@sharmaca.in` | `Staff@12345` | Staff | Sharma & Co, assigned Acme + Verde only |
| `ca@patelassociates.in` | `PatelCA@123` | CA reviewer | Patel Associates (proves tenant isolation) |

**2-minute demo:** log in as CA → open *Acme Retail* (sample books + GSTR-2B pre-loaded;
note the hard blockers) → **Request documents** → **Simulate client reply** (moves items to
*awaiting verification* — a reply alone resolves nothing) → resolve with note + evidence
reference → as CA, **Approve** (hash-bound snapshot) → **Record filing acknowledgement** →
download the package. Uploading changed data afterwards invalidates the approval.

Backups: `python backup.py` (consistent SQLite copy + SHA-256 manifest in `backups/`).

## Verify

```powershell
python -m unittest discover -s tests -v   # 57 tests: engine, auth, workflow, comms, encryption, E2E, pilot metrics
```

Tests prove the load-bearing claims, not just the happy path: tenant isolation
(Patel firm gets 404 on Sharma jobs), staff cannot approve (403), CA approval is
blocked by open blocking exceptions (409), filing before approval is blocked (409),
and a client reply automatically resumes the workflow.

## What's implemented (the 7 MVP capabilities)

| # | Capability | Where |
|---|---|---|
| 1 | Multi-client workspace, tenant-isolated by firm | `server.py` (all queries scoped by `firm_id`) |
| 2 | Recurring monthly GST workflow with enforced state machine | `jobs` + `TRANSITIONS`; job auto-created per client/period, GSTR-3B due 20th next month |
| 3 | Document ingestion: CSV uploads (books / GSTR-2B, extended R1 schema: doc types, IMS, cess, POS, RCM/import/ISD flags), versioned documents, invoice-text extraction with per-field confidence (low-confidence held for verification, never auto-booked) | `/upload`, `gst_engine.extract_invoice_text` |
| 4 | Invoice validation: GSTIN format + **checksum** (not proof of registration), recipient GSTIN, arithmetic incl. cess, tax-rate, place-of-supply tax-head + per-head symmetry | `gst_engine.validate_row` |
| 5 | Purchase register vs GSTR-2B reconciliation incl. IMS states, 2B ITC categories, credit/debit notes, amendments, RCM/import/ISD channels, cross-period duplicates — five ITC layers kept separate (books / portal / reconciliation / potential eligibility / CA-approved); uncertain items are conditional, never silently eligible | `gst_engine.reconcile` |
| 6 | Client follow-ups (queued drafts) + evidence-based feedback loop: replies are recorded with an event id (duplicates ignored) and move items to *awaiting verification*; only a note **plus evidence reference** resolves a blocking exception | `/request-documents`, `/client-reply`, `/resolve-exception` |
| 7 | Review-ready filing package (JSON / workpaper CSV / HTML) with package hash, immutable CA approval snapshot bound to the exact data version (any later financial change invalidates it), run history + diff since previous reconciliation, hash-chained audit trail; hard blockers can never be overridden | `/package`, `/approve`, `/record-filing` |

### Deterministic by design

Accounting arithmetic, matching and tax validation are **pure deterministic code**
(`gst_engine.py`, `Decimal` money math, ₹1 rounding tolerance). Language generation
is confined to exception explanations and client messages — and the product never
converts an uncertain interpretation into a filing: blocking exceptions gate approval,
overrides require a note and are permanently recorded (`ca_approved_WITH_OVERRIDE`).

### Autonomy model (enforced server-side, not documentation)

| Action | Autonomy |
|---|---|
| Create recurring jobs, request documents, extract/classify/match, draft explanations, prepare workpapers | Automatic |
| Resolve staff-owned exceptions | Staff, counted as a human intervention |
| Professional tax judgement, approve package | **CA role only** |
| File / submit return | Explicit CA approval first; acknowledgement recorded after |

### Metrics the dashboard tracks (the validation metrics from the blueprint)

Match rate, open/blocking exceptions, **human interventions per client** (the headline
metric), CA reviewer minutes, ITC eligible vs at-risk. Every mutation writes to an
append-only `audit_log` with actor, action and detail.

## Architecture

```
static/            dashboard (clients, jobs, exceptions, ITC, audit, package download)
server.py          stdlib HTTP API · SQLite · tenant isolation · workflow state machine
gst_engine.py      deterministic GSTIN checksum, validation, reconciliation, extraction
sample_data/       purchase_register.csv · gstr2b.csv · invoice_text.txt (built-in edge cases)
tests/             engine taxonomy + API authorization/gate/feedback-loop tests
```

Data model: `firms, users, clients, jobs, invoices(books|gstr2b), documents,
exceptions, communications, recon_results, summaries, audit_log` — all firm-scoped.

## Sample data story (Acme Retail, Nov 2026)

9 book invoices, 7 GSTR-2B rows → 3 matched cleanly. ITC per books ₹91,800,
per 2B ₹68,400, **recommended claim ₹41,400 (matched only)**, ₹50,400 at risk.
Exceptions cover every failure mode a junior would hit: amount mismatch (GJ-55),
tax mismatch (TN-19), missing in 2B (MH-900), duplicate invoice (SI-001 ×2),
bad-checksum GSTIN (XX-500), wrong tax head (DL-103), missing in books (TN-88).

## Honest limitations of this MVP

- **Auth (R3):** PBKDF2 passwords, forced CA MFA (TOTP + single-use recovery codes),
  must-change-password on bootstrap, DB-persistent IP+account throttling, password
  reset via queued email outbox, session revocation, secure-by-default cookies.
  Demo seeding requires explicit `--demo-mode`; production startup fails closed
  (see gate above). Encryption at rest for the **live DB/WAL remains a deployment
  attestation** (encrypted volume + encrypted backups, tested in-app); do not
  accept real client data until attested — see `deploy/ENCRYPTION.md`.
- **Retention/deletion:** CA-only client deletion and closed-job purge endpoints exist;
  a DPDP-aligned retention schedule per firm still needs legal confirmation.
- **WhatsApp/email are queued drafts**, not sent via a provider. Wire Meta WhatsApp
  Cloud API / SES behind `communications` without changing the workflow.
- **No GST-portal automation.** Filing records an acknowledgement from the authorised
  process; the product does not claim a return was submitted. Portal scraping/credential
  sharing is deliberately excluded.
- **Invoice extraction handles text/CSV** (confidence-flagged, low-confidence held).
  Scanned-PDF OCR is the next ingestion step.
- GST semantics (IMS/2B category mapping, QRMP dates) are rule-encoded from the
  R1 directive's categories and **must be validated against genuine portal exports
  with participating CAs** (Phase 7) before pilot reliance; GSTIN checksum validity
  never proves active registration.
- Single-node SQLite (WAL + busy-timeout + hash-chained audit). Scale path:
  Postgres + queue workers per firm tenant.

## Build sequence next

1. Real auth + object storage for documents (S3-compatible) + OCR ingestion.
2. WhatsApp/email provider integration behind the existing communications table.
3. Tally/Zoho Books export connectors (CSV/XLSX already fit the current schema).
4. 5 design-partner CA firms; measure interventions-per-client before/after.
5. Only then: TDS, ITR, notices — one employee proven reliable before a workforce.

## Commercial hypothesis (to test, not established pricing)

Solo ₹2,999/mo (≤20 clients) · Growth ₹6,999 (≤75) · Professional ₹14,999 (≤200) ·
Enterprise custom — priced by active client workload, because that is the work the
employee actually completes.
