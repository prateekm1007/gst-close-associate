# GST Close Associate — an AI employee for CA firms

An autonomous GST operations employee for small Chartered Accountant firms in India.
Give it a client portfolio and accounting data. It coordinates document collection,
reconciles the purchase register against GSTR-2B, investigates exceptions, drafts
client follow-ups, resumes interrupted work when clients reply, and presents a
**review-ready filing package** for CA approval.

It is *not* a chatbot, task tracker or reminder tool. It owns completion of the
monthly GST close workflow; a human CA owns professional judgement.

## Run it (Python 3.11+; `pip install -r requirements.txt` — cryptography, pypdf, Pillow)

The server core is stdlib-only, but evidence validation genuinely parses PDFs
(pypdf) and images (Pillow), and backups use AES-256-GCM (cryptography) — all
three are required installs from `requirements.txt`; without pypdf/Pillow,
purpose-specific evidence is rejected fail-closed.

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
| `ca2@sharmaca.in` | `SharmaCA2@123` | CA reviewer (four-eyes verifier) | Sharma & Co |
| `staff@sharmaca.in` | `Staff@12345` | Staff | Sharma & Co, assigned Acme + Verde only |
| `ca@patelassociates.in` | `PatelCA@123` | CA reviewer | Patel Associates (proves tenant isolation) |

First CA login enrols MFA (enroll-only session until then). Demo accounts exist only with `--demo-mode`.

**2-minute demo:** log in as CA → open *Acme Retail* (sample books + GSTR-2B pre-loaded;
note the hard blockers) → **Request documents** → **Simulate client reply** (moves items to
*awaiting verification* — a reply alone resolves nothing) → resolve with note + evidence
reference → as CA, **Approve** (hash-bound snapshot) → **Record filing acknowledgement** →
download the package. Uploading changed data afterwards invalidates the approval.

Backups (encrypted by default; DB resolved from `GST_DB_PATH` env, same as server):
`python backup.py --key-file <32-byte key OUTSIDE the data dir>` — plaintext only via explicit
`--allow-plaintext` for local dev, and refused in production however activated
(`--production` or `GST_ENV=production`). Restore: `python backup.py --decrypt <file>.enc --out <path> --key-file <key>`.
Encryption gate: `python encryption_check.py --data-dir <dir> --db-path $GST_DB_PATH --evidence-dir <dir> --temp-dir <dir> --encrypted-root <attested-volume> --key-file <key>`.

## Verify

```powershell
python -W error::ResourceWarning -m unittest discover -s tests -v   # full suite: engine, eligibility, auth, evidence, comms, imports, backup, audit, AI, E2E, pilot, corrective rounds (collected count is asserted in CI; no hard-coded count here by design)
```

Tests prove the load-bearing claims, not just the happy path: tenant isolation
(Patel firm gets 404 on Sharma jobs), staff cannot approve (403), CA approval is
blocked by open blocking exceptions (409), filing before approval is blocked (409),
and a client reply automatically resumes the workflow.

## What's implemented (the 7 MVP capabilities)

| # | Capability | Where |
|---|---|---|
| 1 | Multi-client workspace, tenant-isolated by firm | `server.py` (all queries scoped by `firm_id`) |
| 2 | Recurring GST workflow with enforced state machine. Monthly filers: GSTR-1 11th / GSTR-3B 20th. QRMP: M1/M2 are PMT-06 payment jobs (25th, optional IFF 13th, **no monthly GSTR-2B**), M3 is quarterly return preparation (GSTR-1 13th; GSTR-3B **22nd Category-X states / 24th Category-Y** by registration state) with GSTR-2BQ ingestion (generated 14th after quarter-end). Scheduler auto-creates period jobs and recovers interrupted work | `jobs` + `TRANSITIONS` + `apply_transition`, `gst_engine.filing_schedule/quarterly_obligations`, Asia/Kolkata `current_period` |
| 3 | Document ingestion via versioned adapters (`gst_import.py`, parser `gst-import-2026.1`): purchase-register CSV/XLSX, GSTR-2B/GSTR-2BQ CSV/JSON/XLSX, IMS fields, amendments/notes, import/ISD data. All-or-nothing parse (unknown formats quarantined, nothing partially ingested), declared-period validation vs job (mismatch quarantined 409), hash/source/period/version provenance, Excel resource limits, versioned documents, invoice-text extraction (low-confidence held) | `/upload`, `gst_import.py`, `gst_engine.extract_invoice_text` |
| 4 | Invoice validation on **both** datasets: GSTIN format+checksum (never proof of registration), recipient GSTIN, arithmetic incl. cess, explicit place-of-supply (missing → `POS_UNKNOWN`), tax-head by supplier-state vs POS, per-head comparison on matched pairs | `gst_engine.validate_row` |
| 5 | Purchase register vs GSTR-2B/2BQ reconciliation through one unified eligibility gate: reported → potential → evidence-verified → claim-ready → CA-approved amounts kept separate with per-invoice blockers; IMS/category unknown = conditional; duplicates/portal ambiguity, claimed-vs-book cross-period, RCM (matched + payment evidence), import/ISD (verified evidence documents), §17(5) classification all gate claim-readiness | `gst_engine.reconcile` + `_eligibility_decision` |
| 6 | Client follow-ups with consent gate, atomic queue claiming, stable provider idempotency, signed delivery + delivery callbacks, dead-letter escalation, verified-sender inbound (missing sender rejected), stored attachments; replies move items to *awaiting verification* only — resolution requires a **verified evidence document** (four-eyes for high-risk types) | `/request-documents`, `/comms/process-queue`, `/webhooks/*`, `/resolve-exception` |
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
static/            dashboard (DOM-safe rendering only; no innerHTML)
server.py          stdlib HTTP API · SQLite · tenant isolation · central transitions · evidence service · scheduler
gst_engine.py      deterministic eligibility gate, reconciliation, calendar (rule-set versioned)
gst_import.py      versioned source adapters (CSV / portal JSON / XLSX), quarantine on unknown formats
ai_worker.py       bounded AI (explain/extract/draft/propose only; template mode labelled when no model configured)
backup.py          AES-256-GCM encrypted backups (same GST_DB_PATH resolution as server)
audit_verify.py    standalone hash-chain + checkpoint-prefix verifier
encryption_check.py deployment gate over actual resolved DB/WAL/evidence/temp/backup/key paths
pilot_harness.py   SYNTHETIC pilot metrics runner (never customer evidence)
sample_data/       purchase_register.csv · gstr2b.csv · golden_*.csv (+ GOLDEN_SHA256.txt) · invoice_text.txt
tests/             full suite: engine, eligibility, auth, evidence, comms, imports, backup, audit, AI, E2E, pilot, corrective rounds
```

Data model: `firms, users, clients, jobs, invoices(books|gstr2b|gstr2bq), documents,
evidence_documents, exceptions, communications, recon_results, summaries, recon_runs,
approvals, ai_decisions, timing_events, audit_log, audit_checkpoints` — all firm-scoped.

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
- **Retention/deletion:** legal-hold-aware deletion cascades (rows + evidence files +
  AI records), scheduled retention sweep, idempotent purge. A DPDP-aligned retention
  schedule per firm still needs legal confirmation before customer use.
- **WhatsApp/email delivery is NOT live-verified:** provider adapters, queue claiming,
  delivery callbacks and signed webhooks are implemented and tested against a fake
  provider only. Wire the real provider (credentials + consent artefacts required)
  behind `communications`; until then messages honestly stay queued/draft.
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
