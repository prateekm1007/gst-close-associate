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
python server.py --port 8000
# open http://127.0.0.1:8000
```

Demo users (picker in the sidebar — MVP auth, no passwords yet):

| User | Role | Firm |
|---|---|---|
| `ca@sharmaca.in` | CA reviewer | Sharma & Co |
| `staff@sharmaca.in` | Staff | Sharma & Co |
| `ca@patelassociates.in` | CA reviewer | Patel Associates (proves tenant isolation) |

**2-minute demo:** open *Acme Retail* (sample books + GSTR-2B pre-loaded, 6 blocking
exceptions) → **Request documents (WhatsApp)** → **Simulate client reply & resume** →
resolve exceptions → as CA, **Approve** → **Record filing** → download the package.

## Verify

```powershell
python -m unittest discover -s tests -v   # 10 tests: engine + API gates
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
| 3 | Document ingestion: CSV uploads (books / GSTR-2B), invoice-text extraction with per-field confidence | `/upload`, `gst_engine.extract_invoice_text` |
| 4 | Invoice validation: real GSTIN format + **checksum**, arithmetic, tax-rate, CGST/SGST-vs-IGST head checks | `gst_engine.validate_row` |
| 5 | Purchase register vs GSTR-2B reconciliation: matched, amount/tax mismatch, missing-in-2B, missing-in-books, duplicate, invalid GSTIN, tax-head mismatch — each evidence-linked with a recommended action and owner | `gst_engine.reconcile` |
| 6 | Automated client follow-ups + **feedback loop**: the draft is generated from the actual open exceptions; a client reply resolves client-owned items and the workflow *resumes* (resolutions survive re-runs by fingerprint) | `/request-documents`, `/client-reply` |
| 7 | Review-ready filing package (JSON / workpaper CSV / HTML) with ITC summary and append-only audit trail; CA approval gate; filing recorded only after approval | `/package`, `/approve`, `/record-filing` |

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

- **Auth is a demo picker** (header-based). Production needs real sessions, RBAC,
  encryption at rest, retention/deletion controls (DPDP Act 2023 / DPDP Rules 2025
  phased commencement) before handling real client data.
- **WhatsApp/email are queued drafts**, not sent via a provider. Wire Meta WhatsApp
  Cloud API / SES behind `communications` without changing the workflow.
- **No GST-portal automation.** Filing is recorded against an acknowledgement from
  the authorised process — portal scraping/credential sharing is deliberately excluded.
- **Invoice extraction handles text/CSV** (confidence-flagged). Scanned-PDF OCR is the
  next ingestion step; low-confidence fields must be human-checked, never auto-filed.
- Single-node SQLite. Scale path: Postgres + queue workers per firm tenant.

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
