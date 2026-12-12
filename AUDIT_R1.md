# R1 Phase 1 — Independent source-code audit (pre-change baseline)

Date of audit: performed before any R1 code changes. Baseline commit created for this audit because **no Git repository existed** (finding D-28).

- **Baseline commit SHA:** `61bce7e5eb3c03bfbe132008ca41a4619bdd591c` ("R1 baseline: pre-audit MVP")
- **Working tree at audit start:** not a git repository (`git status` → fatal). After baseline commit: clean.
- **Repository inventory (11 files):** `server.py` (35,246 B), `gst_engine.py` (12,031 B), `README.md`, `static/{index.html,app.js,styles.css}`, `sample_data/{purchase_register.csv,gstr2b.csv,invoice_text.txt}`, `tests/{test_api.py,test_engine.py}`.

## Method (evidence, not test-pass claims)

1. Read `gst_engine.py` in full; traced every route in `server.py:287-545` request→SQL.
2. Executed the existing suite independently: `python -m unittest discover` → **10 tests OK**.
3. Reproduced the sample reconciliation with arithmetic written independently of the engine (raw `csv` + `Decimal` sums in a one-off script): books tax ₹91,800, portal tax ₹68,400, hand-matched (SI-001+DL-102+KB-77) ₹41,400 — **agrees** with engine summary. Every sample row's taxable+tax=total checks to 0.00.

## Endpoint trace (request → tenant check → DB op)

| Endpoint | Tenant check | DB effect | Audit? |
|---|---|---|---|
| `GET /api/clients` (305) | `firm_id` from header-user (306) | SELECT clients by firm | no (read) |
| `POST /api/clients` (400) | insert with header firm (405) | INSERT client + monthly job; GSTIN validated (402) | yes (410) |
| `GET /api/jobs` (308) | firm filter (312) | SELECT jobs+summary+exception counts | no |
| `GET /api/jobs/{id}` (337) | `job_or_none` firm-scoped (338/207-210) | SELECT detail (job-scoped after check) | no |
| `GET /api/jobs/{id}/package` (343/349) | via `job_or_none` | generates JSON/CSV/HTML from DB | **no** |
| `POST /upload` books/gstr2b (438) | via job check (431) | DELETE+INSERT invoices (137-143), INSERT document, rerun reconciliation | yes |
| `POST /upload` invoice_text (449) | via job check | INSERT document; INSERT books invoice if fields present (455) | yes |
| `POST /run-reconciliation` (466) | via job check | DELETE open exceptions/results, INSERT new set, upsert summary | yes |
| `POST /request-documents` (471) | via job check | INSERT communication, status→awaiting_client | yes |
| `POST /client-reply` (485) | via job check | **UPDATE exceptions→resolved on note alone (491)**, rerun | yes |
| `POST /resolve-exception` (500) | job check + `job_id` in UPDATE (502) | UPDATE exception, interventions+1 | yes |
| `POST /approve` (514) | role check on header-user (515) | status→approved, approved_by=actor string | yes |
| `POST /record-filing` (529) | status must be approved (530) | status→filed, ack stored | yes |
| `POST /close` (538) | status must be filed (539) | status→closed | yes |

All SQL is parameterised (`?` placeholders) — no string-formatted SQL found. Tenant isolation logic is firm-scoped throughout, **but the firm identity itself is forgeable** (D-01), so isolation is only as strong as the broken auth.

## Approval / filing transitions inspected

- Role gate exists (`server.py:515`) but identity is header-supplied (D-01).
- Blocking gate (`517-519`) is bypassable by design via `override=true` for *any* blocker, incl. hard ones (D-04).
- Approval stores only `approved_by` text (522); **no snapshot, no package hash, no data version**. Subsequent uploads/reconciliations do not invalidate an approval: in `_run_reconciliation` a job in `approved` keeps its status because the new status is not in `TRANSITIONS['approved']` (≈line 195-201) — data can change under a live approval (D-05).
- Filing gate (530) is sound; acknowledgement is honestly recorded (not claimed as portal submission) — PASS as recording, UNKNOWN as filing.

## Audit trail

`audit()` (76-78) only INSERTs and no route mutates `audit_log` — append-only *by convention*. Same-process DB credentials can UPDATE/DELETE; there is no hash chain, trigger, or WORM store (D-09). Gaps: package/export generation unaudited (349), failed approval attempts unaudited, no login events (no auth).

## PASS / FAIL / UNKNOWN matrix (baseline)

| Component | Verdict | Evidence |
|---|---|---|
| Sample reconciliation totals | **PASS** | Independent recalculation agrees (₹91,800 / ₹68,400 / ₹41,400) |
| GSTIN format+checksum | **PASS** (format only) | `gst_engine.py:37-46`; checksum verified against generated GSTINs. Does **not** prove active registration |
| Parameterised SQL | **PASS** | No formatted SQL found in any handler |
| Firm-scoped queries | **PASS w/ caveat** | All queries firm-filtered, but firm derives from forgeable header (D-01) |
| Filing-after-approval gate | **PASS** | `server.py:530` |
| Authentication / sessions / CSRF / TLS | **FAIL** | Header picker, default user `ca@sharmaca.in` (`server.py:250`); no passwords, cookies, CSRF, or TLS anywhere |
| RBAC integrity | **FAIL** | Role taken from forged identity (D-01); no client-level restrictions |
| Client-reply evidence rule | **FAIL** | Note alone resolves financial discrepancies (`server.py:491`) |
| Hard-blocker override policy | **FAIL** | Any blocker overridable (`518`) |
| Approval↔data binding | **FAIL** | No hash/snapshot/invalidation (D-05) |
| Append-only audit (integrity) | **FAIL** | Convention only, no tamper evidence (D-09) |
| Upload validation | **FAIL** | No size/type/header checks (`438-446`, `90-97`) |
| GST data model (IMS, 2B categories, CN/DN, RCM, import, ISD, cess, POS, amendments, QRMP) | **FAIL** | Absent from `gst_engine.py:98-203`; cess excluded from every tax sum (72, 82, 120, 159, 193) |
| Five-layer ITC separation | **FAIL** | Single eligible/at-risk pair (`194-200`); uncertain rows can be MATCHED→eligible (no IMS gate) |
| Cross-period duplicates | **FAIL** | `seen` dict is per-run only (`105,119`) |
| Idempotency / duplicate events | **FAIL** (partial) | Document hash dedupe exists (146); communications/approvals/filings not idempotent (476, 522, 532) |
| Exception ageing/ownership stability | **FAIL** | Open exceptions DELETE+recreated each run with new UUIDs (≈173); age unrecoverable |
| Workflow transition legality | **FAIL** | `TRANSITIONS` (31-40) bypassed by direct UPDATEs in upload/resolve/reconcile paths |
| Concurrency safety | **FAIL/UNKNOWN** | Threaded server + SQLite, no `busy_timeout` (`69-74`); race behaviour unverified at baseline |
| Encryption at rest / in transit | **FAIL** | Plaintext SQLite + plain HTTP server |
| Backup / retention / deletion | **FAIL** | No endpoints or scripts at baseline |
| Tests vs directive coverage | **FAIL** | 10 tests; no forged-identity, concurrency, export, golden-fixture, or IMS/cess/CN coverage |
| Real-world pilot metrics (Phase 7) | **UNKNOWN** | Requires CA-firm datasets; cannot be produced in this environment |
| Live GSTN registration status | **UNKNOWN** | Offline checksum ≠ registration (correctly not claimed) |

## Defect register (ranked)

**Critical**
- **D-01** Header authentication/impersonation — `server.py:249-251` (`X-User-Email`, defaults to CA). Anyone is CA. *Fix: real sessions (Phase 4).*
- **D-03** Client note resolves financial discrepancies — `server.py:485-498`. *Fix: evidence-required verification state (Phase 3).*
- **D-04** Hard blockers overridable — `server.py:518-519`. *Fix: non-overridable hard set (Phase 5).*
- **D-05** Approval not bound to data; silently survives data changes — `server.py:522-527`, `_run_reconciliation` status logic. *Fix: snapshot+hash+invalidation (Phases 3/5).*

**High**
- **D-02** No sessions/CSRF/TLS/passwords — absence across `server.py`; `users` schema line 45.
- **D-06** Unvalidated uploads (size/type/name/headers) — `server.py:438-446`, `90-97`.
- **D-08** No client-level access restrictions for staff — absence; firm-granular only.
- **D-09** Audit tamper-evident only by convention — `server.py:76-78`.
- **D-11** Cess excluded from all tax/total arithmetic — `gst_engine.py:72,82,120,159,181,193`.
- **D-16** Uncertain (IMS-pending/rejected, 2B-unavailable) rows can classify MATCHED→eligible — `gst_engine.py:126,194`.
- **D-22** Exception identity/age destroyed on every rerun — `server.py` `_run_reconciliation` DELETE/INSERT.
- **D-25** Low-confidence extracted invoices auto-inserted as books — `server.py:455-460` (also hardcodes 18% rate).

**Medium**
- **D-12** Credit/debit notes indistinguishable from invoices — `gest_engine.py:93-95` match key has no doc_type.
- **D-13** IMS/2B-categories/RCM/import/ISD/amendment/QRMP absent — `gst_engine.py:98-203`, `server.py:82-88`.
- **D-14** Place-of-supply proxied by supplier state; recipient GSTIN unchecked — `gst_engine.py:53-64,67-87`.
- **D-15** Duplicates only within one run — `gst_engine.py:105,119`.
- **D-18** Per-head rounding netted (CGST/SGST offsetting errors pass) — `gst_engine.py:120,168-173`.
- **D-19** `TRANSITIONS` bypassed by direct status UPDATEs — `server.py:445,479-480,508,522,533`.
- **D-20** Non-idempotent communications/approvals/filings — `server.py:476,522,532`.
- **D-21** No SQLite busy timeout/locking discipline under threaded server — `server.py:69-74`.
- **D-23** QRMP schedule absent — `server.py:82-88` monthly only.
- **D-24** No reconciliation versioning/diff; summary overwritten — `server.py:191`; documents unversioned.
- **D-29** CSV-export formula injection possible via supplier/invoice strings — `server.py:349-387` package CSV writer.
- **D-10** Audit gaps: exports and failed attempts unaudited — `server.py:349,514-519`.

**Low**
- **D-27** Test suite covers none of the directive's security/concurrency/export cases.
- **D-28** No VCS, backup, retention, or deletion controls at baseline.

## Regression bugs retained from pre-R1 development (must stay covered forever)

1. Portal-ITC total undercounted (only missing-in-books rows summed) — fixed pre-R1 at `gst_engine.py:193`.
2. Taxable-same-but-tax-different rows misclassified AMOUNT_MISMATCH — fixed at `gst_engine.py:161-162`.
3. Invoice-text extraction capturing the word “Supplier” as invoice number — fixed at `gst_engine.py:215-220`.
R1 adds permanent regression tests for all three (Phase 6).
