# R4 Report — Close R3 audit findings, trustworthy GST operating system

## 1. Exact R3 base SHA and R4 final SHA
- Base: `98fc153c37dbe8a2f0fc4a2e144ac262e938d668` (verified HEAD + clean tree; branch `r4` created from it; no R1–R3 history rewritten)
- Final: HEAD of `r4` at delivery; `main` fast-forwarded to it after CI (R1/R2/R3 commits remain ancestors). Baseline suite reproduced before modifications: **78 tests OK** locally (long runtime is genuine TOTP-window behaviour).

## 2. R3 defect-by-defect closure table
| ID | Finding | Closure | Evidence |
|---|---|---|---|
| R4-01 | MFA disable password-only | **Closed** | Step-up via current TOTP or recovery code required (`mfa_disabled_stepup` audit); all sessions revoked; CA re-login lands in enroll-only. `tests/test_r4_security.py::test_b` |
| R4-02 | `authz_gate` missing on DELETE | **Closed** | Gate applied in GET, POST **and** DELETE centrally before handlers. `test_r4_security::test_a` (enroll-only DELETE 403, must-change DELETE 403 `PASSWORD_CHANGE_REQUIRED`) |
| R4-03 | Permission enforcement per-route | **Closed** | `PERMISSION_MATRIX`/`check_permission` enforced on resolve/verify/upload/approve/record/AI; integrity-verify ≠ completeness ≠ substantive resolution ≠ CA approval are distinct audited steps; CA-owned sensitive exceptions CA-only (403 tested) |
| R4-04 | Security-events leak (`auth-unknown` to all firms) | **Closed** | Firm-scoped query only; unattributable attempts visible to no firm |
| R4-05 | Metrics numerator/denominator mismatch for staff | **Closed** | `_audit_metrics(user=…)` scopes staff to assigned clients; `interventions_per_client` uses the same numerator source and accessible-jobs denominator |
| R4-06 | Cross-period conflation (server passed all history as claimed) | **Closed** | Server now computes distinct `prior_book_keys` / `prior_portal_keys` / `prior_claimed_keys` (claimed = valid approval snapshot or filed/closed job). Portal appearance alone never blocks. 3-period integration tests (Sep portal-only → Oct clean eligible ₹1,800; Oct claimed+filed → Nov `DUPLICATE_CROSS_PERIOD`) |
| R4-07 | Supplier-state POS proxy | **Closed** | Head logic is supplier-state vs explicit POS; missing POS → `POS_UNKNOWN` blocker, uncertain treatment never claim-ready. Intra/inter tests in `test_engine_r3` |
| R4-08 | RCM eligible on flag+ref alone | **Closed** | RCM eligible only if matched-clean (no mismatch, portal valid, not duplicate) **and** payment evidenced by reference. RCM+mismatch and clean-RCM tests |
| R4-09 | Import/ISD refs treated as verified; amounts vanished from risk | **Closed** | Server-verified evidence keys (verified docs bound via exceptions) gate `import_verified`/`isd_verified` buckets; unverified amounts stay in ITC-at-risk (golden at-risk hand total corrected ₹29,400 → **₹49,200**) |
| R4-10 | Blocked-flag as legal determination | **Closed** | Flag-only rows raise `BLOCKED_CREDIT_UNCLASSIFIED` ("application has NOT determined…"); classified rows carry category/source/rule-version/reviewer and raise `BLOCKED_CREDIT_175` |
| R4-11 | Generic monthly QRMP workflow | **Closed** | `quarterly_obligations`: M1/M2 = PMT-06 (25th) + optional IFF (13th), **no monthly GSTR-2B accepted (409)**; M3 = quarterly return prep + `gstr2bq_ingestion` (available 14th after quarter-end, `gstr2bq` source); GSTR-1 13th, state-wise 3B 22nd/24th; client state validated vs GSTIN state; Asia/Kolkata `current_period`; effective-dated `CALENDAR_EXTENSIONS` hook (empty = no inventions). Full quarter E2E rewritten (periods derived from run date) |
| R4-12 | Imported period never validated | **Closed** | Declared period parsed from JSON meta (`retPeriod` MMYYYY etc.) and payload declarations; mismatch → quarantined document + audit + 409 `PERIOD_MISMATCH`, nothing ingested. Tested |
| R4-13 | Excel resource exhaustion | **Closed** | Entry count ≤200, per-entry ≤10MB, total ≤20MB, expansion ratio ≤100, rows ≤5000, cols ≤64, shared strings ≤100k. Bomb + entry-count tests |
| R4-14 | Encryption configuration gaps | **Closed in code; attestation pending** | `GST_DB_PATH` env-configurable; backups encrypted-or-refuse by default (`--allow-plaintext` dev-only, refused under `GST_ENV=production` regardless of activation method); temp snapshot removed in `finally` (interrupted backups leave no plaintext); checker verifies actual DB path + WAL/SHM siblings and key separation with symlink resolution. **Live-volume attestation remains the deployment gate** |
| R4-15 | Verifier tolerated empty hashes; checkpoint drift | **Closed** | Server + CLI both fail on empty entry hashes; unified `checkpoint_hash = sha256(upto\|head\|count)`; prefix recompute (`verify_chain_detailed(upto_id)`, CLI prefix mode); tests: later-events prefix still valid, alter/delete/empty/truncate/wrong-hash/restore |
| R4-16 | Comms identity/claim/idempotency | **Closed (fake-provider)** | Missing `from_addr` → 422 (never substituted); atomic claim via `BEGIN IMMEDIATE` → `processing` (concurrent workers cannot double-dispatch; stale claims recovered); stable `Idempotency-Key: comm_id` on every provider attempt; delivery callbacks deduped; dead-letter escalates the job out of `awaiting_client`. Real provider still unverified (no credentials) |
| R4-17 | Retention/deletion incomplete | **Closed** | Cascades now include evidence rows **and files**, `ai_decisions`, `timing_events`; `legal_hold` blocks deletion/purge/sweep (409, tested); scheduled `retention_sweep` (expired evidence + old closed jobs) runs in the scheduler; deletion audited |
| R4-18 | Proxy minutes marketed as measured | **Closed** | `timing_events` start/stop instrumentation; metrics expose `measured_active_seconds` (explicit paired timing), `client_wait_seconds` (awaiting_client intervals), audit-gap `reviewer_minutes_measured` labelled proxy, `estimated_time_saved: null` (explicitly not claimed) |
| R4-19 | AI inside financial tx; http allowed; PII to provider; unlabelled template | **Closed** | Enrichment moved post-commit (`enrich_exceptions`, scheduler sweep); HTTPS-only provider URLs; GSTIN/email/phone redaction before any provider call; official-source registry (`SOURCE_REGISTRY`/`retrieve_rules`); `ai_mode` (`template`/`model`) labelled in job detail; allowlist unchanged (no resolve/approve/file tools) |
| R4-20 | CI breadth | **Closed** | Matrix 3.10/3.11/3.12, ruff (F821/F822/E9 — clean locally), pip-audit dependency scan, docs-consistency step; protection contexts updated to matrix job names |

## 3. Source changes (file-level; functions are the stable references)
`gst_engine.py` (`head_mismatch` POS logic, `POS_UNKNOWN`, `quarterly_obligations`, `gstr2bq_available_date`, `CALENDAR_EXTENSIONS`, RCM gate, import/ISD verified buckets, blocked classification, prior_portal param) · `server.py` (`apply_transition` unchanged core; `authz_gate` universal incl. DELETE, MFA step-up disable + recovery codes already present, `_audit_metrics` user scoping + timing, prior-set computation + verified keys in `_run_reconciliation`, `enrich_exceptions` post-commit, QRMP upload guard + `gstr2bq` source, period quarantine, Excel limits, legal-hold endpoints, retention sweep, timing endpoint, daily checkpoint + recovery scheduler) · `ai_worker.py` (HTTPS-only, `redact_pii`, `SOURCE_REGISTRY`, `mode`) · `audit_verify.py` (strict + prefix) · `backup.py` (encrypted-by-default, temp cleanup) · `encryption_check.py` (`--db-path`) · `static/app.js` (R3 DOM renderer retained; amounts/buckets reflect R4 labels) · `.github/workflows/ci.yml` (matrix/scans) · fixtures (`sample_data/*.csv` POS columns, golden regenerated) · tests (new `test_r4_security`, `test_audit_r4`; updated engine/e2e/comms/import/transitions/workflow/pilot).

## 4. P0 pass/fail matrix
§1.1 PASS · §1.2 PASS · §1.3 PASS · §2.1 PASS · §2.2 PASS · §2.3 PASS · §2.4 PASS · §2.5 PASS · §3 PASS · §4.1 PASS · §4.2 **EXTERNAL** (genuine portal exports still required — synthetic JSON is fixture-only, stated not claimed) · §4.3 PASS · §5 **PARTIAL** (code/config complete; live-host attestation is the remaining gate — system fails closed until attested).

## 5. GST calculations independently checked
Golden hand totals re-derived after R4 changes: books ₹79,059.94 / portal ₹57,460.00 / potential ₹29,859.94; **at-risk now ₹49,200.00** because unverified import (₹18,000) + ISD (₹1,800) amounts remain in risk (79059.94 − 29859.94 = 49200.00). Acme sample ₹41,400 approval snapshot unchanged and still a separate dataset. New hand-checked cases: POS intra/inter/unknown, RCM clean ₹1,800 eligible vs mismatch ₹0, blocked ₹1,800 excluded both classified and unclassified, line aggregation ₹1,800, duplicate-portal ₹0.

## 6. Monthly and QRMP E2E test results
Monthly lifecycle unchanged-green (transitions/workflow suites). QRMP E2E rewritten as a true quarter: M1/M2 jobs assert `pmt06_payment` obligation + PMT-06 due date and reject monthly portal upload (409); M3 job ingests quarter books + `gstr2bq` portal, asserts GSTR-1 13th / GSTR-3B 22nd (Maharashtra Category X) hand-derived dates, then exception→webhook→evidence→approve→stale-invalidate→re-approve→acknowledge→close. Periods are derived from the run date's last completed quarter (calendar-robust).

## 7. Security and evidence tests
Enroll-only DELETE 403, must-change DELETE 403 `PASSWORD_CHANGE_REQUIRED`, MFA-disable without step-up 403 then TOTP step-up 200 + session revocation (me→401), staff CA-owned resolve 403 (R3, retained), evidence tamper/binding/unverified cases (R3, retained), security-events firm scoping, cross-tenant suites retained. All green in the full run.

## 8. Encryption and backup results
Encrypted backup round-trip (marker-free ciphertext, wrong-key rejection with no output, restore + chain verify) and interrupted-backup temp cleanup are implemented; production plaintext refusal now triggers regardless of activation method (env or flag). **Actual host attestation (LUKS/EBS-KMS volume under the configured `GST_DB_PATH`) could not be performed in this dev environment and remains the pre-customer-data gate.**

## 9. Audit-verifier tests
Standalone CLI + server verifier agree: valid chain passes; altered detail fails; empty `entry_hash` fails; middle deletion fails (prev-link); tail truncation vs checkpoint fails (prefix count); wrong `checkpoint_hash` fails; historical checkpoint still verifies after later events (exact-prefix recompute); encrypted-backup restore verifies.

## 10. Communication reliability results
Fake-provider tests now cover: consent gate, signed delivery with stable `Idempotency-Key`, atomic claim under concurrent workers (single dispatch per comm), dead-letter after 3 attempts **with job escalation out of awaiting_client**, no-provider queue honesty, HMAC webhook with required verified sender (missing → 422, wrong sender → 422), duplicate events, attachment hash mismatch. Real WhatsApp/email delivery remains **unverified** (no authorised credentials/consent artefacts available here).

## 11. CI runs and branch protection evidence
CI (3.10/3.11/3.12 matrix + ruff + pip-audit + docs check) triggered on push; run IDs/conclusions are recorded in the delivery message (not fabricated here). `main` protection updated to require matrix contexts `test (3.10)`, `test (3.11)`, `test (3.12)` + 1 review.

## 12. Remaining defects and explicit external gates
1. **Live encryption attestation** on the target host (DB/WAL/evidence/backups under encrypted volume; keys external) — fail-closed until done.
2. **Real provider delivery** (WhatsApp/email credentials + customer consent) — adapters tested only against a fake.
3. **Genuine portal exports** (GSTR-2B/2BQ/IMS/amendments/import/ISD) from authorised CA datasets — synthetic fixtures are not compatibility proof.
4. **Phase 7** (5 partners, 50 workflows, 2 cycles, paid pilot, renewal intent) — not run; synthetic harness explicitly not evidence.
5. QRMP state table must be re-verified against current portal notifications at deployment (versioned in code, `GST-RULES-2026.1`).
6. Audit storage remains tamper-evident, not WORM; distributed throttling/HA remain deployment concerns.

## 13. Updated master checklist
| Milestone | Status |
|---|---|
| Baseline preserved (R3 SHA, branch r4) | Complete |
| §1 Security (MFA gate universal, permissions, leaks, metrics scope) | Complete |
| §2 GST correctness (cross-period, POS, RCM, import/ISD verified, blocked) | Complete (synthetic) |
| §3 QRMP operations (M1/M2/M3, 2BQ, IST calendar, extensions) | Complete |
| §4 Provenance (period quarantine, Excel hardening) | Complete / genuine exports = external gate |
| §5 Encryption (configurable DB, encrypted-default backups, checker) | Code complete; **host attestation pending** |
| §6 Audit integrity (strict + prefix checkpoints) | Complete |
| §7 Comms reliability (claims, idempotency, identity) | Complete (fake provider); real provider = external gate |
| §8 Retention/deletion/legal hold | Complete |
| §9 Metrics + AI grounding | Complete |
| §10 CI matrix/scans/protection | Complete |
| §11 Phase 7 real-world validation | **Pending authorised CA data** |
| TDS/ITR expansion | Blocked until Phase 7 |
