# R3 Report — Deep audit corrections, production safety, genuine AI employee

## 1. Exact base and final SHAs
- Base: `3848c276181caf3781f6771653f046f9e7438420` (R2 HEAD, verified before branching; `r3` created from it, history untouched)
- Final: HEAD of `r3` at delivery (`git log -1`); `main` fast-forwarded to the same commit after CI (default branch synchronised with accepted release, R1/R2 commits remain ancestors)

## 2. Defect-by-defect audit (R3 §1–18)
| § | Item | Status | Evidence |
|---|---|---|---|
| 1 | Demo credentials / bootstrap | **PASS** | `seed_demo` raises without `demo_mode=True`; migration restoring demo passwords removed (null-hash users stay locked); `--demo-mode` explicit; secure env bootstrap (`bootstrap_ca`, ≥12-char password, `must_change_password=1`); production gate rejects demo mode/accounts. Tests: `test_demo_gating` |
| 2 | Encryption fail-closed | **PARTIAL** | Encrypted backups required in production (`GST_ENV=production` refuses plaintext backup); `production_gate_errors` requires attestation+TLS+secure cookies; `encryption_check.py` resolves symlinks (`realpath`) and rejects key-beside-data/plaintext backups. Live DB/WAL volume encryption remains a host attestation — gate implemented, **not attested in this environment** |
| 3 | Permission matrix | **PASS** | `PERMISSION_MATRIX` + `check_permission`: CA-owned exceptions verify/resolve CA-only (403 tested), approve/record CA-only |
| 4 | Real evidence verification | **PASS** | Bytes stored under `DATA_DIR/evidence/<firm>/`, SHA-256 computed server-side, bound firm/client/job/exception, versions, uploader/verifier recorded, integrity re-checked at verify AND retrieval, retention dated; resolve requires verified doc for blockers. Tests: `test_evidence` (incl. tamper detection) |
| 5 | Production auth | **PASS (delivery caveat)** | Forced CA MFA (enroll-only sessions), recovery codes (hashed, single-use), IP+account persistent throttling, idle sessions persisted+committed, Secure-by-default cookies, 8MB body limit enforced pre-read, reset via queued email outbox, security-events endpoint. Caveat: reset *email delivery* depends on configured provider (queued honestly otherwise); no SMS |
| 6 | IMS/category unknown | **PASS** | Missing status/category = `unknown` (conditional, never eligible) unless explicit `*_applicable=N`; provenance (ims/category) stamped on every matched result's evidence. Tests: `test_engine_r3` |
| 7 | Validate both datasets | **PASS** | Portal rows validated independently (`PORTAL_*` exceptions, malformed rows excluded from eligibility); per-head CGST/SGST/IGST/cess compared per matched pair (`PER_HEAD_MISMATCH` even when totals agree) |
| 8 | Invoice matching | **PASS** | Duplicate portal records → ambiguous, never first-match (order-independence tested); deterministic sorted processing; line-level aggregation; normalisation-collision warnings; claimed-vs-book cross-period split; complete original references (number+date) required for amendments/notes |
| 9 | Eligibility | **PASS** | Five layers retained; layer 4 relabelled `preliminary_rule_based_potential_NOT_legal_entitlement`; RCM needs payment **reference**, imports need BoE+IGST ref, ISD needs document ref, §17(5) blocked credits excluded — all with invoice-level evidence |
| 10 | Filing calendar | **PASS (web-verified rules)** | QRMP: GSTR-1 **13th**, GSTR-3B **22nd Category X / 24th Category Y by state** (state table in `gst_engine.QRMP_3B_CATEGORY_X`, verified against current published guidance), PMT-06 25th, IFF 13th; monthly 11th/20th. Old universal-25th expectations corrected in tests (not preserved) |
| 11 | Recurring automation | **PASS** | `current_period()` (no hardcoded Nov-2026), validated periods (future rejected), idempotent `ensure_period_jobs` at startup + 5-min scheduler thread, startup recovery of interrupted reconciliations, age-based escalation surfaced per exception |
| 12 | GST import support | **PASS** | Portal JSON (nested sections flattened, generation/period provenance kept), stdlib XLSX reader, CSV retained; original hash + source + download date + statement version (=document version) preserved per document. Tests: `test_gst_import` |
| 13 | Communication execution | **PARTIAL** | States drafted→queued→provider_accepted→delivered/failed→dead_letter→response_received; delivery callbacks (HMAC, deduped); job enters `awaiting_client` only at queued-or-better (documented), contact-identity binding on inbound, attachment bytes stored with server hash. **Real provider delivery unverified** — adapters tested against a fake provider; no live WhatsApp/email credentials exist here |
| 14 | Audit integrity | **PASS** | Empty/invalid hashes now fail verification; checkpoint prefix verification (chain verified up to checkpoint `upto_id` and compared); checkpoints firm-scoped; automated daily checkpoint via scheduler; external retention enforced (local checkpoint refused by verifier CLI). Still tamper-evident, **not WORM** |
| 15 | Dashboard XSS | **PASS** | `app.js` contains zero `innerHTML`; all untrusted rendering via `textContent`/DOM; regression test stores `<script>` supplier names verbatim and asserts the renderer constraint |
| 16 | Operational metrics | **PASS** | Interventions counted from audit trail split automated/staff/CA (all human job actions, not just resolves); reviewer minutes **measured** from audit gaps (capped 30m/gap), legacy fixed counters no longer increment and are labelled estimated |
| 17 | Bounded AI worker | **PASS (architecture)** | `ai_worker.py`: provider abstraction (local template / HTTP OpenAI-compatible), fixed tool allowlist with **no** resolve/approve/file tools, schema validation + citations + confidence≥0.7 gate else human-review, deterministic fallback, `ai_decisions` audit rows for every call. AI enriches explanations/extraction drafts only; engine gates unchanged. Tests: `test_ai_worker` |
| 18 | CI/release protection | **PASS (CI) / PARTIAL (protection)** | `.github/workflows/ci.yml` runs full suite + compile + production-gate check on PRs/pushes; branch-protection attempt recorded in §11 below |

## 3. P0 PASS/FAIL matrix
§1 PASS · §2 PARTIAL (attestation pending on target host) · §3 PASS · §4 PASS · §5 PASS* (provider-dependent email delivery) · §6 PASS · §7 PASS · §8 PASS · §9 PASS · §10 PASS. **No P0 is claimed fully production-complete where an external attestation/credential is genuinely missing (§2 live-volume, §5 real email transport) — both gates are implemented fail-closed so the system refuses rather than silently degrades.**

## 4. Authentication and security results
57 R1/R2 tests preserved + R3 suites: forced CA MFA enrollment (enroll-only session cannot call normal APIs), recovery-code login + replay rejection, bootstrap must-change flow, persistent IP(30)+account(10) throttling in DB, reset outbox + single-use tokens, admin revocation + CA MFA reset, body-limit 413 pre-read, secure-cookie production rejection. Full suite: **78 tests OK** locally.

## 5. GST golden test results
Golden hand totals unchanged (books ₹79,059.94 / portal ₹57,460.00 / potential ₹29,859.94 on the golden dataset; ₹41,400 remains the separate Acme sample approval snapshot — datasets still never combined). New: duplicate-portal ambiguity, line aggregation (₹1,800 hand sum), claimed-vs-book cross-period, RCM-ref/import-BoE/ISD-ref gates, §17(5) exclusion — all hand-expected. Sample story gains `PER_HEAD_MISMATCH DL-103` (totals equal, heads differ) — harness ground truth updated accordingly, precision/recall remain 1.0 synthetic.

## 6. QRMP calendar verification
Verified against current published QRMP guidance (web-verified during R3): GSTR-1 quarterly 13th; GSTR-3B 22nd for Category X states (CG 22, MP 23, GJ 24, MH 27, KA 29, GA 30, KL 32, TN 33, TS 36, AP 37, DH/DNH 25/26, PY 34, AN 35, LD 31), 24th Category Y; PMT-06 25th monthly; IFF 13th. Stamped `calendar_rule_version=GST-RULES-2026.1` in every schedule; unknown state defaults to Category Y **and says so** (`state_category=unknown_default_Y`). Auditor should re-verify against portal notifications at deployment — the table is data, versioned, in one place.

## 7. Evidence integrity results
Upload stores bytes + server SHA-256; verify recomputes hash (tampered file → `EVIDENCE_INTEGRITY_FAILED`, tested); retrieval recomputes and returns `X-Evidence-Sha256`; wrong-exception binding rejected at resolve; unverified docs cannot resolve blockers (422 `EVIDENCE_UNVERIFIED`); CA-owned verification/resolution is CA-only (403 tested). Webhook attachments with `content_base64` are stored the same way (client-supplied SHA mismatch → 422).

## 8. Actual provider integration results
Implemented provider contracts (signed POST delivery, delivery callbacks, HMAC inbound) and tested end-to-end against a fake provider: queued→provider_accepted→delivered, failure→failed→dead_letter after 3, no-provider stays queued with `skipped_no_provider` (never marked sent). **Not tested against a real WhatsApp/email provider — no credentials available in this environment; do not read this as live-delivery evidence.**

## 9. AI worker architecture and test results
Allowlist (`explain_exception`, `extract_document`, `draft_client_request`, `propose_next_action`) — `approve`/`resolve`/`record_filing`/`submit_return` raise `PermissionError`. Citation-less or low-confidence model output is rejected/gated to human review with deterministic fallback. Reconciliation enriches open exceptions with AI explanations + `ai_decisions` rows (verified in DB). Default provider is the offline template provider (honest confidence, cites engine evidence + rule library); HTTP provider activates only with `GST_AI_API_URL`. Tests: unit (allowlist, gating, fallback) + integration (decisions recorded, endpoint structured output).

## 10. End-to-end lifecycle results
`test_e2e` (updated QRMP expectation 2027-01-22 Maharashtra Category X, GSTR-1 2027-01-13): creation→bad upload→recovery→exception→webhook (awaiting verification, resolved=0)→evidence-gated resolve→approve→stale invalidation→re-approve→acknowledgement→close. Pilot harness (synthetic): completion 3/3, extraction 7/7, precision/recall 1.0 synthetic, interventions now count **all** audited human actions (29.67/client-period synthetic), reviewer minutes measured-via-audit ≈0.0 for sub-second synthetic calls (labelled basis in report). **Synthetic only — Phase 7 not run.**

## 11. CI run and branch-protection evidence
CI workflow (`.github/workflows/ci.yml`: compileall + full suite + production-gate check, 35-min timeout) triggered on push. **Verified via GitHub API: run 48932476158 (r3) and 48932477188 (main) both `completed / success`** for the R3 implementation commit. Branch protection applied via API (HTTP 200): `main` requires the `test` status check (strict) and 1 approving PR review, force-pushes/deletions disabled. `main` was fast-forwarded to the R3 commit (`977bfba..8613e60`), preserving R1/R2 ancestry.

## 12. Changed-file inventory
`gst_engine.py`, `server.py`, `ai_worker.py` (new), `backup.py`, `audit_verify.py`, `encryption_check.py`, `pilot_harness.py`, `deploy/ENCRYPTION.md`, `requirements.txt`, `.github/workflows/ci.yml` (new), `.gitignore`, `README.md`, `R3_REPORT.md` (new), `static/app.js` (DOM-safe rewrite + evidence flow), `static/index.html` (evidence input, XLSX/JSON accept), `sample_data/gstr2b.csv`, `sample_data/golden_*.csv` (regenerated), `pilot/synthetic_report.json` (regenerated, labelled); tests: `test_engine_r3.py`, `test_evidence.py`, `test_ai_worker.py`, `test_gst_import.py`, `test_demo_gating.py`, `test_xss.py` (new), updates across `test_api/test_transitions/test_workflow/test_e2e/test_comms/test_auth_r2/test_pilot_harness/test_engine/test_golden/test_property_gst`.

## 13. Remaining limitations
1. Live-DB/WAL encryption = host attestation pending (fail-closed gate implemented; **do not accept real data until attested**).
2. Real WhatsApp/email provider delivery unverified (fake-provider tested only); reset emails queue honestly until a provider is configured.
3. GST portal semantics (IMS/2B category mapping, QRMP state table) are rule-encoded from published guidance and synthetic fixtures — genuine portal exports from CA partners still required.
4. Phase 7 (5 design partners, 50 client-periods, 2 cycles, paid pilot) **not run** — synthetic harness is not a substitute.
5. MFA backup codes exist; SMS/OTP channels, distributed throttling, and WORM audit storage remain deployment-level work.
6. AI layer defaults to the offline template provider; external model quality/cost/latency unvalidated (guardrails tested, intelligence not).
7. Suite runtime is long (~10 min) due to genuine TOTP window behaviour in concurrency tests.

## 14. Updated master completion checklist
| Milestone | Status |
|---|---|
| R1/R2 preserved, R3 branch from exact SHA | Complete |
| Demo-credential removal + secure bootstrap | Complete |
| Encryption: encrypted backups + fail-closed gate | Complete (backups) / **Attestation pending (live volume)** |
| Permission matrix + real evidence service | Complete |
| Production auth (MFA/reset/throttling/cookies) | Complete* (email transport provider-dependent) |
| GST engine: unknown-IMS, both-dataset validation, matching, eligibility evidence | Complete (synthetic) |
| QRMP calendar (state-wise, web-verified) | Complete |
| Recurring automation + GST JSON/Excel import | Complete |
| Communications execution states/callbacks | Complete (fake-provider) / **Real provider unverified** |
| Audit integrity (prefix checkpoints, firm-scoped) | Complete (not WORM) |
| Dashboard XSS elimination | Complete |
| Measured operational metrics | Complete |
| Bounded AI worker | Complete (local provider default) |
| CI on PRs | Complete (workflow) / Branch protection per §11 |
| Phase 7: 5 partners · 50 workflows · 2 cycles · paid pilot | **Pending — authorised CA data required** |
| TDS/ITR expansion | Blocked until Phase 7 passes |
