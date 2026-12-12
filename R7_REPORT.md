# R7 Report — Corrective hardening: eligibility identity, substantive RCM evidence, parser/config correctness

## 1. Exact base and final SHAs
- Base: `da0665432cb88cdfa7849c6e8c5f43fc92df1c91` (verified `main` HEAD via `ls-remote` before branching — main had not advanced beyond R5; clean tree; branch `r7` created from that SHA).
- Final: HEAD of `r7` at delivery; `main` fast-forwarded to the same SHA after CI green (ancestry R1→R6 preserved; no force-push, no history rewrite).
- Baseline at branch point: R5 CI green (runs 48980235583/48980239545 on `da06654`, 102 tests). R6 final count 112 (CI log “Ran 112 tests”).

## 2. Branch ancestry and main/R7 parity
`76d182a` (R6) → R7 implementation commits → final SHA on both `r7` and `main` (verified by `ls-remote` after push; see delivery message for run IDs).

## 3. R6 audit defect closure (AUDIT_R5 F-01…F-13 + R6 auditor items)
| Item | Status | Evidence |
|---|---|---|
| WS1A norm-collision identity | **Closed** | Resolved blockers are exact `(type, GSTIN, raw_invoice_exact, doc_type)` tuples; collision eligibility no longer derives from exception slicing. CA resolve requires `resolved_raw_invoice` validated against the actual collision group in that job. Tests: both input orders, different-role collision rows, resolve-one-raw → only that row claim-ready (₹1,800), sibling remains blocked; duplicate/totals asserted |
| WS1B RCM evidence | **Closed** | Purpose-bound `RCM_TAX_PAYMENT` evidence: metadata (tax period == job period, payment date, challan/CIN ref, amount == invoice tax ±₹1, tax-head split sums to amount) validated at upload; CA-only substantive verification (separate from integrity) + four-eyes; engine requires `rcm_verified_keys` (purpose + integrity + substantive). Generic/flag/reference-only evidence → conditional ₹0. Tests: fake/malformed, wrong invoice/period/amount, generic evidence, non-CA verify (403), same-user verify (403), valid CA-reviewed record → ₹1,800 |
| WS1C common blockers | **Closed** | Explicit `blk()` at every gate site (validation incl. POS/recipient/arithmetic, duplicates/cross-period, portal invalid/ambiguous, mismatches, per-head, blocked, category/IMS, RCM, import/ISD, incomplete references) feeding the one decision; severity ≠ filing-blocker ≠ claim-blocker kept separate in code/tests |
| WS1D five layers | **Closed** | reported → potential → evidence-verified → claim-ready → CA-approved asserted with hand values (golden ₹79,059.94 / ₹77,259.94 / ₹29,859.94 / ₹29,859.94 / snapshot-bound; import verified-but-blocked ₹1,800 verified, ₹0 claim-ready) |
| WS2 XLSX coordinates | **Closed** | Coordinate-mapped parsing (`r="C5"`), sparse-row correctness, duplicate-ref/bad-shared-index/formula-without-cache quarantine; adapter + public-API tests |
| WS3 CSV unification | **Closed** | Real API path uses `gst_import.CsvAdapter` (alias canonicalisation, duplicate-header quarantine, parser-version provenance asserted in stored rows via API tests) |
| WS4 JSON resilience | **Closed** | Wrapper lists/dicts recursively traversed (mixed direct+nested, wrapper-only, multi-section, CN/DN, imports); over-depth invoice-like content quarantines instead of silent skip; conflicting duplicate sections quarantine, identical deduped; unknown material fields quarantined, others preserved in provenance. Genuine formats remain external |
| WS5 import provenance/rollback | **Closed** | Original bytes retained under `imports/<firm>/` (hash == `content_hash`), staged + commit-time promotion with compensating cleanup on every failure path (DB trigger injection test: 500 JSON, zero new files, zero partial rows), quarantine records retain bytes+reason+parser version, orphan sweep reconciles leftovers |
| WS6 AI citations | **Closed** | Worker-level exact registry/extractor resolution only (prefix acceptance removed); server resolves `evidence-doc:` against verified, firm/job-bound docs with **current file-hash re-check** (tamper-after-verification rejected), `evidence:`/`exception:` against real rows of the job, legal sources effective by the explained tax period. Fabricated/unknown/wrong-job/cross-firm/deleted/unverified/tampered/stale/future tests |
| WS7 pilot timing | **Closed** | Aggregates from explicit timing events (`measured_staff_active_seconds`, `measured_ca_review_seconds`, `client_wait_seconds`); audit-gap renamed proxy and never aggregated as measured; microsecond timestamps, unmatched starts counted not paired; `estimated_time_saved: null`; committed report regenerated and CI freshness-checked (volatile durations stripped) |
| WS8 deployment config | **Closed in code** | Single shared `app_config.resolve_all_paths` used by server/backup/checker; checker always verifies the complete resolved set (DB/WAL/SHM/data/evidence/imports/temp/backups/key separation) and fails closed on missing key/root; symlink-escape tests retained. Host attestation remains external |
| WS9 resource leaks | **Closed** | Context-managed reads in server evidence/static paths, backup, ZIP extraction-then-close, `server_close()` in all test suites + pilot harness; verified with `-W error::ResourceWarning` on the R7 suites locally |
| F-12/F-13 (CI/docs) | **Closed** | `gst_import.py` in compileall+Ruff; `r6`/`r7` push triggers present; R5_REPORT errata (78/87/102) recorded |

## 4. Test counts
Local group runs during R7 all green; authoritative count from CI log (see delivery message): **112+ tests** across Python 3.10/3.11/3.12 (grep count of `def test_` at delivery in report history; CI “Ran N” is the binding number). New R7-named regressions: `test_r6_eligibility.py` (collision both-orders, RCM verified-evidence API), `test_r7_rollback.py` (DB-failure rollback), `test_r6_import.py` additions (sparse XLSX, JSON conflicts), `test_ai_citations.py` additions (fabricated/stale/future extractor+registry, redaction), `test_backup_r5.py` (concurrent/unique snapshot behaviour via unique temp+dest names), pilot timing aggregate assertions.

## 5. Changed files
`gst_engine.py`, `gst_import.py`, `server.py`, `ai_worker.py`, `backup.py`, `encryption_check.py`, `app_config.py` (new), `pilot_harness.py`, `pilot/synthetic_report.json` (regenerated), `README.md` (R6), `R5_REPORT.md` (errata), `AUDIT_R5.md` (R6), `R7_REPORT.md` (new), `.github/workflows/ci.yml`, `.gitattributes` (R6), `sample_data/GOLDEN_SHA256.txt` (LF-normalised, R6), tests listed in §4 plus updates across engine/import/evidence/comms/pilot suites.

## 6. CI runs and branch protection evidence
See delivery message for exact run IDs/conclusions at final SHA (both `r7` and `main` runs required green; protection requires the three matrix `test` contexts + 1 review). A docs-only follow-up commit may add a second green pair — delivery message records the binding final-SHA runs.

## 7. Remaining defects and explicit external gates
1. **Live host encryption attestation** — fail-closed gate implemented; do not accept real client data until attested on target hardware.
2. **Real WhatsApp/email delivery** — fake-provider tested only; no credentials exist here.
3. **Genuine authorised portal exports** — adapter boundary + synthetic fixtures done; compatibility unproven.
4. **Phase 7** (5 partners, 50 workflows, 2 cycles, paid pilot) — not run; synthetic ≠ commercial evidence. TDS/ITR blocked until it passes.
5. QRMP state table must be re-verified against current notifications at deployment (`GST-RULES-2026.1`).
6. Audit storage tamper-evident, not WORM; single-node SQLite (no HA).

## 8. Residual architecture limitations
Single-node SQLite with WAL; in-process scheduler/AI enrichment (post-commit, not a durable queue across process death beyond DB state + orphan sweep); XLSX reader covers shared-string/inline cells on the first worksheet only; template AI is the default provider (external model quality unvalidated); evidence retention periods are config defaults pending firm legal advice.
