# R10 Report — Evidence validity at approval/filing, purpose-specific gates, parser/config correctness

## 1. Exact base and final SHAs
- Base: `09aa8f85da8cfba87acc5422f3dd6ab638a8d1b5` (verified `main` HEAD via `ls-remote` before branching — main had not advanced beyond R9; clean tree; branch `r10` from that SHA).
- Final: HEAD of `r10` at delivery; `main` fast-forwarded after CI green (R1–R9 ancestry preserved, no force-push/rewrite).

## 2. R9 finding closure (defect-by-defect)
| # | Finding | Closure |
|---|---|---|
| WS1 | Filing rejection left stale summary/results | **Closed** — record-filing now re-runs reconciliation inside the same transaction before committing the rejection: evidence-backed resolutions reopen, eligibility is recalculated (tampered/deleted RCM evidence → claim-ready ₹0 with `RCM_ITC_CONDITIONAL` blocker visible in GET), approval invalidated, audits for evidence failure + invalidation + reconciliation outcome. Tests: tamper→409+₹0, delete→409+₹0, fresh valid workflow passes end-to-end |
| WS2 | Import/ISD documents only magic-prefix checked; RCM PDF validator weak | **Closed** — one structural validator for every purpose-specific document: PDF (header/EOF/startxref/balanced obj-endobj/trailer), PNG (chunk walk + CRC + IHDR/IEND), JPEG (segment walk + SOS + EOI). Prefix-only/truncated/malformed payloads rejected at upload for RCM, IMPORT_BOE, IMPORT_IGST_PAYMENT and ISD_DISTRIBUTION alike; valid synthetic PDF/PNG/JPEG fixtures pass; CA substantive review cannot rescue an invalid file (structural gate precedes it); invalid evidence contributes ₹0 to verified/claim-ready layers |
| WS2 | Purpose-specific Import/ISD gates | **Closed** — generic evidence can no longer unlock Import/ISD (`_legacy_vk` fallback deleted from the engine; only purpose sets count). Import requires **both** BoE and IGST-payment documents (staged tests assert ₹0 after BoE-only and after IGST-only, ₹18,000 only with both); ISD requires its distribution document (generic → ₹0, wrong-purpose → ₹0, correct → ₹1,800, tamper → ₹0). RCM evidence cannot unlock Import/ISD and vice versa (distinct purpose sets) |
| WS3 | Import IGST metadata incomplete; no strict CIN/date; ISD untested E2E | **Closed** — IGST payment metadata: parseable payment_date, strict CIN/CPIN-shaped challan_ref (14–18 digit CIN or CPIN+14–16 digits), amount == invoice IGST, IGST-only split, consistency with the invoice's recorded IGST reference; BoE number must match the invoice's BoE (invoice without BoE cannot bind); ISD document_ref must match the invoice reference. RCM metadata keeps per-head/date/period checks with the same strict reference format. Wrong invoice/period/date/reference/amount/head all ₹0/422 in tests |
| WS4 | Generic legacy fallback in engine | **Closed** — deleted; direct engine regression proves generic `verified_evidence_keys` unlocks neither Import nor ISD |
| WS5 | Keyword-only schema drift | **Closed** — explicit known-field mapping + harmless allowlist (`classify_unknowns`): every non-allowlisted unknown field quarantines across CSV/JSON/XLSX (incl. wrapper-level JSON scalars); harmless metadata preserved in provenance. Tests cover reversal/liability/payment/eligibility/credit/exemption/classification-style unknowns per format |
| WS6 | Crash recovery not proven across restart | **Closed** — fresh-connection recovery test (commit → close → new connection → sweep promotes hash-valid staged file to exact destination, hash matches), mismatched staged file marked `original_unavailable`, `os.replace` failure injection → marked + audited, repeated sweeps idempotent, unreferenced staged/final files removed |
| WS7 | Pilot proxy ambiguity + stale report | **Closed** — proxy-derived `reviewer_minutes`/`totals.minutes` fields removed; aggregates use explicit timing events only; report regenerated; CI freshness uses an explicit volatile-key whitelist (basis labels compared exactly) |
| WS8 | Backup destination mismatch; snapshot temp location | **Closed** — backup `--out` defaults via shared `app_config.resolve_backup_dir` (`GST_BACKUP_DIR`), snapshots route through configured temp dir (`GST_TEMP_DIR`) matching the checker's attested paths; env-based CLI tests prove resolver/checker agreement |
| WS9 | ResourceWarnings in suite | **Closed** — context-managed reads in production paths (evidence/static/backup/ZIP), `server_close()` across suites; CI now runs the full suite with `PYTHONWARNINGS=error::ResourceWarning` |
| Collision isolation (§4) | Wrong-GSTIN and wrong-doc-type not isolated | **Closed** — separate API cases: wrong GSTIN (correct doc type), correct GSTIN + wrong doc type, raw outside group — all rejected `RAW_INVOICE_NOT_IN_COLLISION_GROUP`; correct candidate passes with row-level (not count-only) ₹1,800/₹0 assertions preserved |
| §10 | Report evidence defects | **Closed** — `R7_ERRATA.md` superseding correction (R7 final `275cf1bb…`, runs 48986336473/48986339957, 113 tests/version); `R8_REPORT.md` errata banner (R9) stands; this report records exact base/final SHAs, run IDs (delivery message), changed files, failed intermediate CI attempts (R8: runs 48990290143/48990295116 golden-CRLF then freshness-whitelist; R9: citation-contract + freshness-whitelist failures at 64225b9/dc866d1, fixed in follow-up commits) |

## 3. P0 matrix
WS1 filing-refresh **PASS** · WS2 document structure **PASS** · WS3 Import/ISD metadata **PASS** · WS4 generic fallback removal **PASS**.

## 4. GST calculations independently checked
Golden layers unchanged (reported ₹79,059.94 · potential ₹77,259.94 · evidence-verified ₹29,859.94 · claim-ready ₹29,859.94 · at-risk ₹49,200.00). New hand cases: Import staged (generic ₹0 → BoE-only ₹0 → IGST-only ₹0 → both ₹18,000 claim-ready; tamper → ₹0), ISD (generic ₹0 → distribution doc ₹1,800 → tamper ₹0), RCM (integrity-only ₹0 → CA-substantive ₹1,800 → tamper-after-approval filing 409 + summary ₹0).

## 5. Monthly and QRMP E2E results
Retained green (monthly lifecycle, QRMP quarter). New R10 flows: filing-time tamper/delete refresh (summary ₹0 after rejection), staged Import/ISD purpose progression with intermediate assertions at every stage.

## 6. Security and evidence tests
Purpose-binding (wrong invoice/period/purpose), signature+structure rejection (prefix-only PDF, truncated PNG, bad-CRC PNG, malformed JPEG), metadata rejections (date/reference/amount/per-head), four-eyes + CA-substantive separation, tamper/delete reopening at rerun/approval/filing, cross-tenant suites retained.

## 7. Encryption and backup results
Shared resolver across server/backup/checker (`GST_DB_PATH`, `GST_DATA_DIR`, `GST_BACKUP_DIR`, `GST_TEMP_DIR`); atomic backup/manifest publication with guaranteed temp cleanup on write/replace failures (injected); manifest-less published backups removed on manifest failure; restore + integrity + chain verification retained. **Live-volume attestation remains external** (fail-closed gate).

## 8. Audit-verifier tests
Retained strict suite (alter/delete/empty/truncate/reorder/wrong-hash/prefix/restore) green.

## 9. Communication reliability results
Unchanged from R4 (atomic claim, idempotency, verified sender, dead-letter escalation) — fake-provider tested only; real delivery remains external.

## 10. CI runs and branch protection evidence
See delivery message for exact run IDs at final SHA (r10 + main, Python 3.10/3.11/3.12 + Ruff incl. `gst_import.py` + pip-audit + golden SHA + migration + docs + pilot freshness + `-W error::ResourceWarning` full-suite step). Protection retained (matrix contexts + 1 review), re-verified at push.

## 11. Changed files (R9→R10 delta)
`gst_engine.py`, `gst_import.py`, `server.py`, `backup.py`, `app_config.py`, `encryption_check.py`, `ai_worker.py`, `pilot_harness.py`, `pilot/synthetic_report.json`, `.github/workflows/ci.yml`, `R7_ERRATA.md`, `R8_REPORT.md` (errata), `R9_REPORT.md` (errata banner, R9), `R10_REPORT.md`, tests: `test_r10.py` (new), `test_r8_evidence.py`, `test_r9_import.py`, `test_r9_evidence.py`, `test_r7_rollback.py`, `test_backup_r5.py`, `test_eligibility_server.py`, `test_engine_r3.py`, `test_ai_citations.py`, `test_pilot_harness.py`, `test_audit_r4.py`, `test_encryption_audit.py`, `test_xss.py`.

## 12. Remaining defects and explicit external gates
1. Live-host encryption attestation — fail-closed until attested on target hardware.
2. Real WhatsApp/email delivery — fake-provider tested only.
3. Genuine authorised portal exports — adapter boundary done, compatibility unproven.
4. Phase 7 (5 partners, 50 workflows, 2 cycles, paid pilot) — not run; synthetic ≠ commercial evidence. TDS/ITR blocked until it passes.
5. QRMP state table re-verification at deployment (`GST-RULES-2026.1`).
6. Audit tamper-evident, not WORM; single-node SQLite (no HA); XLSX first-worksheet subset.

## 13. Updated master checklist
| Milestone | Status |
|---|---|
| Baseline preserved (exact R9 SHA, branch r10) | Complete |
| WS1 filing refresh + evidence-at-use | Complete |
| WS2 structural document validation (all purposes) | Complete |
| WS3 Import/ISD metadata completeness | Complete |
| WS4 generic fallback removal | Complete |
| WS5 schema-drift allowlist policy | Complete |
| WS6 crash recovery across fresh connection | Complete |
| WS7 pilot timing aggregates + freshness CI | Complete (synthetic) |
| WS8 shared path configuration | Complete in code; attestation external |
| WS9 resource-warning-free suite in CI | Complete |
| §10 report corrections (R7 errata, R8 banner, run IDs) | Complete |
| Phase 7 real-world validation | **Pending authorised CA data** |
| TDS/ITR expansion | Blocked until Phase 7 |
