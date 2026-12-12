# R8 Report — Evidence integrity at financial-use time, substantive RCM review, parser/config correctness

> **Errata (appended in R9, history below unrewritten):** §1 base SHA should read R7 final `275cf1bb54fb55b6531b9ffeabb24b3481a62aeb` (not R6 `76d182a…`); R8 final SHA was `23423c6f96a17ed8ae56262a40f0d3c7ccec9ae7` with CI runs r8 `48990883130` / main `48990886802` (123 tests × 3.10/3.11/3.12, Ruff + pip-audit passed). §11 changed-files list included R7-inherited files; crash-recovery coverage described there was not demonstrated by R8-added tests (proven in R9). See `R9_REPORT.md` §2 and `R7_ERRATA.md`.

## 1. Exact base and final SHAs
- Base: `76d182a68d82e75cc8e52893c0e381bc60245f1d` (verified `main` HEAD via `ls-remote` before branching — main had not advanced beyond R6; clean tree; branch `r8` from that SHA).
- Final: HEAD of `r8` at delivery; `main` fast-forwarded after CI green (R1–R7 ancestry preserved, no force-push/rewrite).
- Baseline at branch point: R6 CI green (runs 48983750915/48983754653 on `76d182a`, 112 tests in CI log after R7 additions were already present locally — final R8 count is the CI “Ran N” figure at the final SHA).

## 2. R7 finding closure (defect-by-defect)
| # | Finding | Closure |
|---|---|---|
| WS1A | Collision resolution by normalised key authorised every raw sibling | **Closed** — resolved blockers are exact `(type, GSTIN, raw_invoice_exact, doc_type)` identities; engine sample selection + processing order are deterministic (raw-invoice tiebreak); API resolve requires `resolved_raw_invoice` validated against the exact GSTIN+doc-type collision group. Tests: both upload orders, different amounts, resolve SI-1 → only SI-1 claim-ready ₹1,800, SI1 remains collision+duplicate blocked, totals asserted |
| WS1B | RCM accepted typed reference as proof | **Closed** — purpose-bound `RCM_TAX_PAYMENT` evidence: signature-checked file, validated metadata (parseable payment_date, challan/CIN format, per-head split == invoice heads ±₹1, period == job period, invoice exists in job), integrity verify (any authorised non-uploader), then separate **CA-only substantive review** with recorded attestation (uploader≠reviewer). Engine requires `rcm_verified_keys` (purpose+integrity+substantive). Generic evidence never satisfies RCM. No government-authenticity claim is made — the CA attestation scope is recorded verbatim |
| WS1C | Common blockers not uniformly feeding gate | **Closed** — explicit per-row `blk()` at every gate site (validation, duplicates/cross-period, portal invalid/ambiguous, mismatches, per-head, blocked, category/IMS, RCM, import/ISD, incomplete references, norm collisions); severity vs filing-blocker vs claim-blocker kept distinct |
| WS1D | Five layers | **Closed** — reported/potential/evidence-verified/claim-ready/CA-approved asserted with hand values incl. verified-but-blocked import (verified ₹1,800, claim-ready ₹0) |
| WS2 | XLSX positional mapping | **Closed (R6, verified)** — coordinate-based parser retained; sparse/duplicate-ref/bad-shared-index/formula fixtures via adapter + API |
| WS3 | CSV bypassing adapter | **Closed (R6)** — real API path delegates to `CsvAdapter`; alias + duplicate-header tests through the API |
| WS4 | JSON wrapper omission + drift policy gaps | **Closed** — recursive wrapper traversal (mixed/wrapper-only/multi-section), over-depth/budget-exhausted content quarantined (tri-state budget, fresh per parse), wrapper scalar unknowns collected, one shared `MATERIAL_TOKENS` classifier across CSV/JSON/XLSX, CSV extra cells quarantined; atomicity via API |
| WS5 | Import bytes before commit | **Closed** — staged private files promoted only after DB commit (`_promote_staged_safe`), compensating cleanup on every rollback/failure path, crash recovery promotes hash-valid staged files whose document committed, marks irrecoverable originals `original_unavailable` (never reported retained), orphan sweep in scheduler. DB-trigger failure injection proves no partial rows/no orphans |
| WS6 | Prefix-only AI citations | **Closed** — worker accepts only exact registry/extractor IDs; server resolves `evidence-doc:` against verified firm/job docs **with current file-hash re-check** (tamper-after-verification rejected), `evidence:`/`exception:` against real rows, legal sources effective by the explained tax period |
| WS7 | Pilot proxy ambiguity + stale report | **Closed** — proxy fields removed/renamed (`audit_gap_proxy_minutes` only), aggregates from explicit timing events, report regenerated, CI freshness whitelist compared (basis labels compared, durations stripped by exact key set) |
| WS8 | Divergent path defaults | **Closed** — one shared `app_config.resolve_all_paths` for server/backup/checker; backup output honours `GST_BACKUP_DIR`, snapshots route through configured temp dir with unique names; checker verifies the complete resolved set (omission cannot shrink it) |
| WS9 | Resource leaks | **Closed** — context-managed reads (server evidence/static, backup), ZIP closed on all paths, `server_close()` in every suite + pilot harness; verified locally with `-W error::ResourceWarning` on R7/R8 suites |

## 3. P0 matrix
WS1 (collision identity, RCM substantive evidence, common blockers, five layers) **PASS** · WS2 XLSX **PASS** · WS3 CSV **PASS** · WS4 JSON/drift **PASS-as-boundary** (genuine formats external) · WS5 staged durability **PASS** · WS6 citations **PASS** · WS7 timing **PASS** · WS8 config unification **PASS-in-code** (host attestation external) · WS9 leaks **PASS**.

## 4. GST calculations independently checked
Golden layers unchanged and re-asserted: reported ₹79,059.94 · potential ₹77,259.94 · evidence-verified ₹29,859.94 · claim-ready ₹29,859.94 · at-risk ₹49,200.00. Collision hand totals: two colliding raws (₹1,800 / ₹3,600 taxes) → claim-ready ₹0 unresolved, ₹1,800 after exact-raw SI-1 resolution, sibling ₹0. RCM hand cases: unverified ₹0 → substantively reviewed ₹1,800. No golden arithmetic changed without rule basis.

## 5. Monthly and QRMP E2E results
Monthly + QRMP-quarter E2E retained green (R6 suites re-run in R8 groups). RCM E2E added: signature/period/date/challan/per-head rejections, integrity-only stage still ₹0, CA substantive stage → ₹1,800, tamper/delete-after-approval → reopened/₹0 (resolver rehash at rerun).

## 6. Security and evidence tests
Four-eyes (incl. RCM substantive ≠ uploader, CA-only), same-user rejection, cross-firm/wrong-job/deleted/unverified/tampered citation rejection, evidence tamper→reopen with audit (`evidence_backed_resolution_reopened`), collision exact-group rejection (wrong GSTIN/doc-type candidates), legal-hold deletion (retained). Interpretive (non-evidence) resolutions such as collision interpretation remain distinct from evidence-backed ones and are not reopened by evidence state.

## 7. Encryption and backup results
Single resolver across runtime/backup/checker (`GST_DB_PATH`, `GST_DATA_DIR`, `GST_BACKUP_DIR`, `GST_TEMP_DIR` honoured without CLI overrides — CLI tests prove identical resolved locations); concurrent backups use unique temp + destination names; restore + integrity + audit-chain verification retained. **Live-volume attestation remains the external gate** (fail-closed until attested).

## 8. Audit-verifier tests
Retained R4/R6 strictness suites (alter/delete/empty/truncate/reorder/wrong-hash/prefix/restore) green; no verifier regressions in R8.

## 9. Communication reliability results
Unchanged from R4/R6 (atomic claim, idempotency, verified sender, dead-letter escalation) — fake-provider tested only; real delivery remains external.

## 10. CI runs and branch protection evidence
See delivery message for exact run IDs/conclusions at final SHA (r8 + main, Python 3.10/3.11/3.12 matrix + Ruff + pip-audit + golden SHA + migration + docs + pilot freshness). Protection: pre-existing `main` protection (matrix contexts + 1 review) retained/re-verified at push.

## 11. Changed files
`gst_engine.py`, `gst_import.py`, `server.py`, `ai_worker.py`, `backup.py`, `encryption_check.py`, `app_config.py` (new), `pilot_harness.py`, `pilot/synthetic_report.json` (regenerated), `.github/workflows/ci.yml`, `R5_REPORT.md` (errata), `AUDIT_R5.md` (R6), `R7_ERRATA.md` (new), `R8_REPORT.md` (new), tests: `test_r8_import.py`, `test_r8_evidence.py`, `test_r7_rollback.py`, `test_backup_r5.py` (R7) + updates across engine/import/evidence/comms/pilot suites.

## 12. Remaining defects and explicit external gates
1. Live-host encryption attestation — fail-closed until attested on target hardware.
2. Real WhatsApp/email delivery — fake-provider tested only.
3. Genuine authorised portal exports (2B/2BQ/IMS/amendments/import/ISD) — adapter boundary done, compatibility unproven.
4. Phase 7 (5 partners, 50 workflows, 2 cycles, paid pilot) — not run; synthetic ≠ commercial evidence. TDS/ITR blocked until it passes.
5. QRMP state table re-verification against current notifications at deployment (`GST-RULES-2026.1`).
6. Audit storage tamper-evident, not WORM; single-node SQLite (no HA); XLSX first-worksheet/shared-string subset only.

## 13. Updated master checklist
| Milestone | Status |
|---|---|
| Baseline preserved (exact R6 SHA, branch r8) | Complete |
| WS1 eligibility identity (collision/RCM/common blockers/layers) | Complete |
| WS2 XLSX coordinates | Complete |
| WS3 CSV adapter on API path | Complete |
| WS4 JSON recursion + unified drift policy | Complete (genuine formats external) |
| WS5 staged promotion + crash recovery | Complete |
| WS6 citation DB resolution | Complete |
| WS7 timing aggregates + report freshness | Complete (synthetic) |
| WS8 shared path configuration | Complete in code; attestation external |
| WS9 resource-leak cleanup | Complete |
| CI matrix/scans/golden/migration/docs/freshness | Complete |
| Phase 7 real-world validation | **Pending authorised CA data** |
| TDS/ITR expansion | Blocked until Phase 7 |
