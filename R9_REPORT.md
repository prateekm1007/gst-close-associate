# R9 Report — Evidence validity at financial-use time, purpose-bound eligibility, parser/config correctness

## 1. Exact base and final SHAs
- Base: `275cf1bb54fb55b6531b9ffeabb24b3481a62aeb` (verified `main` HEAD via `ls-remote` before branching — main had not advanced beyond R7; clean tree; branch `r9` from that SHA).
- Final: HEAD of `r9` at delivery; `main` fast-forwarded after CI green (R1–R8 ancestry preserved).
- Baseline: R7 CI green at base (runs 48986336473/48986339957, 113 tests).

## 2. R8 finding closure (AUDIT_R5 F-01…F-13 + R8 auditor items)
| # | Finding | Closure |
|---|---|---|
| WS1A | Collision resolution by normalised key authorised siblings | **Closed** — resolved blockers are exact `(type, GSTIN, raw_invoice, doc_type)` identities; collision sample + processing order deterministic; API resolve requires `resolved_raw_invoice` validated against the exact GSTIN+doc-type group. API tests: both orders, different amounts, resolve SI-1 → only SI-1 claim-ready ₹1,800, SI1 blocked; wrong-GSTIN/wrong-doc-type/absent candidates rejected with `RAW_INVOICE_NOT_IN_COLLISION_GROUP` (not evidence errors) |
| WS1B/§3 | RCM string-reference eligibility; magic-only file check | **Closed** — RCM requires purpose `RCM_TAX_PAYMENT` + structurally valid PDF (header/EOF/object structure, ≥100 bytes; `.txt`/`.csv`/prefix-only payloads rejected) + strict CIN/CPIN-shaped reference + parseable payment date + per-head split == invoice heads ±₹1 + period/binding checks, then integrity verify, then **separate CA substantive review with recorded attestation** (four-eyes). Engine requires substantive-verified purpose keys. No authenticity claim beyond the CA's recorded review scope |
| WS1C/§2 | Evidence not rechecked at approval/filing; generic evidence unlocked Import/ISD | **Closed** — one central resolver (`_verified_evidence_sets`) rehashes at reconciliation; approval re-runs reconciliation inside its serialized transaction and revalidates (409 `EVIDENCE_INVALID_AT_APPROVAL`); filing revalidates and **invalidates the approval** (409 `EVIDENCE_INVALID_AT_FILING`); package hash binds current file hashes. Purpose-specific sets: Import needs **both** BoE and IGST-payment docs, ISD needs its distribution doc, RCM needs its payment doc — generic/ruled-out purposes never unlock. Evidence-backed resolutions **reopen with audit** when evidence dies; interpretive (collision) resolutions stay distinct |
| WS2 | XLSX positional mapping | **Closed (R6, verified)** — coordinate parser retained |
| WS3 | CSV bypassing adapter | **Closed (R6)** — real API path uses `CsvAdapter` with alias canonicalisation + duplicate-header quarantine |
| WS4/§5 | JSON wrapper omission; keyword-only drift | **Closed** — recursive wrapper traversal with tri-state depth/budget (quarantine, never silent skip), wrapper scalar unknowns collected, one shared material classifier + harmless allowlist across CSV/JSON/XLSX, CSV extra cells quarantined |
| WS5/§6 | Staged files not crash-recoverable | **Closed** — promotion after commit with failure marking (`original_unavailable`, never falsely retained), sweep promotes hash-valid committed staged files, deletes unreferenced staged/final files, idempotent; failure-injection tested (DB trigger rollback, post-commit crash simulation, hash mismatch) |
| WS6/§4 | Prefix-only extractor acceptance | **Closed** — exact `EXTRACTOR_REGISTRY` at worker **and** server; evidence-doc citations rehash current bytes server-side (tamper-after-verification rejected); fabricated/extractor-suffix, cross-firm, wrong-job, deleted, unverified cases tested |
| WS7/§7(WS9 in R8 numbering) | Pilot proxy ambiguity; stale report | **Closed** — proxy fields removed/renamed (`audit_gap_proxy_minutes` only, never aggregated as reviewer/m measured time); aggregates from explicit timing events; report regenerated; CI freshness uses an explicit volatile-key whitelist (basis labels compared exactly) |
| WS8/§8 | Divergent path defaults | **Closed** — shared `app_config` resolver for server/backup/checker (DB, WAL, SHM, data, evidence, imports, temp, backup); backup honours `GST_BACKUP_DIR`, snapshots route through configured temp dir; checker always verifies the complete resolved set |
| WS9 | Resource leaks | **Closed** — context-managed reads/writes, ZIP closed on all paths, both SQLite connections closed in `finally` (snapshot), atomic backup/manifest/decrypt writes, `server_close()` across suites; R8/R9 suites verified under `-W error::ResourceWarning` locally |
| F-13/R7 errata | Wrong SHAs/counts in reports | **Closed** — `R7_ERRATA.md` records verified R7 SHA `275cf1bb…`, runs 48986336473/48986339957, 113 tests/version, and the R6-test overstatements; R5 errata (78/87/102) retained |

## 3. P0 matrix
WS1 collision+RCM **PASS** · WS2 evidence-at-use (approval/filing) **PASS** · WS3 file-structure/CIN **PASS** · WS4 JSON/drift **PASS-as-boundary** (genuine formats external) · WS5 staged recovery **PASS** · WS6 citations **PASS** · WS7 timing **PASS** · WS8 path config **PASS-in-code** (host attestation external) · WS9 leaks **PASS**.

## 4. GST calculations independently checked
Golden layers unchanged and hand-derived: reported ₹79,059.94 · potential ₹77,259.94 · evidence-verified ₹29,859.94 · claim-ready ₹29,859.94 · at-risk ₹49,200.00. New hand cases: collision SI-1 ₹1,800 ready / SI1 ₹0; RCM unverified ₹0 → substantively reviewed ₹1,800; import BoE-only or IGST-only ₹0 verified, both ₹18,000; tamper/delete after approval → filing rejected + approval invalidated. No golden arithmetic changed without rule basis.

## 5. Monthly and QRMP E2E results
Monthly + QRMP-quarter E2E retained green. New R9 flows: RCM stage separation (integrity-only still ₹0; CA substantive stage → ₹1,800), tamper/delete-after-reconciliation approval rejection, tamper/delete-after-approval filing rejection + invalidation, fresh valid end-to-end pass.

## 6. Security and evidence tests
Four-eyes incl. substantive stage, CA-only categories, wrong-invoice/period/amount/per-head/date/refererence/signature rejections, evidence binding/hash/nullification at reconciliation **and** approval **and** filing, cross-tenant suites retained, collision group rejection reasons asserted exactly.

## 7. Encryption and backup results
Single shared resolver across runtime/backup/checker; encrypted-by-default backups with atomic publish; snapshot temp in configured temp dir with unique names; restore + integrity + chain verification retained. **Live-volume attestation remains external** (fail-closed gate).

## 8. Audit-verifier tests
Retained strict suite (alter/delete/empty/truncate/reorder/wrong-hash/prefix/restore) green; no verifier regressions.

## 9. Communication reliability results
Unchanged from R4 (atomic claim, idempotency, verified sender, dead-letter escalation) — fake-provider tested only; real delivery remains external.

## 10. CI runs and branch protection evidence
See delivery message for exact run IDs at final SHA (r9 + main, Python 3.10/3.11/3.12, Ruff incl. `gst_import.py`, pip-audit, golden SHA, migration, docs, pilot freshness, `-W error::ResourceWarning` on the R7/R8 evidence/rollback suites locally). Protection retained (matrix contexts + 1 review), re-verified HTTP 200 at push. Two intermediate CI failures (golden manifest CRLF in R5-era step already fixed; R9 challan-format fixture + freshness whitelist) were diagnosed from logs and fixed — recorded here rather than omitted.

## 11. Changed files
`gst_engine.py`, `gst_import.py`, `server.py`, `ai_worker.py`, `backup.py`, `encryption_check.py`, `app_config.py` (R8), `pilot_harness.py`, `pilot/synthetic_report.json` (regenerated), `.github/workflows/ci.yml`, `README.md`, `R5_REPORT.md` (errata), `R7_ERRATA.md`, `R8_REPORT.md` (errata note via R9 §2), `R9_REPORT.md` (new); tests: `test_r9_import.py`, `test_r9_evidence.py` (new), updates across eligibility/evidence/citation/pilot/backup suites.

## 12. Remaining defects and explicit external gates
1. Live-host encryption attestation — fail-closed until attested on target hardware.
2. Real WhatsApp/email delivery — fake-provider tested only.
3. Genuine authorised portal exports — adapter boundary done, compatibility unproven.
4. Phase 7 (5 partners, 50 workflows, 2 cycles, paid pilot) — not run; synthetic ≠ commercial evidence. TDS/ITR blocked until it passes.
5. QRMP state table re-verification at deployment (`GST-RULES-2026.1`).
6. Audit tamper-evident, not WORM; single-node SQLite (no HA).

## 13. Updated master checklist
| Milestone | Status |
|---|---|
| Baseline preserved (exact R7 SHA, branch r9) | Complete |
| WS1 evidence-at-use (reconciliation/approval/filing) | Complete |
| WS2 purpose-specific Import/ISD/RCM evidence | Complete |
| WS3 RCM file structure + CIN validation | Complete |
| WS4 JSON recursion + unified drift policy | Complete (genuine formats external) |
| WS5 staged promotion crash recovery | Complete |
| WS6 citation DB resolution (exact extractor too) | Complete |
| WS7 pilot timing aggregates + freshness CI | Complete (synthetic) |
| WS8 shared path configuration | Complete in code; attestation external |
| WS9 resource cleanup | Complete |
| CI matrix/scans/golden/migration/docs/freshness | Complete |
| Phase 7 real-world validation | **Pending authorised CA data** |
| TDS/ITR expansion | Blocked until Phase 7 |
