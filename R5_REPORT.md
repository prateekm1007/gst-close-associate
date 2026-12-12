# R5 Report — Unified eligibility, backup/config unification, genuine import boundary

> **Errata (added in R6):** test-count lineage corrected — **78** = pre-R4 baseline, **87** = R4 final total, **102** = R5 final total. Any earlier wording implying 78 was the R4-final count is superseded by this note. See `AUDIT_R5.md`.

## 1. Exact base and final SHAs
- Base: `0fa103926b5d7d534c7af606331cf63ed344a7b8` (verified `main` HEAD via `ls-remote` before branching — main had **not** advanced beyond R4; clean tree; branch `r5` from that SHA; no history rewritten). Baseline at branch point: 78 R4 tests green in CI (runs 48968409751/48932477188-era evidence in R4_REPORT; local reproduction of the R4 suite completed OK before R5 edits).
- Final: HEAD of `r5` at delivery; `main` fast-forwarded after CI green.
- Governance created before substantive coding: `AGENTS.md`, `ENGINEERING_CONSTITUTION.md` (v1.0, concise).

## 2. R4-defect closure table (auditor findings → R5)
| Finding | Closure |
|---|---|
| Import/ISD could enter verified/claim-ready despite common blockers | **Closed (WS1)** — unified `_eligibility_decision` gate in `gst_engine.reconcile`: per-row blockers from the exception trail + channel amounts (potential / evidence-verified / claim-ready). Import/ISD verified amounts require refs **and** a server-verified evidence document **and** an empty blocker set (blocked-credit flag now evaluated in import/ISD branches too). Adversarial tests: verified-but-blocked import stays at-risk ₹1,800; clean verified import is claim-ready ₹1,800; duplicate normal invoice claim-ready 0 for the duplicate row. Server integration: verified BoE evidence (staff upload → CA verify → rerun) moves INV-IMP ₹18,000 from at-risk to claim-ready |
| Backup used divergent DB path; plaintext possible by activation method | **Closed (WS2)** — `backup.resolved_db_path()` mirrors server resolution (`--db` > `GST_DB_PATH` > repo `gst.db`, realpath-resolved, recorded in manifest); `--production` flag unified with `GST_ENV=production`: plaintext refused under either, `--allow-plaintext` cannot override production. CLI-level tests (subprocess, env-driven default path, WAL row captured, restore + integrity + chain verify, wrong-key/no-output, interrupted-snapshot cleanup) |
| Deployment check inferred siblings | **Closed (WS3)** — `--db-path` verifies DB **and `-wal`/`-shm` individually** (symlink-resolved), plus `--evidence-dir` and `--temp-dir` containment; key-beside-data checks. Symlink-escape test included. Host attestation itself remains external (no fabricated evidence) |
| No genuine import boundary | **Closed as boundary (WS4)** — `gst_import.py` versioned adapters (`gst-import-2026.1`): CSV, portal JSON (nested b2b/cdnr/imps/docdata flattened), hardened XLSX. Parse-then-ingest atomicity (quarantine = zero rows written, existing data untouched — tested), provenance (sha256/source/declared period/manifest parser version/statement version). **Genuine portal-format validation remains external** (no authorised exports available; synthetic JSON is fixture-only, stated) |
| Evidence self-verification | **Closed (WS5)** — configurable four-eyes (`FOUR_EYES_TYPES`): uploader ≠ verifier for designated high-risk types (403 `SAME_USER_VERIFICATION`); CA-only verify types; integrity vs completeness vs substantive resolution vs CA approval remain separate audited steps; evidence upload/verify invalidates approvals and evidence is inside the package hash. Second demo CA seeded for four-eyes flows. Legal-hold + replacement (versioned docs) tested |
| Free-text AI citations | **Closed (WS6)** — citations must resolve to registered source IDs (effective-dated, future sources rejected) or internal evidence/exception refs; fabricated/unknown/stale → deterministic fallback + human review. HTTPS-only provider, PII redaction before provider calls, template mode labelled (`ai_mode`) |
| Pilot proxy minutes | **Closed (WS7)** — harness now records explicit `staff_work`/`ca_review` timing start/stop events; report separates measured staff/CA active seconds, client-wait seconds, and the renamed `audit_gap_proxy_minutes`; `estimated_time_saved` stays null |
| QRMP/docs drift | **Closed (WS8)** — README rewritten from implementation (formats, QRMP M1/M2/M3 + 2BQ, backup/encryption commands, comms limitations, production gates, template-AI labelling); CI docs checks are substantive greps + report/constitution presence |

## 3. P0 matrix
WS1 unified gate **PASS** · WS2 backup/restore **PASS** (code+CLI-proven) · WS3 path verification **PASS** (code; host attestation external) · WS4 import boundary **PASS as boundary**, genuine-format validation **EXTERNAL**.

## 4. Authentication/security results
Retained R3/R4 controls plus: MFA-disable step-up (R4), universal `authz_gate` incl. DELETE (R4), four-eyes verification (R5), firm-scoped security events (R4). Enroll-only/must-change deletion attempts → 403 (tested). No regressions in the security suites.

## 5. GST golden results (independent hand totals)
Golden layers hand-derived and asserted: reported ₹79,059.94 · potential **₹77,259.94** (matched gross ₹57,459.94 + import ₹18,000 + ISD ₹1,800) · evidence-verified **₹29,859.94** · claim-ready **₹29,859.94** · at-risk **₹49,200.00** (79059.94−29859.94; unverified import/ISD remain in risk). Acme sample ₹41,400 approval snapshot unchanged and separate. Golden fixture SHA-256s recorded in `sample_data/GOLDEN_SHA256.txt` and enforced in CI.

## 6. QRMP calendar verification
Rules unchanged from R4 web-verified registry (`GST-RULES-2026.1`): GSTR-1 quarterly 13th; GSTR-3B 22nd Category-X / 24th Category-Y by registration state; PMT-06 25th (M1/M2 jobs due then); IFF 13th; GSTR-2BQ available 14th after quarter-end. `CALENDAR_EXTENSIONS` provides the effective-dated override hook (empty = no invented extensions); unknown state defaults Category-Y **labelled**. Re-verify against portal notifications at deployment (documented residual).

## 7. Evidence integrity results
Bytes+server hash, binding, versions, retention/legal-hold (R4) plus: four-eyes same-user rejection, CA-only verify categories, approval invalidation on evidence upload/verify, evidence inside package hash (approval binds exact evidence set). Tamper/stale-binding tests retained.

## 8. Provider integration results
Unchanged from R4 testing boundary, stated plainly: adapters/queue/callbacks/webhooks tested against a **fake provider only**; no real WhatsApp/email credentials exist in this environment, so live delivery remains **unverified/external**. Dead-letter escalation and atomic claiming retained.

## 9. AI worker architecture and results
Post-commit enrichment (outside financial transactions), HTTPS-only transport, PII redaction (GSTIN/email/phone masked before provider — tested by capture), registered-source citation resolution (fabricated/unknown/future-effective rejected — tested), `ai_mode` template labelling, `ai_decisions` audit. Tool allowlist unchanged: no resolve/approve/file capability exists.

## 10. End-to-end lifecycle results
QRMP quarter E2E (R4) retained green; monthly lifecycle suites retained. Pilot harness (synthetic): completion 3/3, extraction 7/7, precision/recall 1.0 *on synthetic ground truth updated for R5 semantics* (PX-1 = prior-book repeat, not claimed duplicate; import/ISD unverified exceptions), interventions 34.0/client-period (all audited human actions incl. evidence upload/verify — definition changed deliberately, labelled), timing fields now measured-event based.

## 11. CI runs and branch protection evidence
CI: Python 3.10/3.11/3.12 matrix + ruff (F821/F822/E9) + pip-audit + golden SHA check + migration check (fresh + idempotent) + substantive docs checks. Run IDs/conclusions are recorded in the delivery message. Protection: pre-existing `main` protection (matrix contexts + 1 review) retained; verified still HTTP 200 at R4, re-applied/verified at R5 push.

## 12. Changed-file inventory
New: `AGENTS.md`, `ENGINEERING_CONSTITUTION.md`, `gst_import.py`, `AUDIT_R4.md`, `R5_REPORT.md`, `sample_data/GOLDEN_SHA256.txt`, tests `test_backup_r5.py`, `test_import_adapters.py`, `test_ai_citations.py`, `test_eligibility_server.py`, `test_r4_security.py`, `test_audit_r4.py` (R4, already in base). Modified: `gst_engine.py`, `server.py`, `ai_worker.py`, `backup.py`, `encryption_check.py`, `audit_verify.py`, `pilot_harness.py`, `README.md`, `.github/workflows/ci.yml`, `sample_data/*.csv` (POS/IMS columns, golden regenerated), `pilot/synthetic_report.json` (regenerated, labelled synthetic), plus test updates across engine/e2e/comms/transitions/workflow/evidence/auth suites.

## 13. Remaining defects and explicit external gates
1. **Live host encryption attestation** (DB/WAL/evidence/backups on encrypted volume, external keys) — fail-closed until attested; not fabricatable here.
2. **Real provider delivery** (WhatsApp/email credentials + consent artefacts) — fake-provider tested only.
3. **Genuine portal exports** (GSTR-2B/2BQ/IMS/amendments/import/ISD) from authorised CA firms — adapter boundary done, compatibility unproven.
4. **Phase 7** (5 partners, 50 workflows, 2 cycles, paid pilot) — not run; synthetic results are not commercial evidence. TDS/ITR blocked until it passes.
5. QRMP state table to be re-verified against current notifications at deployment (`GST-RULES-2026.1`).
6. Audit storage tamper-evident, not WORM; single-node SQLite (no HA).

## 14. Updated master checklist
| Milestone | Status |
|---|---|
| Baseline preserved (exact R4 SHA, branch r5) | Complete |
| Governance (AGENTS + constitution) | Complete |
| WS1 unified eligibility gate (+server/E2E tests) | Complete |
| WS2 backup/restore config unification | Complete |
| WS3 deployment path verification | Complete (attestation external) |
| WS4 import adapters + quarantine | Complete (genuine formats external) |
| WS5 four-eyes evidence | Complete |
| WS6 AI citation resolution | Complete |
| WS7 pilot timing measurement | Complete (synthetic) |
| WS8 rules/docs accuracy | Complete |
| WS9 CI matrix/scans/golden SHA/migration/docs | Complete |
| Phase 7 real-world validation | **Pending authorised CA data** |
| TDS/ITR expansion | Blocked until Phase 7 |
