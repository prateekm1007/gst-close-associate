# R6 Report — Close every eligibility bypass; parser/config correctness

## 1. Exact base and final SHAs
- Base: `da0665432cb88cdfa7849c6e8c5f43fc92df1c91` (verified `main` HEAD via `ls-remote` — main had not advanced beyond R5; clean tree; branch `r6` from that SHA; R1–R5 history preserved, no force-push).
- Final: HEAD of `r6` at delivery; `main` fast-forwarded after CI green.
- Baseline reproduced at branch point from R5 CI evidence (runs 48980235583/48980239545 success on `da06654`) and local group runs; final R6 count: **112 tests** (CI log “Ran 112”).

## 2. R5 defect-by-defect closure (see `AUDIT_R5.md` F-01…F-13)
| ID | Closure |
|---|---|
| F-01 norm collision escaping gate | **Closed** — explicit per-row `blk()` blockers independent of exception slicing; collision keys precomputed and applied to *every* colliding row; both orders tested; CA resolution via `resolved_blockers` (server passes resolved exceptions) restores claim-readiness only for the authorised row |
| F-02 RCM string-reference eligibility | **Closed** — RCM claim-ready additionally requires the invoice key in `verified_evidence_keys` (server-verified payment document bound via job-level evidence with invoice_key). Engine + API + E2E tests: flag+ref alone → conditional ₹0; verified doc → ₹1,800 |
| F-03 import/ISD common blockers bypassed | **Closed** — blocked-credit evaluated in import/ISD branches; evidence-verified vs claim-ready separated (verified-but-blocked import: verified ₹1,800, claim-ready ₹0, at-risk ₹1,800); at-risk = reported − claim-ready |
| F-04 XLSX positional mapping | **Closed** — coordinate-based parser (`r="C5"` → column index), sparse rows correct, duplicate refs / bad shared-string indices / formula-without-cache / malformed coordinates quarantined; adversarial fixtures via adapter unit tests **and** public API |
| F-05 CSV bypassing adapter | **Closed** — server `_ingest_csv` now delegates to `gst_import.CsvAdapter` (alias canonicalisation incl. “Invoice No/Number”, duplicate-canonical-header quarantine, parser-version provenance asserted in API test + stored rows) |
| F-06 JSON silent drops/conflicts | **Closed** — conflicting duplicate sections quarantined, identical duplicates deduped+counted, unknown fields recorded in provenance, material unknowns (tax/amount/value/gstin-like) quarantined; wrapper/direct/multi-section/CN-DN/import/ISD fixtures tested. Genuine portal compatibility remains external |
| F-07 originals not retained | **Closed** — every successful import stores original bytes under `DATA_DIR/imports/<firm>/` with SHA-256 == `content_hash`, storage path on the document row; parse/period quarantines also retain bytes + reason + parser version and ingest nothing (atomicity tested); deletion cascades unlink import files |
| F-08 AI citation prefix acceptance | **Closed** — server-side `_validate_ai_citations` resolves registry IDs (effective by tax-period end) and internal refs against actual firm/job DB records (evidence-doc must exist+be verified+belong to this firm/job; `evidence:`/`exception:` must match real rows). Fabricated/unknown/cross-firm/mismatched/deleted/unverified/stale/future all rejected tests |
| F-09 proxy minutes as measured | **Closed** — pilot aggregates from explicit timing events (`measured_staff_active_seconds`, `measured_ca_review_seconds`, `client_wait_seconds`); audit-gap renamed proxy in server metrics; microsecond timing timestamps; unmatched starts counted (`open_timing_events`), paired-only measurement; `estimated_time_saved: null` retained |
| F-10 backup config divergence | **Closed** — one `resolved_db_path` (explicit > `GST_DB_PATH` > repo default, realpath), manifest records it; `--production` unified with `GST_ENV` (plaintext refused either way, `--allow-plaintext` cannot override production); unique snapshot temp + destination names (concurrent-backup safe) |
| F-11 checker incomplete coverage | **Closed** — checker resolves the complete path set from shared config when args are omitted (DB+WAL+SHM individually, evidence, temp, backups, key separation); omitted paths can no longer shrink the checklist; symlink-escape + key-beside-DB tests |
| F-12 CI module discovery | **Closed** — `gst_import.py` added to compileall + Ruff; `r5` added to push triggers (R5-branch runs now exist); matrix/scans retained |
| F-13 test-count lineage | **Closed** — errata added to `R5_REPORT.md` (78 pre-R4 / 87 R4 / 102 R5); this report records 112 R6 |

## 3. P0 pass/fail matrix
WS1 eligibility (collision/RCM/common blockers/layers) **PASS** · WS2 XLSX coordinates **PASS** · WS3 CSV adapter unification **PASS** · WS4 JSON resilience **PASS-as-boundary** (genuine formats external) · WS5 provenance/quarantine **PASS** · WS6 citation resolution **PASS** · WS7 timing **PASS** · WS8 deployment verification **PASS-in-code** (host attestation external) · WS9 CI **PASS**.

## 4. Source changes with references
`gst_engine.py`: explicit `blk()` blockers at every gate site, `collision_keys`, `resolved_blockers` filter, RCM verified-evidence condition, import/ISD blocked-credit evaluation, layer accumulators. `gst_import.py`: `canon_for` reverse mapping, CsvAdapter canonicalisation + duplicate/material-unknown quarantine, JSON dedupe/conflict/unknown handling, coordinate-based ExcelAdapter. `server.py`: `_ingest_csv`→adapter, retained originals (`_insert_rows(raw_bytes)`, `documents.storage_path`), `_quarantine_upload` for parse+period failures, job-level evidence endpoints + `invoice_key` verified keys, resolved-blockers computation, `_validate_ai_citations` in enrich/explain, microsecond timing inserts + `measured_by_kind_seconds`/`open_timing_events`, import-file unlink in deletion cascades. `backup.py`: `resolved_db_path`, `--production`, unique temp/destination names. `encryption_check.py`: config-resolved complete path set. `ai_worker.py`: registry-ID citations in rule library. `pilot_harness.py`: timing events + measured aggregates. Tests: `test_r6_import.py`, `test_r6_eligibility.py` (new), updates across engine/evidence/comms/pilot suites; `sample_data/GOLDEN_SHA256.txt` LF-normalised + `.gitattributes`.

## 5. GST calculations independently checked
Golden layers (hand-derived): reported ₹79,059.94 · potential ₹77,259.94 · evidence-verified ₹29,859.94 · claim-ready ₹29,859.94 · at-risk ₹49,200.00. Collision cases hand-checked both orders (claim-ready ₹0 → ₹1,800 after authorised resolution for the matched row only). RCM: unverified ₹0 / verified ₹1,800. Import verified-but-blocked: verified ₹1,800, claim-ready ₹0, at-risk ₹1,800. No expected value was changed without a stated rule source; the only golden changes are the R5 at-risk correction (already reported) and new layer keys.

## 6. Monthly and QRMP E2E results
Monthly lifecycle suites retained green. QRMP quarter E2E retained green (M1/M2 PMT-06 + portal rejection, M3 2BQ return, evidence/approval/invalidation stages). RCM E2E added: paid-flag+ref alone ₹0 → verified payment document (staff upload, CA verify, four-eyes same-user rejection asserted) → rerun ₹1,800 claim-ready.

## 7. Security and evidence tests
Four-eyes same-user rejection, CA-only categories, evidence tamper/binding (retained), citation fabrication suite, cross-tenant suites retained, enroll-only/must-change gates retained. New: job-level evidence four-eyes + invoice binding, citation DB-resolution cases (fabricated, nonexistent, mismatched job, cross-firm, deleted, unverified, stale, future-effective).

## 8. Encryption and backup results
CLI-level tests: non-default `GST_DB_PATH` backed up by default with manifest recording the resolved absolute source; production refusal via flag **and** env (including with `--allow-plaintext`); WAL-captured row present after restore; integrity_check ok after restore; interrupted snapshot temp cleaned; concurrent backups use unique temp/destination names. Live-volume attestation remains the external gate (fail-closed until attested).

## 9. Audit-verifier tests
Retained R4 suite (alter/delete/empty/truncate/wrong-hash/prefix-after-later-events/restore) — all green; verifier logic unchanged in R6 except confidence in prefix semantics carried over.

## 10. Communication reliability results
Unchanged from R4 (atomic claim, idempotency keys, verified sender, dead-letter escalation) — fake-provider tested only; real delivery remains external.

## 11. CI runs and branch protection evidence
CI (3.10/3.11/3.12 + ruff incl. `gst_import.py` + pip-audit + golden SHA + migration + docs checks) run IDs/conclusions are recorded in the delivery message. Protection: pre-existing `main` protection (matrix contexts + 1 review) retained and re-verified at push.

## 12. Remaining defects and explicit external gates
1. Live-host encryption attestation (DB/WAL/evidence/backups on encrypted volume, external keys) — fail-closed until attested.
2. Real WhatsApp/email provider delivery (credentials + consent) — fake-provider tested only.
3. Genuine authorised portal exports (2B/2BQ/IMS/amendments/import/ISD) — adapter boundary done, compatibility unproven.
4. Phase 7 (5 partners, 50 workflows, 2 cycles, paid pilot) — not run; synthetic results are not commercial evidence.
5. QRMP state table re-verification against current notifications at deployment (`GST-RULES-2026.1`).
6. Audit storage tamper-evident, not WORM; single-node SQLite (no HA).

## 13. Updated master checklist
| Milestone | Status |
|---|---|
| Baseline preserved (exact R5 SHA, branch r6) | Complete |
| Governance (AGENTS + constitution, R5) | Complete |
| WS1 unified gate incl. collisions/RCM/common blockers | Complete |
| WS2 XLSX coordinates | Complete |
| WS3 CSV adapter on real API path | Complete |
| WS4 JSON resilience | Complete (genuine formats external) |
| WS5 retained originals + quarantine | Complete |
| WS6 AI citation DB resolution | Complete |
| WS7 timing-based pilot aggregates | Complete (synthetic) |
| WS8 deployment verification completeness | Complete in code; attestation external |
| WS9 CI (matrix/scans/golden/migration/docs) | Complete |
| Phase 7 real-world validation | **Pending authorised CA data** |
| TDS/ITR expansion | Blocked until Phase 7 |
