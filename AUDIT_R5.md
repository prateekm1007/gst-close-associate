# AUDIT_R5 — defects found in the R5 tree (input to R6)

Base: `da0665432cb88cdfa7849c6e8c5f43fc92df1c91`. Severity: P0 = financial/security correctness, P1 = reliability/measurement. All findings verified against R5 source; closures in `R6_REPORT.md`.

| ID | Sev | Finding | Location (R5) | Evidence |
|---|---|---|---|---|
| F-01 | P0 | Norm-collision exception raised pre-loop; per-row eligibility derived from exception-list slice misses it for rows after the first, so colliding invoices could become claim-ready | `gst_engine.reconcile` norm_groups loop + `_eligibility_decision(exc_start,...)` | Engine probe: SI-1/SI1 collision rows claim-ready despite collision |
| F-02 | P0 | RCM eligible on `rcm_tax_paid=Y` + arbitrary typed `rcm_payment_ref` string | `gst_engine` RCM branch | Clean RCM row without any verified document entered eligible bucket |
| F-03 | P0 | Import/ISD verified amounts ignored common blockers (blocked-credit check lived only in portal-gate path; import/ISD branches bypassed it; at-risk subtracted full import/ISD buckets) | `gst_engine` import/ISD branches + summary | Verified-but-blocked import probe |
| F-04 | P0 | XLSX rows mapped by XML list position, not cell coordinates; sparse rows misalign; out-of-range shared-string index silently became "" | `gst_import.ExcelAdapter` grid build | Sparse-fixture probe (missing A/C/E cells) |
| F-05 | P0 | Server CSV ingestion used legacy `parse_csv_rows`, not the versioned `CsvAdapter`; aliases like "Invoice No" unhandled on the real API path; duplicate headers silently collapsed | `server._ingest_csv` | Source inspection + API probe |
| F-06 | P1 | JSON adapter silently dropped unknown fields; conflicting duplicate sections undetected | `gst_import.JsonPortalAdapter` | Fixture probes |
| F-07 | P1 | Imported originals not retained; quarantine (parse failures) left no record at all | `server._insert_rows` / upload except paths | Source inspection |
| F-08 | P1 | AI citations accepted by prefix (`evidence:`/`exception:`) without DB resolution; legal sources not period-checked | `ai_worker._validate_output`, server enrich/explain | Fake-provider probes with fabricated IDs passed validation |
| F-09 | P1 | Pilot reviewer minutes derived from audit-gap proxy labelled as measured; no explicit timing events in harness aggregates | `pilot_harness.compute_metrics` call sites | Source inspection |
| F-10 | P1 | `backup.py` default DB path ignored `GST_DB_PATH`; deterministic temp snapshot name (race); plaintext refusal depended on activation method | `backup.py` main/do_backup/_snapshot_bytes | CLI probe with custom `GST_DB_PATH` |
| F-11 | P1 | `encryption_check.py` skipped omitted paths (could PASS with incomplete coverage); temp dir defaulted unchecked on some paths | `encryption_check.py` main | Omitted-args probe |
| F-12 | P2 | R5 CI compile/ruff lists omitted `gst_import.py`; push-trigger branch list omitted `r5` itself (main runs covered the same SHA but no r5-branch run existed) | `.github/workflows/ci.yml` | Runs API listing (no r5 runs for R5 SHAs) |
| F-13 | P2 | R5_REPORT test-count lineage ambiguous | `R5_REPORT.md` | Corrected by errata in R6: 78 pre-R4 / 87 R4 / 102 R5 |

External gates carried forward (not defects closable in-code): live-host encryption attestation, real provider delivery credentials, genuine authorised portal exports, Phase 7 CA pilot.
