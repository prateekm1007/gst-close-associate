# R10 Report — Evidence validity at approval/filing, purpose-specific gates, parser/config correctness

## 1. Exact base and final SHAs
- Base: `09aa8f85da8cfba87acc5422f3dd6ab638a8d1b5` (verified before branching; branch `r10` cut from that exact SHA; R1–R9 ancestry preserved, no force-push/rewrite).
- Release process (R10 §21, supersedes the R1–R9 direct fast-forward practice): code lands on `r10` only; `main` is updated ONLY through a pull request from `r10` with mandatory CI green and ≥1 independent approving review. Branch protection was verified live via the GitHub API during R10 and hardened: required checks `test (3.10)`, `test (3.11)`, `test (3.12)` (strict), ≥1 approving review, **enforce_admins enabled** (was disabled; no routine administrator bypass), force-push/deletions disabled. `release_check.py` automates this verification (UNVERIFIED ≠ pass). Final code SHA + PR number + CI run IDs are recorded in the PR and the delivery message; the merge itself awaits the independent review gate (see §12.7) — `main` was not touched directly in R10.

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
Golden layers unchanged (reported ₹79,059.94 · potential ₹77,259.94 · evidence-verified ₹29,859.94 · claim-ready ₹29,859.94 · at-risk ₹49,200.00). Fixture note (R10 §2): `golden_books.csv`/`golden_gstr2b.csv` previously carried blank invoice dates; they now carry 2026-11-05 (the period the hand totals represent) and `GOLDEN_SHA256.txt` was regenerated in the same commit — hand totals themselves are unchanged. The pilot synthetic report was regenerated accordingly (synthetic only). New hand cases: Import staged (generic ₹0 → BoE-only ₹0 → IGST-only ₹0 → both ₹18,000 claim-ready; tamper → ₹0), ISD (generic ₹0 → distribution doc ₹1,800 → tamper ₹0), RCM (integrity-only ₹0 → CA-substantive ₹1,800 → tamper-after-approval filing 409 + summary ₹0).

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
CI on `r10` (Python 3.10/3.11/3.12 matrix + Ruff + pip-audit + golden SHA + migration + substantive docs/supply-chain checks + pilot freshness + exact step `python -W error::ResourceWarning -m unittest discover -s tests -v`). Local full-suite run at final code state: **172 tests OK** under `-W error::ResourceWarning`. Exact CI run IDs at the final SHA are recorded in the PR/delivery message. Branch protection verified live (see §1): matrix contexts + 1 review + strict + enforce_admins + no force-push/delete; `release_check.py` returned COMPLIANT with an authorised token during R10. Intermediate failed CI attempts (inherited R10 WS series: golden CRLF manifest, RCM challan fixture, pilot freshness whitelist) were diagnosed from job logs, fixed in follow-up commits, and are not hidden.

## 11. Changed files (R9→R10 delta)
`gst_engine.py`, `gst_import.py`, `server.py`, `backup.py`, `app_config.py`, `encryption_check.py`, `ai_worker.py`, `audit_verify.py`, `release_check.py` (new), `pilot_harness.py`, `pilot/synthetic_report.json`, `.github/workflows/ci.yml`, `.github/dependabot.yml` (new), `AGENTS.md` (v1.1), `ENGINEERING_CONSTITUTION.md` (v1.1), `R7_ERRATA.md`, `R8_REPORT.md` (errata), `R9_REPORT.md` (errata banner, R9), `R10_REPORT.md`, tests: `test_r10.py`, `test_r10_directives.py` (new, §1–§15 API/unit), `test_r8_evidence.py`, `test_r9_import.py`, `test_r9_evidence.py`, `test_r7_rollback.py`, `test_backup_r5.py`, `test_eligibility_server.py`, `test_engine_r3.py`, `test_ai_citations.py`, `test_pilot_harness.py`, `test_audit_r4.py`, `test_encryption_audit.py`, `test_xss.py`, `test_auth_r2.py` (§7 step-up expectation updated with authority), `test_r4_security.py` (§1 retention expectation updated with authority), `test_r6_eligibility.py` (§2 dated fixture), `test_golden.py`/`test_property_gst.py` (§2 dated fixtures).

## 12. Remaining defects and explicit external gates
1. Live-host encryption attestation — fail-closed until attested on target hardware.
2. Real WhatsApp/email delivery — fake-provider tested only.
3. Genuine authorised portal exports — adapter boundary done, compatibility unproven.
4. Phase 7 (5 partners, 50 workflows, 2 cycles, paid pilot) — not run; synthetic ≠ commercial evidence. TDS/ITR blocked until it passes.
5. QRMP state table re-verification at deployment (`GST-RULES-2026.1`).
6. Audit tamper-evident, not WORM; single-node SQLite (no HA); XLSX first-worksheet subset.
7. PR merge to `main` awaits ≥1 independent approving review (enforce_admins is on; the release author cannot self-approve). Until that review exists, `main` stays at the R9-based prior tip and R10 lives on the `r10` branch/PR — deliberately not bypassed.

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

## 14. Consolidated audit directives (§1–§23) closure

| § | Directive | Closure (evidence) |
|---|---|---|
| 1 | Statutory retention (Section 36) | Central resolver: ≥72 months from annual-return due date (GST_RETENTION_MONTHS may extend, never shorten), max with document `retention_until`, proceedings window, legal hold (indefinite). Scheduler, `purge-closed` and client deletion all honour it; protected clients soft-archive (`active=0, deleted_at`), never destroyed; deletions audited; sweeps idempotent. Tests: 2023-01 + retention 2034 preserved via sweep/purge/delete; proceedings/legal-hold preserved; expired 2010 job deleted+audited with file cascade (`test_r10_directives` a–d) |
| 2 | Section 16(4) time-limit modelling | Per-invoice deadline (30 Nov after FY or annual-return date if earlier) in `gst_engine.s16_deadline`; `ITC_TIME_LIMIT_REVIEW` blocker for expired/undated; 16(5) historical window (FY2017-18, claim ≤2021-09-30) and 16(6) cancellation≤invoice≤revocation≤claim apply only with per-invoice evidenced+CA-reviewed keys, provenance recorded (`s16_exception_applied`, rule version). Tests cover inside/outside/annual-return-earlier/FY25-26-after-30Nov26/16(5)/16(6)/missing-revocation/no-exception-₹0/evidenced-eligible |
| 3 | Filename / header injection | One shared policy (`_safe_upload_filename`) on job evidence, exception evidence, imports, webhook attachments; CR/LF/NUL/controls/separators rejected, Unicode preserved; download emits RFC 6266 ASCII-fallback + `filename*`, allowlisted content type, `nosniff`. Wire tests: CRLF `X-Injected`/`Set-Cookie` rejected, quote/semicolon safely encoded, Devanagari preserved + percent-encoded, no injected headers, webhook repeat |
| 4 | Filing-time refresh | Closed in WS1 (§2 above) |
| 5 | Structural validation all purposes | Closed in WS2 (§2 above) |
| 6 | Import/ISD completeness, no generic fallback | Closed in WS2–WS4 (§2 above) |
| 7 | MFA-reset step-up | Fresh password+TOTP/recovery step-up for every reset; another CA also needs distinct second CA approver + reason ≥5 chars; target notified (queued outbox), sessions revoked, re-enrolment mandatory. Tests: no-stepup 403, dual-approval 403/200, staff 403, cross-firm 404, re-enrolment login |
| 8 | Password-change session revocation | Other sessions revoked + audited (`other_sessions_revoked` count); two-session test proves the second session dies |
| 9 | Reset hardening | Rolling 1h caps (3/account, 10/IP) with generic enumeration-safe response; ≤3 active tokens (superseded), ≤3 queued outbox mails; only token hashes at rest, optional AES-GCM-encrypted delivery payload (`GST_RESET_ENCRYPTION_KEY`), token purged from outbox on confirm; one role-aware policy (CA ≥12) shared with change-password; single-use+expiry; sessions revoked. Flood/enumeration/token-absence/reuse/expiry/CA-length tests |
| 10 | Login timing + KDF strength | Dummy v2 hash performs equivalent KDF work for unknown accounts (counting-wrapper test); versioned `v2$pbkdf2-sha256$600000$…` storage, legacy v1 verify retained, transparent rehash on successful login |
| 11 | Destructive-operation controls | Preview endpoint (step-up) issuing 10-minute single-use confirmation token bound to exact scope (firm/jobs/clients), execution requires step-up + matching token (+ distinct second CA for >10-job bulk purge); period bounds validated (incl. future `9999-12` → 422); retention resolver + legal hold enforced first. Tests in §1 rows c–d |
| 12 | PII redaction | Field-aware (bank_account/aadhaar/pan/ifsc/phone/email/token keys…) + patterns for GSTIN/PAN/IFSC/Aadhaar (spaced/hyphenated/bare)/Indian mobiles (+91/spaced/dashed/0-prefixed)/emails/long bank digit-runs; nested structures; money/invoice numbers preserved; only counts recorded (`pii_redaction`). Provider-boundary capture test proves raw PAN/phone/bank absent |
| 13 | Webhook attachments + tenant identity | Shared filename policy + real structural validation + server-recomputed size/hash before storage/effects; tenant resolved from the stored job/communication (body `firm_id` must agree, never selects); per-firm secrets with audited CA+step-up rotate/revoke endpoint (value never audited, global secret stops applying once rotated); verified-sender checks retained |
| 14 | Callback dedupe | Dedicated `webhook_events` table, PK (provider, firm, event, type), atomic claim, exact equality. Tests: `%`/`_`-bearing ids, substring ids distinct, repeats duplicate, concurrent-claim semantics via unique constraint |
| 15 | Audit chain v2 + checkpoint isolation | New entries chain_version 2 (canonical JSON serialization); v1 verified byte-identically, never rewritten; checkpoints store firm-scoped counts and firm-facing responses mask global volume; scheduler exports external checkpoints to `GST_CHECKPOINT_DIR` (outside DB dir, refused inside it); claim stays tamper-evident only. Also fixed latent missing `audit_checkpoints.firm_id` column (schema+migration) found by these tests |
| 16 | Schema-drift policy | Closed in WS5 (§2 above) |
| 17 | Crash-recovery tests | Fresh-connection promotion + hash + idempotency (WS6) **plus injected `os.replace` failure** marking `original_unavailable` with audit (`test_r10_additional`) |
| 18 | Backup failure cleanup | Guaranteed temp cleanup on write/replace failures; manifest-publish failure removes the published backup (defined handling, code-reviewed) with new injected-failure test proving no backup/temp/snapshot leftovers (`test_backup_r5`) |
| 19 | Warnings-as-errors | CI step is exactly `python -W error::ResourceWarning -m unittest discover -s tests -v`; zero warnings locally (172 tests) |
| 20 | Collision-group isolation | Closed (§2 collision row; both-order + different-amount assertions retained) |
| 21 | Protected-main PR discipline | See §1/§10: release branch → green CI → PR → ≥1 independent review; enforce_admins enabled and verified live; `release_check.py` automates verification; no direct `main` push in R10 |
| 22 | Governance up to date | `AGENTS.md` + `ENGINEERING_CONSTITUTION.md` now v1.1/R10 with Articles 6.4, 7–14 (retention, §16, purpose evidence, ceremonies, session revocation, PII, destructive controls, PR process, external gates, supply chain); CI docs check validates these substantive topics + README claims (not fixed greps only) |
| 23 | Supply-chain controls | Actions pinned to immutable SHAs (`checkout@11d5960… # v4`, `setup-python@a26af69… # v5`, verified against the GitHub API); `.github/dependabot.yml` weekly github-actions + pip; CI asserts pinning + dependabot presence and runs pip-audit |

Acceptance mapping: (1) P0 closed with API-level tests ✓ · (2) account-security P1 ✓ · (3) destructive ops cannot bypass retention/step-up ✓ · (4) R9 carry-forwards tested ✓ · (5) full suite warnings-as-errors ✓ (172 local) · (6) three-version CI pending at final SHA (recorded in PR) · (7) this report (exact base SHA above; final SHA/run IDs in PR+delivery) · (8) `main` only via reviewed PR — PR opened, merge awaits independent review (§12.7), no bypass used · (9) no TDS/ITR ✓.
