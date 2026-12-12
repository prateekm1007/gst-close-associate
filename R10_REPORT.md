# R10 Report — Evidence validity at approval/filing, purpose-specific gates, parser/config correctness

## 1. Exact base and final SHAs — CORRECTED release graph (owner audit §8)
The original R10 report incorrectly implied `r10` was cut directly from R9 and that `main` was untouched by R10. The live graph (verified via `git log`/`ls-remote`/`gh pr list --state all` — PR #1 is the only PR that has ever existed in this repo) is:

```
09aa8f85  R9 final (main tip at R9 delivery)
 └─ df211dd080ae888be0fe53f4ab8bb4b15b6bb7c3  R10 WS-series (filing refresh, structure, Import/ISD, drift, crash recovery, paths, warnings)
     └─ 99c5e5fdd78f0f24f78a8cf56a106d178344aa24  R10 CI trigger fix
         └─ 27ad9a2d9061d1e1cc1140a6bb8055853ab8e890  R10 fixture fixes   <-- main tip when PR #1 opened; also r10 tip then
             └─ ee6be5449c98de5d316f7f1fcc81d1969d0c2003  consolidated-audit implementation (r10 only)
                 └─ adabbac6aa0ca14c0c2bc2f6cbbf17f7c5c7a65d  CI docs-check fix (r10 only)
                     └─ 7ce86d4ddc348e7a209bbd28ad2566ef960cf722  golden-fixture dates + pilot regen (r10 only)
                         └─ 22367adda403f3ab4ce864df5db2e0e873b3e52e  CORRECTIVE (§§16/36/parsers/delivery/tombstone/unicode) (r10 only)
                             └─ <docs finalisation commit: this correction + protection export>
```

**How the three pre-PR commits reached `main` (process exception, disclosed not hidden):** in the pre-corrective R10 delivery session the operator pushed `r10:main` directly after green CI, following the R1–R9 fast-forward practice. At that time `enforce_admins` was **disabled**, so GitHub accepted the direct pushes (`df211dd`, `99c5e5f`, `27ad9a2`). No pull request or independent review exists for those three commits. History was **not** rewritten to conceal this.
- **Full R9→R10 tree change** (`09aa8f8..22367ad` code head): 36 files, +3220/−290.
- **PR #1 delta** (`27ad9a2..22367ad`): 29 files, +2783/−325 (the three already-on-main commits are part of the PR base, not the PR diff).
- From PR #1 creation onward, and for all corrective commits: `r10`-only pushes; `main` updates only via PR #1 with ≥1 independent approving review. Branch protection (verified live, see §10): `test (3.10/3.11/3.12)` strict + ≥1 review + `enforce_admins` enabled during R10 + no force-push/delete.
- R1–R9 ancestry preserved throughout; no force-push/rewrite at any point.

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

## 10. CI runs and branch protection evidence — CORRECTED (owner audit §9)
CI on `r10` (Python 3.10/3.11/3.12 matrix + Ruff + pip-audit + golden SHA + migration + substantive docs/supply-chain checks + pilot freshness + exact step `python -W error::ResourceWarning -m unittest discover -s tests -v`). The CI `release_check.py` step is **reporting-only** (`continue-on-error`, renamed to say so): a green step there proves nothing about protection settings.

Proof of protection is instead: (a) the committed **`branch_protection_export.json`** — the raw GitHub API protection object for `main` captured with an authorised token during the corrective round (`required_status_checks.contexts = [test (3.11), test (3.12), test (3.13)]`, `strict = true`, `required_pull_request_reviews.required_approving_review_count = 1`, `enforce_admins.enabled = true`, force-push/deletions disabled), machine-checked in CI and in `tests/test_r10_corrective.py::TestProtectionExport` via `release_check.evaluate() == []`; and (b) the authorised-token run output recorded here verbatim:

```
$ GH_TOKEN=$(gh auth token) python release_check.py
COMPLIANT: main requires ['test (3.11)', 'test (3.12)', 'test (3.13)'], >=1 review, enforce_admins, no force-push/delete
(exit 0)
```

**Python floor change (corrective, documented deviation):** the CI matrix moved from 3.10/3.11/3.12 to **3.11/3.12/3.13** and branch-protection contexts were updated to match (via the same authenticated API PUT, preserving strict + reviews + enforce_admins). Reason: pip-audit run 49019835277 found **42 known vulnerabilities in Pillow 12.3.0** (the newest Pillow installable on Python 3.10), all fixed in Pillow 13.0.0 — which requires Python ≥3.11; Python 3.10 itself reached end-of-life in October 2026. Keeping 3.10 would have meant shipping the genuine-parser requirement (§4) on a knowingly vulnerable decoder. `requirements.txt` now pins `Pillow>=13.0,<14`.

Exact CI run IDs at the final head are recorded in the PR #1 delivery-evidence comment (push + pull_request events). Intermediate failed CI attempts (WS series: golden CRLF manifest, RCM challan fixture, pilot freshness whitelist; consolidated series: docs-check regex self-match run 49002475090, pilot freshness runs 49005696896/49005716311) were diagnosed from job logs, fixed in follow-up commits, and are not hidden.

## 11. Changed files (R9→R10 delta)
Full R9→R10 (`09aa8f8..22367ad`): 36 files +3220/−290. PR #1 delta (`27ad9a2..22367ad`): 29 files +2783/−325. Corrective addendum files: `requirements.txt` (pypdf/Pillow), `branch_protection_export.json` (new), `tests/test_r10_corrective.py` (new), `sample_data/golden_books.csv`, `sample_data/golden_gstr2b.csv`, `sample_data/GOLDEN_SHA256.txt`. Otherwise: `gst_engine.py`, `gst_import.py`, `server.py`, `backup.py`, `app_config.py`, `encryption_check.py`, `ai_worker.py`, `audit_verify.py`, `release_check.py` (new), `pilot_harness.py`, `pilot/synthetic_report.json`, `.github/workflows/ci.yml`, `.github/dependabot.yml` (new), `AGENTS.md` (v1.1), `ENGINEERING_CONSTITUTION.md` (v1.1), `R7_ERRATA.md`, `R8_REPORT.md` (errata), `R9_REPORT.md` (errata banner, R9), `R10_REPORT.md`, tests: `test_r10.py`, `test_r10_directives.py`, `test_r10_corrective.py`, `test_r8_evidence.py`, `test_r9_import.py`, `test_r9_evidence.py`, `test_r7_rollback.py`, `test_backup_r5.py`, `test_eligibility_server.py`, `test_engine_r3.py`, `test_ai_citations.py`, `test_pilot_harness.py`, `test_audit_r4.py`, `test_encryption_audit.py`, `test_xss.py`, `test_auth_r2.py`, `test_r4_security.py`, `test_r6_eligibility.py`, `test_golden.py`, `test_property_gst.py`, `test_api.py` (valid-PDF/JPEG fixture helpers).

## 12. Remaining defects and explicit external gates
1. Live-host encryption attestation — fail-closed until attested on target hardware.
2. Real WhatsApp/email delivery — fake-provider tested only.
3. Genuine authorised portal exports — adapter boundary done, compatibility unproven.
4. Phase 7 (5 partners, 50 workflows, 2 cycles, paid pilot) — not run; synthetic ≠ commercial evidence. TDS/ITR blocked until it passes.
5. QRMP state table re-verification at deployment (`GST-RULES-2026.1`).
6. Audit tamper-evident, not WORM; single-node SQLite (no HA); XLSX first-worksheet subset.
7. PR #1 merge to `main` awaits ≥1 independent approving review (enforce_admins is on; the release author cannot self-approve). `main` currently sits at `27ad9a2` (which already contains the three pre-PR R10 commits disclosed in §1); the remaining R10 commits live on `r10`/PR #1 — deliberately not bypassed.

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
| 1 | Statutory retention (Section 36) — CORRECTED | Exact calendar arithmetic (no day-28 truncation): 72 months from the applicable per-FY annual-return DUE date (`ANNUAL_RETURN_DUE_DATES` incl. notified extensions FY17-18→07-02-2020, FY18-19→31-12-2020, FY19-20→31-03-2021, FY20-21→28-02-2022; stored due date overrides table; DUE stored separately from ACTUAL filed date), max with disposal+1yr proviso, document `retention_until`, legal hold; deletion only **after** expiry date. Boundary tests: exact deadlines per FY, leap/month-end `_add_months`, day-before/on/after sweep (`test_r10_corrective`), plus scheduler/purge/delete preservation (`test_r10_directives` a–d, updated expectations) |
| 2 | Section 16(4)/(5)/(6) — CORRECTED | Explicit filing/evaluation date (`s16_evaluation_date`): actual s.39 filing date threaded at record-filing (always re-evaluated; cutoff drift invalidates approval + reopens, `FILING_DATE_CUTOFF_PASSED`), else intended statutory due date (monthly/QRMP-aware), else fail-closed — never period-end. 16(4) 30-Nov/annual-return-earlier. 16(5) **statutory**: FY2017-18…2020-21 filed ≤30-Nov-2021 inclusive, NO evidence-doc condition (boundary 30-Nov vs 01-Dec per FY tested). 16(6): not-restricted-on-cancellation-ORDER-date test + both windows (16(4) deadline; ≤30 days after revocation ORDER for cancellation-period return), separate order/effective/revocation/filing dates, structured `S16_EXCEPTION` meta validation in `_validate_purpose_meta` + CA substantive stage. 16-test boundary matrix incl. import/ISD channels (`test_r10_directives.TestS16TimeLimitUnit`) |
| 3 | Filename / header injection — CORRECTED | One shared policy (`_safe_upload_filename`) on job evidence, exception evidence, imports, webhook attachments; CR/LF/NUL/C0+C1/DEL/Unicode Cf-Cs-Zl-Zp incl. bidi overrides+isolates rejected, legitimate Unicode preserved; download emits RFC 6266 ASCII-fallback + `filename*`, allowlisted content type, `nosniff`. Wire tests: CRLF `X-Injected`/`Set-Cookie` rejected, quote/semicolon safely encoded, Devanagari preserved + percent-encoded, no injected headers, webhook repeat |
| 4 | Filing-time refresh | Closed in WS1 (§2 above); corrective: filing always re-evaluates at the ACTUAL filing date (§15.1) |
| 5 | Structural validation all purposes — CORRECTED | WS2 purpose binding retained; validation upgraded to genuine pypdf/Pillow parsing+decoding with resource limits (§15.3) |
| 6 | Import/ISD completeness, no generic fallback | Closed in WS2–WS4 (§2 above) |
| 7 | MFA-reset step-up | Fresh password+TOTP/recovery step-up for every reset; another CA also needs distinct second CA approver + reason ≥5 chars; target notified (queued outbox), sessions revoked, re-enrolment mandatory. Tests: no-stepup 403, dual-approval 403/200, staff 403, cross-firm 404, re-enrolment login |
| 8 | Password-change session revocation | Other sessions revoked + audited (`other_sessions_revoked` count); two-session test proves the second session dies |
| 9 | Reset hardening + delivery — CORRECTED | As before (caps, hash-only, role-aware policy, single-use, session revocation) PLUS working delivery: jobless account-security comms dispatch via LEFT JOIN (password **and** MFA-reset notifications), ENC1 payload decrypted **only in memory** at dispatch (stored body stays ciphertext; plaintext-free audit), undecryptable/expired payloads fail closed sending nothing, and **no token is created** unless delivery queues atomically (outbox capacity + key configured) so a token can never supersede an earlier delivered one undelivered. Fake-provider e2e: delivered-token reset completes + replay fails + sessions revoked; key-withdrawn/provider-down/expired dispatches refuse; capacity test proves zero tokens created (`test_r10_corrective` f–i) |
| 10 | Login timing + KDF strength | Dummy v2 hash performs equivalent KDF work for unknown accounts (counting-wrapper test); versioned `v2$pbkdf2-sha256$600000$…` storage, legacy v1 verify retained, transparent rehash on successful login |
| 11 | Destructive-operation controls | Preview endpoint (step-up) issuing 10-minute single-use confirmation token bound to exact scope (firm/jobs/clients), execution requires step-up + matching token (+ distinct second CA for >10-job bulk purge); period bounds validated (incl. future `9999-12` → 422); retention resolver + legal hold enforced first. Tests in §1 rows c–d |
| 12 | PII redaction | Field-aware (bank_account/aadhaar/pan/ifsc/phone/email/token keys…) + patterns for GSTIN/PAN/IFSC/Aadhaar (spaced/hyphenated/bare)/Indian mobiles (+91/spaced/dashed/0-prefixed)/emails/long bank digit-runs; nested structures; money/invoice numbers preserved; only counts recorded (`pii_redaction`). Provider-boundary capture test proves raw PAN/phone/bank absent |
| 13 | Webhook attachments + tenant identity — CORRECTED | Shared filename policy + **genuine parsing** (below) + server-recomputed size/hash before storage/effects; tenant resolved from stored job/communication; per-firm secrets with audited rotate/revoke; **revocation is a tombstone**: resolver returns no credential for a revoked firm (global secret never resurrects it) and production has no global fallback at all (legacy firms must migrate first). Tests: rotated-only-authenticates, revoked authenticates with NEITHER revoked nor global credential (API + resolver unit), production unconfigured → none (`test_r10_directives` k updated, `test_r10_corrective` e) |
| 14 | Callback dedupe | Dedicated `webhook_events` table, PK (provider, firm, event, type), atomic claim, exact equality. Tests: `%`/`_`-bearing ids, substring ids distinct, repeats duplicate, concurrent-claim semantics via unique constraint |
| 15 | Audit chain v2 + checkpoint isolation | New entries chain_version 2 (canonical JSON serialization); v1 verified byte-identically, never rewritten; checkpoints store firm-scoped counts and firm-facing responses mask global volume; scheduler exports external checkpoints to `GST_CHECKPOINT_DIR` (outside DB dir, refused inside it); claim stays tamper-evident only. Also fixed latent missing `audit_checkpoints.firm_id` column (schema+migration) found by these tests |
| 16 | Schema-drift policy | Closed in WS5 (§2 above) |
| 17 | Crash-recovery tests | Fresh-connection promotion + hash + idempotency (WS6) **plus injected `os.replace` failure** marking `original_unavailable` with audit (`test_r10_additional`) |
| 18 | Backup failure cleanup | Guaranteed temp cleanup on write/replace failures; manifest-publish failure removes the published backup (defined handling, code-reviewed) with new injected-failure test proving no backup/temp/snapshot leftovers (`test_backup_r5`) |
| 19 | Warnings-as-errors | CI step is exactly `python -W error::ResourceWarning -m unittest discover -s tests -v`; zero warnings locally (197 tests at corrective head) |
| 20 | Collision-group isolation | Closed (§2 collision row; both-order + different-amount assertions retained) |
| 21 | Protected-main PR discipline — CORRECTED history | See §1 graph + §10 proof: three pre-PR R10 commits reached `main` by direct push before enforce_admins was enabled (disclosed process exception, no PR/review exists for them); from PR #1 onward `r10`-only + PR-only merge with ≥1 independent review; protection proven by committed API export + authorised `release_check.py` output, not by the reporting-only CI step |
| 22 | Governance up to date | `AGENTS.md` + `ENGINEERING_CONSTITUTION.md` now v1.1/R10 with Articles 6.4, 7–14 (retention, §16, purpose evidence, ceremonies, session revocation, PII, destructive controls, PR process, external gates, supply chain); CI docs check validates these substantive topics + README claims (not fixed greps only) |
| 23 | Supply-chain controls | Actions pinned to immutable SHAs (`checkout@11d5960… # v4`, `setup-python@a26af69… # v5`, verified against the GitHub API); `.github/dependabot.yml` weekly github-actions + pip; CI asserts pinning + dependabot presence and runs pip-audit |

Acceptance mapping: (1) P0 closed with API-level tests ✓ · (2) account-security P1 ✓ · (3) destructive ops cannot bypass retention/step-up ✓ · (4) R9 carry-forwards tested ✓ · (5) full suite warnings-as-errors ✓ (197 local) · (6) three-version CI at final head recorded in PR · (7) this report §§1/10/14/15 (exact graph, final SHA/run IDs in PR) · (8) `main` only via reviewed PR — PR #1 open, merge awaits independent review (§12.7), no bypass used for PR commits · (9) no TDS/ITR ✓.

## 15. Owner-audit corrective addendum (supersedes affected §14 rows above)

Independent audit found the first R10 delivery's §16, §36, parser, delivery, webhook-revocation, filename and release-history claims defective. Corrections landed on `r10` in `22367ad` (+ this docs commit), with tests in `test_r10_directives.TestS16TimeLimitUnit` (rewritten boundary matrix) and `tests/test_r10_corrective.py` (new):

1. **Section 16** — explicit actual/intended filing-date basis (fail-closed when unavailable); 16(5) corrected to FY2017-18…2020-21 filed ≤30-Nov-2021 as pure statutory eligibility (no S16_EXCEPTION document condition; CA approval remains the internal filing gate); 16(6) corrected to the cancellation-order non-restriction date + both statutory windows incl. the 30-day revocation-order window, with order/effective/revocation/filing dates modelled separately and structured invoice-bound `S16_EXCEPTION` metadata validation (CA substantive review separate). Filing always re-evaluates at the actual filing date.
2. **Section 36** — exact calendar month arithmetic (31-Dec + 72mo = 31-Dec, deletion only after expiry); per-FY notified due-date table + stored due-date override separate from actual filing dates; proceedings = later of normal deadline and final-disposal + 1 year. Day-before/on/after sweep boundaries tested with patched today.
3. **Parsers** — `_validate_document_structure` now uses **pypdf strict parsing** (all pages resolved, ≤200 pages, encrypted-without-empty-password rejected) and **Pillow full decode** (format must match extension, ≤12000px/side, ≤40Mpx, decompression-bomb warnings fail). Marker/CRC-only fabrications (balanced PDF objects, CRC-valid corrupt PNG IDAT, truncated JPEG with EOI) are rejected for every purpose and at webhook ingest, with zero storage and ₹0 eligibility (API-tested per purpose). Dependencies pinned in `requirements.txt` (`pypdf>=6,<7`, `Pillow>=13,<14` — see the Python-floor note in §10); server fails closed if unavailable. Existing test fixtures regenerated as genuinely valid documents via pypdf/Pillow (`valid_pdf_bytes`/`valid_jpeg_bytes`).
4. **Reset/MFA delivery** — queue LEFT JOIN dispatch for jobless messages; ENC1 decrypted only in memory immediately pre-send (stored ciphertext, provider-bound plaintext only in transit); undecryptable/expired fail-closed with audit and nothing sent; token creation gated on atomic queueability (capacity + key), proven by capacity test (zero tokens minted when outbox full). Fake-provider e2e covers delivered reset completion, replay, session revocation, key-withdrawn refusal, provider failure, expiry refusal, and MFA-notification dispatch.
5. **Webhook revocation** — tombstone semantics + production no-fallback (see §14 row 13).
6. **Filenames** — C1 controls and Unicode Cf/Cs/Zl/Zp (incl. bidi overrides/isolates, ZWSP, soft hyphen) rejected in the shared policy; legitimate Unicode retained; tested at unit, upload, webhook and (existing) download level.
7. **Release history** — §1 graph corrected; three direct-to-main commits disclosed as a process exception from the pre-enforcement period; PR-delta vs full-tree delta distinguished with exact stats.
8. **Protection proof** — committed `branch_protection_export.json` + verbatim authorised `release_check.py` COMPLIANT output (§10); CI release step explicitly reporting-only.

What this validator now proves — and does not: it proves a file parses/decodes as its declared type within resource limits at ingest/verification time. It does **not** prove government authenticity of the document's contents (that remains the CA substantive-review responsibility, recorded separately); hash integrity, structural validity and substantive review remain three distinct stages.
