# R1 Engineering Report — GST Close Associate

## 1. Current commit SHA
- Audit baseline (pre-change): `61bce7e5eb3c03bfbe132008ca41a4619bdd591c`
- R1 implementation commit: see `git log -1` (this report is committed with the R1 changes; the post-R1 SHA is the HEAD at delivery). Working tree was clean after the baseline commit; no VCS existed before R1 (defect D-28).

## 2. Source-code audit report
`AUDIT_R1.md` — full Phase 1: repository inventory, endpoint-by-endpoint request→DB trace, tenant/approval/audit inspection, independent test execution, independent hand-reproduction of the sample reconciliation (books ₹91,800 / portal ₹68,400 / matched ₹41,400 — agreed with engine), and defects with exact file:line locations.

## 3. PASS/FAIL/UNKNOWN matrix (post-R1)
| Component | Baseline | Post-R1 | Evidence |
|---|---|---|---|
| Sample reconciliation totals | PASS | PASS | Independent recalc + unchanged golden totals |
| GSTIN format+checksum | PASS | PASS | `gst_engine.validate_gstin`; still not registration proof |
| Parameterised SQL | PASS | PASS | No formatted SQL introduced |
| Authentication/sessions/CSRF | FAIL | PASS (demo-grade) | PBKDF2, httpOnly sessions, CSRF on all mutations; forged-header test → 401 |
| RBAC + client-level access | FAIL | PASS | Server-resolved role; staff assignments enforced (Northwind → 404) |
| Client-reply evidence rule | FAIL | PASS | Reply → `awaiting_verification`, never resolved; resolve needs evidence_ref (422 without) |
| Hard-blocker override | FAIL | PASS | HARD_BLOCKERS rejected even with override+note (409) |
| Approval↔data binding | FAIL | PASS | Immutable snapshot + package hash; data change invalidates; filing re-verifies hash |
| Audit integrity | FAIL | PASS (tamper-evident) | SHA-256 hash chain + `verify_chain`; concurrency test keeps chain valid. Not WORM storage |
| Upload validation | FAIL | PASS | Size cap (413), extension/header/NUL/path checks (422), demo-tested |
| GST model: IMS, 2B categories, CN/DN, amendments, RCM, import, ISD, cess, POS, recipient GSTIN, cross-period dup | FAIL | PASS (rule-encoded) | Golden dataset hand totals match; portal-export semantics still need CA validation (Phase 7) |
| Five-layer ITC separation | FAIL | PASS | book/portal/recon/potential/ca_approved (layer 5 only from valid snapshot) |
| QRMP schedules | FAIL | PASS (computed dates) | `filing_schedule` tests: monthly 11th/20th; QRMP 25th + IFF 13th |
| Idempotency / duplicate events | FAIL | PASS | Idempotency-Key replay + payload-conflict 409; client-reply event_id dedupe |
| Exception ageing/escalation | FAIL | PASS | Identity preserved across reruns; age_days + escalated_to in API/UI |
| Retry/recovery | FAIL | PASS | attempt_count/last_error; retry-reconciliation resumes from stored docs (tested) |
| Concurrency | FAIL/UNKNOWN | PASS (tested, single-node) | WAL + busy_timeout + BEGIN IMMEDIATE; 4 concurrent reruns 200, chain valid |
| Encryption at rest | FAIL | **FAIL (unchanged, documented)** | Deployment control: encrypted volume/media required; in-app field encryption not implemented |
| Encryption in transit | FAIL | PASS (supported) | Optional `--tls-cert/--tls-key` TLS in server; terminator deployment still required |
| Backup / retention / deletion | FAIL | PASS (basic) | `backup.py` + SHA-256 manifest (live-tested); CA-only client deletion + closed-job retention purge |
| Phase 7 real-world pilot (50 workflows × 2 cycles) | UNKNOWN | **UNKNOWN (blocked)** | Requires authorised CA-firm datasets; not fabricatable in this environment |

## 4. Defect register (ranked, post-R1 status)
Critical D-01 forged header auth → **FIXED** (removed; 401 tested). D-03 note-only resolution → **FIXED**. D-04 hard override → **FIXED**. D-05 unbound approval → **FIXED** (snapshot+hash+invalidation). High: D-02 auth/session/CSRF/TLS → **FIXED** (demo-grade). D-06 upload validation → **FIXED**. D-08 client-level access → **FIXED**. D-09 audit integrity → **FIXED** (hash chain; WORM still recommended). D-11 cess → **FIXED**. D-16 uncertain→eligible → **FIXED** (conditional buckets). D-22 exception identity → **FIXED**. D-25 low-confidence auto-book → **FIXED** (held for verification). Medium: D-12 doc types → FIXED. D-13 IMS/2B/RCM/import/ISD/amend/QRMP → FIXED (rule-encoded). D-14 POS/recipient → FIXED. D-15 cross-period dup → FIXED. D-18 per-head symmetry → FIXED. D-19 transitions → **PARTIAL** (centralised status compute in rerun + explicit gates; some direct UPDATEs remain in upload/resolve paths, now guarded). D-20 idempotency → FIXED. D-21 concurrency → FIXED (single-node). D-23 QRMP → FIXED. D-24 versioning/diff → FIXED (document versions, recon_runs, changes_since_previous). D-29 CSV formula injection → FIXED (cell neutralisation + export test). D-10 audit gaps → FIXED (exports + failed approvals/logins audited). Low: D-27 coverage → FIXED (33 tests). D-28 VCS/backup → FIXED (baseline commit; backup.py). **Remaining FAIL:** encryption at rest (deployment control, honestly open).

## 5. Changed files
`gst_engine.py` (rewritten, Phase 2), `server.py` (rewritten, Phases 3–5), `static/app.js` (session login/CSRF/evidence/approval UI), `static/index.html` (login card, logout, QRMP, retry), `README.md`, `AUDIT_R1.md` (new), `R1_REPORT.md` (new), `backup.py` (new), `sample_data/golden_books.csv` + `golden_gstr2b.csv` (new), `tests/test_api.py` (auth-aware rewrite), `tests/test_engine.py` (+regression/schedule tests), `tests/test_golden.py` (new), `tests/test_security.py` (new), `tests/test_workflow.py` (new), `.gitignore` (new).

## 6. Tests added and results
**33 tests, all passing** (`python -m unittest discover -s tests` → Ran 33, OK). Baseline was 10. Added: 3 permanent pre-R1 regression tests (portal-ITC undercount, TAX-vs-AMOUNT mismatch, “Supplier” extraction) + QRMP/monthly schedule tests; 5 golden-dataset tests; 6 security tests (forged header, bad credentials, CSRF, cross-tenant on 9 endpoint variants incl. exports/delete, staff client-level restriction, upload validation); 8 workflow tests (hard-blocker override, evidence-required, idempotent follow-up + key-reuse 409, duplicate client-reply event, approval binding+invalidation, retry recovery, 4-thread concurrent reruns + chain validity, CSV export + formula-injection). No test was weakened: the one behavioural change (client-reply no longer resolves) made tests *stricter*, with the resolution count asserted = 0.

## 7. Realistic GST fixture results (hand-calculated, golden dataset)
17 book rows / 13 portal rows covering cess, CN/DN, amendment-supersession, IMS pending/rejected, 2B unavailable/reversal, RCM-unpaid, import, ISD, POS mismatch, recipient mismatch, cross-period duplicate, rounding (₹5,999.94 vs ₹6,000 within tolerance) and per-head asymmetry. Hand totals: **books ₹79,059.94 · portal ₹57,460.00 · potential eligible ₹29,859.94 · at-risk ₹29,400.00**; engine matches exactly. ca_approved_itc = null from the engine (layer 5 exists only after a CA snapshot, verified in test_api: ₹41,400.00 on the sample story after approval, null again after invalidation).

## 8. Security test results
Forged `X-User-Email` with no session → 401 on jobs/me/metrics. Wrong/unknown credentials → 401 (also rate-limited in-memory after 10/min). Mutation without/bogus CSRF token → 403. Staff session + forged CA header + `role` in body → still 403 on approve. Patel-firm session → 404 on Sharma job detail, package JSON **and CSV**, upload, rerun, client-reply, approve, resolve, client DELETE. Staff (Acme/Verde only) → 404 on Northwind job read and mutation. Uploads: >2 MB → 413; `.exe` → 422; CSV without `invoice_no` header → 422; path traversal filename → 422; NUL bytes → 422. Live-server smoke confirmed the same codes against the real process.

## 9. Remaining limitations (not hidden)
Encryption at rest not implemented in-app (deployment control required). TLS is supported but a cert/terminator must be deployed; cookies should get `Secure` behind TLS. Password reset, persisted login throttling, and MFA are absent. Audit is tamper-evident (hash chain), not WORM. Single-node SQLite (concurrency-tested, not HA). WhatsApp/email are queued drafts, no provider sending. No GST-portal submission — acknowledgement recording only, explicitly not claimed as filing. Invoice extraction is text/CSV only (no scanned-PDF OCR). GST category/IMS/QRMP rules are encoded from the directive's categories and **must be validated against genuine GSTR-2B/IMS exports with CA partners** before pilot reliance. Phase 7 (50 client-periods × 2 cycles, paid pilot) has not been run — it needs authorised firm datasets.

## 10. Completion checklist
- [x] Phase 1 audit with SHA, inventory, endpoint trace, defect register (AUDIT_R1.md)
- [x] Phase 2 engine: IMS, 2B categories, snapshots/runs, amendments, CN/DN, RCM, import, ISD, recipient/POS, doc-type keys, cross-period dup, cess, tolerances, QRMP, five-layer ITC, Decimal-only
- [x] Phase 3 workflow: legal states, idempotent reruns, document/run versions, retry+recovery, duplicate-event prevention, stable exception identity + ageing/escalation, evidence-required resolution, immutable snapshots + invalidation on change
- [x] Phase 4 security: real auth, server-resolved firm, RBAC + client assignments, sessions, CSRF, upload validation, audit hash chain, backup, retention/deletion, cross-tenant tests on every endpoint family — except encryption at rest (deployment control, open)
- [x] Phase 5 approval/evidence: books-vs-2B, IMS, CN/DN treatment, buckets, outstanding questions, source documents, run diff, package-hash binding, hard blockers non-overridable, acknowledgement-only filing recording
- [x] Phase 6 testing: golden dataset, regressions retained, forged identity, approval bypass, concurrency, recovery, duplicate events, export correctness — 33 passing
- [ ] Phase 7 real-world validation: blocked on authorised CA-firm datasets + two GST cycles + paid pilot. **Do not expand to TDS/ITR until this passes.**
