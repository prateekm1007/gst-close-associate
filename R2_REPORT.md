# R2 Report — Audit-first hardening, GST correctness, real-world execution

## 1. Baseline and final commit SHAs
- R1 baseline verified at start of R2: `977bfbab69c018ff6e5e26610d1e783be36c8adb` (HEAD check + clean tree, then branch `r2` created; R1 history untouched).
- R2 final commit: HEAD of branch `r2` at delivery (`git log -1`); `main` remains at the R1 SHA. Both branches pushed to GitHub (`prateekm1007/gst-close-associate`).

## 2. Dataset clarification (independent-review §3)
The two figures come from **different datasets and must never be combined**:

| Figure | Dataset | Client / period | Source |
|---|---|---|---|
| CA-approved ITC **₹41,400.00** | `sample_data/purchase_register.csv` + `gstr2b.csv` (9 books / 7 portal rows; matched SI-001 ₹18,000 + DL-102 ₹9,000 + KB-77 ₹14,400) | Acme Retail Pvt Ltd (seeded sample client), Nov 2026 | Layer 5, exists only after CA approval snapshot in `tests/test_api.py` |
| Potential ITC **₹29,859.94** | `sample_data/golden_books.csv` + `golden_gstr2b.csv` (17 books / 13 portal rows, hand-built edge cases) | Synthetic buyer state 27, no client, no approval performed (`ca_approved_itc = null`) | Layer 4, `tests/test_golden.py` |

## 3. Audit of every R1 open defect
| ID | Finding | R2 status |
|---|---|---|
| F1/D-19 | Central transition enforcement incomplete | **CLOSED** (see §4) |
| F2 | Encryption at rest unresolved | **PARTIAL** — encrypted backups + path gate implemented/tested; live-DB volume attestation remains a deployment gate (§5). Real client data must not be accepted until attested on the target host |
| F3 | Production auth gaps (MFA/reset/throttling) | **CLOSED** except MFA backup codes (absent; CA reset path exists) (§6) |
| F4 | Audit tamper-evident, not immutable | **STRENGTHENED** — external checkpoints + independent verifier; still not WORM, not claimed as such (§7) |
| F5 | No real communication execution | **PARTIAL** — provider adapters/queue/webhooks implemented and tested against a fake provider; delivery to a real WhatsApp/email provider is **unverified** (no credentials in this environment) (§8) |
| F6 | GST correctness needs external validation | **PARTIAL** — suite expanded (property invariants, regeneration, rule versioning); genuine portal-export validation with CA firms still pending Phase 7 (§9) |

## 4. D-19 closure evidence
`apply_transition()`/`try_transition()` in `server.py` are now the only paths that change job status (illegal edges raise `TransitionError`; computed transitions refuse illegal edges and stay put). Every transition audits `status_transition`. Terminal guards: closed jobs reject all mutations (409 `JOB_CLOSED`), filed jobs only allow close. Approve is serialized with `BEGIN IMMEDIATE` + fresh status/summary preconditions (`NO_RECONCILIATION`, `ILLEGAL_TRANSITION`). New `tests/test_transitions.py` proves: approve-before-reconciliation 409, close-before-filing 409, record-before-approval 409, staff record-filing 403, filed-job upload 409, closed-job upload/rerun/approve/record/client-reply/request/resolve all 409, concurrent double-approve yields exactly one 200 + one 409. Two further defects were caught and fixed by this work: duplicate-fingerprint exception rows surviving clearing (harness-caught, regression in `test_workflow.py::test_i`), and same-second approval ordering (`rowid` tie-break).

## 5. Encryption verification
Implemented: AES-256-GCM backups (`backup.py`, raw 32-byte key file or PBKDF2 passphrase, per-backup salt/nonce), plaintext backups explicitly warned in manifest, `encryption_check.py` deployment gate (data/backup dirs must be under attested encrypted root; key file inside data/backup dirs = FAIL; plaintext backup present = FAIL), `deploy/ENCRYPTION.md` (key generation/storage/rotation/restore; covers DB+WAL, backups, recovery copies; uploads processed in memory, workpaper endpoint-storage is operator policy). **Tested:** ciphertext contains no plaintext markers (`acmeretail`, `sharmaca` absent), correct key restores a chain-valid DB, wrong key fails with **no output file**, path-separation gate passes/fails correctly (`tests/test_encryption_audit.py`). **Not claimed:** the live SQLite file is not encrypted by the application; volume encryption on the target host is an attestation the operator must make. Gate status: **PARTIAL — do not accept real client data until attested.**

## 6. Authentication test results (`tests/test_auth_r2.py`, 5 tests)
TOTP MFA enroll→confirm→login (independent test-side TOTP computation), wrong code 401, challenge issues no session, replay of accepted code 401; password reset generic-response (no enumeration), token single-use (second use 400), reset revokes all sessions, old password rejected; persistent DB throttling (10 fails → 429, persists across clients); CA session revocation; CA MFA reset recovers lost authenticator. Sessions: 12h absolute + 4h idle expiry, `Secure` cookie flag under TLS, HttpOnly/SameSite=Strict. Remaining: no MFA backup/recovery codes; reset delivery via email provider is an outbox record (provider not wired); throttling is per-email (distributed/IP throttling is deployment-level).

## 7. Audit integrity verification
Hash chain (R1) + DB checkpoints (`POST /api/admin/audit-checkpoint`, CA-only) + standalone `audit_verify.py` (independent recomputation, does not import server code): detects altered rows and deleted rows in tests, checkpoint-vs-database head/count mismatch, and refuses checkpoint files inside the DB directory. Restoration tested: encrypted backup → decrypt → verifier reports chain OK. Reordering breaks the `prev_hash` link checked on every row (verifier logic; alter/delete are the executed tamper tests). Still **not WORM**: an operator with the checkpoint file retained externally can detect tampering, but immutability of storage itself is a deployment control.

## 8. Communications (Rule 7)
Consent gate (WhatsApp blocked 409 without recorded opt-in; Acme seeded opted-in), outbound queue with signed provider POSTs (HMAC, `X-Signature`), delivery/failure/dead-letter after 3 attempts, honest `skipped_no_provider` when unconfigured, inbound webhook with HMAC verification (401 forged), attachment allowlist/size/type validation (422), `event_id` dedupe, and replies feeding the same awaiting-verification path (never resolving). Tested against a fake provider + signed webhooks in `tests/test_comms.py` (6 tests). **Unverified:** real WhatsApp/email provider delivery and real client replies — no credentials exist in this environment; adapters are provider-independent HTTP contracts awaiting a chosen provider.

## 9. GST golden test results
Hand-calculated golden totals unchanged (books ₹79,059.94 / portal ₹57,460.00 / potential ₹29,859.94, §2) plus R2 additions: seeded property tests (determinism/idempotent rerun byte-identical, eligible == independently summed accepted-IMS taxes, evidence present on every blocker, book-ITC invariant), GSTR-2B regeneration scenario (missing→matched, eligible ₹0→₹1,800 hand values), rule-set versioning (`GST-RULES-2026.1` stamped in every summary), and `gstin_registration_status()` explicitly returning `unknown_offline_check_only` (format validity is never presented as registration). Uploads now carry extended fields (IMS, 2B category, cess, POS, RCM/import/ISD, amendments, CN/DN) end-to-end. Still synthetic mappings — genuine portal behaviour requires authorised exports (F6).

## 10. End-to-end workflow results
`tests/test_e2e.py`: QRMP client creation (schedule asserted: GSTR-3B 2027-01-25 hand-derived) → bad-upload 422 → recovery → amount-mismatch exception blocks approval → signed webhook reply → awaiting-verification (resolved=0) → resolve without evidence 422 → resolve with evidence → approve → changed document invalidates approval (record-filing 409) → restore/re-resolve/re-approve → acknowledgement recorded → close. Pilot harness (`pilot_harness.py`, 3 synthetic workflows): completion 3/3, extraction accuracy 7/7 fields, exception precision/recall 1.0 *on synthetic ground truth*, 7.33 interventions/client-period (system counters), reviewer minutes are counter estimates (10/resolve, 15/approve) and labelled as such. **These are synthetic measurements, not Phase 7 results.**

## 11. Changed-file list
`server.py` (transition validator, MFA/reset/throttling/revocation, checkpoints, comms queue+webhook, consent, approvals hardening), `gst_engine.py` (rule-set version, GSTIN status semantics), `backup.py` (AES-GCM), `audit_verify.py` (new), `encryption_check.py` (new), `deploy/ENCRYPTION.md` (new), `pilot_harness.py` (new), `pilot/synthetic_report.json` (new, labelled synthetic), `requirements.txt` (new), `static/app.js|index.html` (MFA login step, deliver-queue button — no redesign), `README.md`, `R2_REPORT.md` (new); tests: `test_transitions.py`, `test_auth_r2.py`, `test_encryption_audit.py`, `test_comms.py`, `test_property_gst.py`, `test_e2e.py`, `test_pilot_harness.py` (new), `test_workflow.py` (+dedupe regression).

## 12. Test count and failures
**57 tests, 0 failures** (`python -m unittest discover -s tests`). R1's 33 all still pass; two behaviour tightenings were made deliberately and are covered by updated assertions (explicit `evidence_ref` required at resolve-time; CA-only filing-acknowledgement recording).

## 13. Remaining defects / open gates
1. **Encryption at rest (live DB/WAL):** deployment attestation pending — gate before real data (F2 partial).
2. **Real provider delivery unverified:** WhatsApp/email adapters tested against a fake provider only (F5 partial).
3. **GST portal semantics unverified against genuine exports** (F6 partial) — needs authorised CA datasets across taxpayer types (monthly/QRMP, IMS-heavy, amendments/regeneration).
4. **Phase 7 not run:** no 50 client-periods, no two cycles, no paid pilot — harness is synthetic-only.
5. MFA backup codes absent; password-reset delivery not wired to an email provider; login throttling per-email only.
6. Audit storage is tamper-evident, not WORM; external checkpoint retention is enforced only by refusal-to-write-locally + procedure.
7. Single-node SQLite; no HA. Approval/lifecycle guards are tested, but chaos/failure injection beyond the covered scenarios (kill mid-transaction) is not systematically fuzzed.

## 14. Updated completion matrix
| Milestone | Status |
|---|---|
| R1 baseline preserved + R2 branch | Complete |
| Phase 1 audit | Complete |
| Phase 2 GST engine (synthetic coverage) | Complete* |
| Phase 2 real-world GST coverage | Pending (Phase 7 data) |
| Phase 3 workflow (D-19 closed) | Complete |
| Phase 4 authentication | Complete (backup codes pending) |
| Phase 4 encryption at rest | **Partial — deployment attestation gate** |
| Phase 5 approval snapshots/evidence | Complete |
| Phase 5 audit integrity (checkpoints) | Complete (not WORM) |
| Phase 6 regression + E2E | Complete |
| Phase 7: 50 workflows / 2 cycles / paid pilot | **Pending — needs authorised CA data** |
| Commercial readiness / TDS-ITR expansion | Blocked until Phase 7 passes |
