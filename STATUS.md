# STATUS — GST Close Associate (R10 / PR #1)

verified_code_head: 904f377 (runtime code; CI below binds to it) · report_commit: this STATUS commit on top of governance + N-1..N-4 commits (final SHA in PR evidence comment) · Branch: r10 · Generated: 2026-12-13 (numbers from tools/evidence.py output at generation)
CI at head: push 49132340577 success | pull_request 49132346477 success (all matrix cells at code head 904f377; final-head run IDs in PR evidence comment)
Tests: collected=314 passed=314 isolation_check: 314/314 passed alone (tools/isolation_check.py --jobs 4, 898.5s) suite_time=1490.8s (local full run at 585a6fe) baseline=284 (TEST_COUNT_BASELINE.txt, CI-enforced)
Threads (GraphQL): total=42 resolved=42 unresolved=0

## Closure matrix

| Finding | Commit | Test id(s) | Before -> after | Status | Residual |
|---|---|---|---|---|---|
| Gate 1 retention ownership | 405bff9 | test_r10_corrective9 a-f | parent lock released mid-delete -> Phase A/B intents, locked recheck | closed | final-head CI re-confirms |
| Gate 2 legacy reset link | 94da331 | test_r10_corrective10 a-d | pwreset: LIKE promoted forged rows -> genuine-link only | closed | none known |
| Gate 3 webhook readiness | 94da331 | test_r10_corrective11 a-e | key-length only -> every enc1 authenticated | closed | none known |
| Gate 4 E2E genuine loop | 10b9c94 | test_e2e_loop.test_a | manual job/template AI/override -> scheduler job, fake HTTP AI, no override | closed | synthetic only |
| Gate 5 baseline 284 | 10b9c94 | CI docs check | floor 254 vs claimed 284 -> TEST_COUNT_BASELINE.txt enforced | closed | none |
| Gate 6 Rule 37 | 585a6fe | corrective12 a-f,o | unimplemented -> proportionate reversal + re-avail | partial | tracked regime; s.50 interest not computed; normal channel |
| Gate 6 receipt 16(2)(b) | 585a6fe | corrective12 g-m,o | unimplemented -> hard/proportional receipt gate, all channels | partial | tracked regime; untracked labelled NOT_TRACKED |
| Gate 6 QRMP table | 585a6fe | corrective12 n | static table -> Rule 61(6) re-verified incl. UTs, tested | closed | re-verify per release |
| N-1 CI 3.11 failure | 585a6fe + docs/flakes.md | corrective8 test_i | push 3.11 FAIL (0 audits) -> BEGIN IMMEDIATE cap serialization | closed | see flakes FLK-01 |
| N-2 test isolation | this round | 4 named tests alone + tools/isolation_check.py | numbered coupling -> self-contained fixtures | closed | full isolation run: see Tests line |

## Gate 1-3 audit evidence (N-5)

Retention (Gate 1). Invariant: no file or metadata is deleted without (a) a durable
deletion intent committed first and (b) a locked re-read of job + statutory dates
immediately before unlink. Locks: entry points own txns (`_entry_takeover`, server.py);
`_purge_one_file` asserts no caller txn (server.py:2367). Ordering per file: Phase A
intent commit -> Phase B BEGIN IMMEDIATE -> recheck -> unlink -> row delete ->
intent done -> audit -> COMMIT. Crash phases recover idempotently; orphan (missing
job) intents fail closed retained. Sibling sweep (every deletion path, same protocol):
retention_sweep evidence loop (server.py:2583), _delete_job_data evidence+originals
(2535/2540) called from sweep (2590), bulk purge POST (3777), DELETE /clients (5021).
Tests: test_r10_corrective9 a-f (both race orderings vs _delete_job_data, per-class
unlink injection, crash-after-unlink, orphan, both API call sites) + corrective8 a-e.

Legacy reset migration (Gate 2). Invariant: msg_type=password_reset is granted only
to rows linked to a genuine password_resets record (16-hex token-hash prefix +
same firm + recipient email) with full payload-token verification where decryptable;
the pwreset: marker alone proves nothing; unverifiable rows stay ordinary. Dispatcher
re-binds token->user->firm+recipient+expiry+single-use before sending. Tests:
test_r10_corrective10 a-d (forged/tampered stay ordinary; genuine migrates+dispatches;
unbound recipient refused) + corrective8 test_f spoofing retained.

Webhook readiness (Gate 3). Invariant: production starts only if a 32-byte key is
configured AND zero active plaintext credentials remain AND every active enc1:
credential authenticates under that key; tombstones excluded and never resolve.
Migration (plaintext->enc1) runs before the check; values never audited/logged.
Tests: test_r10_corrective11 a-e (correct/wrong/tampered/malformed/missing key,
tombstones) + corrective8 test_g.

## Extraction plan (N-4; no refactor in PR #1)

Quality baseline: server.py 5235 lines, do_POST 1260 lines, gst_engine.reconcile 762
(quality_baseline.json; CI ratchet fails on growth). Post-merge extraction order:
1) split do_POST by action group (auth/jobs/clients/admin/comms) into handler
methods, one group per commit with full-suite proof; 2) split reconcile channel
evaluators (import/ISD/normal) in gst_engine; 3) fold test_r10_corrective* naming
into component modules (T-6) after merge. Ratchet values only decrease via reviewed
refactor commits that update quality_baseline.json with the extraction note.

## Known gaps

- Gate 6 tracked regime: receipt/payment enforcement requires the new register fields;
  datasets without them are labelled NOT_TRACKED (visible, not silent). No GRN/payment
  ledger UI; Rule 37 interest (s.50) flagged in exceptions, not computed; Rule 37
  applies to the normal channel (receipt gate applies to all channels).
- T-3 is an OPEN performance requirement: budget <=240s/1vCPU vs measured 1490.8s
  local full run (1298s on CI 3.11 at 94da331). Longest isolated tests are dominated
  by TOTP-window wall-clock waits (corrective2 statutory-dates 218s, corrective5
  concurrent-claims 121s in isolation timings). Clock injection is tracked under
  Follow-ups; T-3 is NOT declared satisfied because the suite eventually passes.
- External gates open: host encryption attestation, real provider delivery, genuine
  portal exports, Phase 7 CA pilot (TDS/ITR blocked until it passes).

## Not verified

- Codex review at final head: requested, no response captured (usage limit recorded
  previously). NOT VERIFIED — not an approval.
- Independent approving review of the exact final head: outstanding (second account).
- Python 3.11 local execution: unavailable on this host; covered by CI matrix.
- tools/isolation_check.py full run: completed 314/314 (see Tests line). Not run: per-test isolation on Python 3.11 (CI matrix covers whole-suite there).

## Follow-ups beyond N-1..N-5 (explicitly out of this round's scope)

- N-6: shared sink fuzz test (D-5 hostile set per sink) + shared PII/redaction fuzz
  test (wire-level) + `docs/open-legal-questions.md` (Part VI items not assigned in
  N-1..N-5; numbered here so they are tracked, not hidden).
- T-3 clock injection: replace TOTP-window wall-clock waits with an injected clock
  step across auth-heavy tests; target measured suite <=240s on 1 vCPU.
- T-6: fold `test_r10_corrective*` module names into component modules after merge.

## Deviations

- Pre-PR direct pushes to main (df211dd/99c5e5f/27ad9a2) before enforce_admins: disclosed
  in docs/history/R10_REPORT.md section 1; history never rewritten.
- Round-8 test transport retry added in 585a6fe, reverted under N-1 (no widened windows);
  server fix is the root-cause fix. See docs/flakes.md FLK-2026-12-13-01.
- Owner governance commits pushed directly to r10 (5947403/33877de/fee6cad) during round 8,
  integrated by merge 5fce76a; nothing overwritten.

## Reproduce

- Full suite: python -W error::ResourceWarning -m unittest discover -s tests -v
- Isolation: python tools/isolation_check.py --jobs 4 --timeout 600
- Evidence: python tools/evidence.py
- Ratchet/docs: CI steps "Documentation consistency check" + "Complexity ratchet"
- Protection: GH_TOKEN=... python release_check.py (UNVERIFIED is not a pass)
- History: docs/history/R10_REPORT.md (superseded by this STATUS.md as current state)
