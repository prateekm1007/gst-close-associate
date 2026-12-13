# Flake and CI-failure ledger (Constitution T-7, C-5)

Every failed CI run / flake gets an entry: owner, root cause, fix, verification.
Widening a retry window or adding a sleep is NOT a root cause and is not used
as a fix. Re-running until green is forbidden (C-5); a red run at a head is
root-caused here before the head is called done.

## FLK-2026-12-13-01 — parallel reset-throttle cap TOCTOU (N-1)

- **Where:** CI push run `49126591255` at `94da331`, job `test (3.11)`, step
  "Run full test suite": `FAIL test_i_parallel_throttle_audit_capped
  (test_r10_corrective8)` — `AssertionError: 0 not greater than or equal to 1`
  (zero `password_reset_throttled` audit rows). The pull_request run at the
  same SHA (`49126596974`) passed all matrix cells; 3.12/3.13 push jobs passed.
- **Owner:** coder (server `_reset_request` throttle path).
- **Root cause (reproduced):** check-then-act across deferred snapshots.
  `_reset_request` read the account/IP/outbox cap counts BEFORE any write
  transaction, so 20 parallel handlers could all observe `_acct < 3`, all
  issue tokens, and none ever take the throttled branch that writes the audit
  row. Reproduced locally pre-fix: 1 of 3 isolated runs failed identically.
- **Fix:** `585a6fe` — `BEGIN IMMEDIATE` before the cap counts in
  `_reset_request`, serializing count-check + issuance/throttle-audit across
  connections (Coder Constitution Art. 4 / constitution.md D-7).
- **Disclosure (C-7):** `585a6fe` also added a transport-level retry loop in
  the test's `hit()` helper. Per direction N-1 ("do not widen retry windows")
  that test retry was reverted in the N-1 commit; the server serialization is
  the sole fix. No assertion was changed.
- **Verification:** test passes alone repeatedly post-fix (4/4 isolated runs
  incl. 2/2 after the retry revert); corrective8 module green; final-head CI
  at `904f377` green on BOTH events (push `49132340577`, PR `49132346477`,
  all matrix cells) — the exact configuration that failed before.
- **Auditor addition (2026-12-13):** the CI log alone does not prove the
  production root cause (the old test joined threads with a 60s timeout and
  never asserted termination or recorded outcomes). Local reproduction
  (1/3 isolated failures pre-fix) plus code inspection (deferred-snapshot
  cap reads in `_reset_request`) establishes the TOCTOU. The test now records
  all 20 outcomes and asserts every thread terminated and every outcome was
  HTTP 200 before querying audit rows; assertions were strengthened, not
  weakened, and no retry window was widened.

## FLK-2026-12-13-02 — Windows TCP RST in raw-socket body-limit test

- **Where:** local full-suite run at the Gate-2/3 checkpoint (299 tests):
  `ERROR test_m_delete_body_bound (test_r10_corrective2)` —
  `ConnectionAbortedError [WinError 10053]` at `getresponse()`.
- **Owner:** test harness (Windows transport under full-suite load).
- **Root cause:** the test sends an oversized DELETE body over a raw socket
  and reads the response while the server closes the connection with unread
  request bytes; on Windows this intermittently surfaces as a TCP RST at
  `getresponse()` instead of the response status line. Load-dependent.
- **Fix:** none in product code (no Gate 2/3 path touches DELETE body
  handling). Not mitigated by retries or sleeps (forbidden as root cause).
- **Verification:** isolated rerun passes; whole `test_r10_corrective2`
  module rerun passes 16/16; Ubuntu CI at `904f377` green on all matrices.
  Status: monitored; if it recurs on CI, treat as a harness defect owned here.

## Historical CI failures (from R10 report §10 record, pre-94da331)

| Run | Cause | Fix |
|---|---|---|
| `49002475090` | Docs-check regex self-match in CI yaml check | `adabbac` |
| `49005696896`, `49005716311`, `49020104108` | Pilot synthetic-report freshness (volatile fields) | Regenerated report / whitelist |
| `49019835277` | pip-audit: 42 CVEs in Pillow 12.3.0 (last 3.10-compatible) | Python floor 3.11 + Pillow >=13 (`df8cd42`) |
| `49028140095`, `49029562123` | Idempotency claim races | `9b3c2a8`, `5be44aa`, `ed76014` |

Owner audit note (2026-12-13, direction N-1): 5 of the last 15 push runs on
`r10` failed. The run IDs above are the ones enumerated to the coder; any
further failing push runs are recorded here as reported by the owner audit
without invented causes.
