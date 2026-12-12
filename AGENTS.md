# AGENTS.md — GST Close Associate (version 1.0, R5)

Practical working rules for any human or AI contributor. The binding engineering
constitution is `ENGINEERING_CONSTITUTION.md`; this file is the short version.

## Repository & branches
- `main` is protected (CI `test` matrix + 1 review required). Never work directly on `main`.
- One branch per release round (`r<n>`), cut from the exact previous release SHA.
  Never rewrite history, never force-push. Fast-forward `main` only after CI is green.
- Preserve R1–Rn reports and audit registers; supersede, never edit history.

## Hard rules (financial system)
1. **Deterministic code owns money.** Arithmetic, matching, eligibility gates,
   state transitions and evidence hashes are pure deterministic code (`gst_engine.py`,
   `Decimal`). No LLM output ever enters a financial write path.
2. **AI is bounded.** `ai_worker.py` may explain, extract, draft and propose.
   It has no resolve/approve/file tools — by construction, not by prompt.
3. **No silent eligibility.** Uncertain data (missing IMS/category/POS, unverified
   evidence, duplicates) is conditional/ineligible with structured blockers,
   never claim-ready. Five ITC layers stay separate; layer 5 binds only via a
   CA approval snapshot hash.
4. **Fail closed.** Production startup, backups, and approval gates refuse
   unsafe configurations instead of degrading silently.
5. **Evidence is bytes + hash**, stored server-side, bound to firm/client/job/
   exception, integrity re-checked at verification and retrieval. A string
   reference is not proof.
6. **Tenant isolation everywhere.** Every query is firm-scoped from the server
   session; staff see only assigned clients. Test cross-tenant access on every
   new endpoint, including exports/downloads/evidence.
7. **Tests are the spec for fixes.** Every defect gets a regression test with
   hand-calculated expected values (never derived from the code under test).
   Never weaken an assertion to get green; when a rule legitimately changes,
   update the expectation with the authority cited in the test.
8. **Honest status.** Synthetic fixtures, fake providers, and template AI are
   labelled as such everywhere (reports, UI, package notes). External gates
   (host attestation, real providers, genuine portal exports, CA pilot) stay
   explicitly open until real evidence exists.
9. **Audit everything financial.** Append-only hash-chained audit log; external
   checkpoints; verify after restore.
10. **No scope creep.** No TDS/ITR/other professions until the Phase 7 gate
    (authorised CA data, 50 workflows, 2 cycles, paid pilot) passes.

## How to run
- Demo: `$env:GST_COOKIE_SECURE='0'` (localhost http only) + `python server.py --demo-mode`
- Tests: `python -m unittest discover -s tests` (slow: real TOTP windows)
- Backup: `python backup.py --key-file <outside-data-dir key>`
- Verify chain: `python audit_verify.py --db <db> [--checkpoint <external.json>]`
- Encryption gate: `python encryption_check.py --data-dir ... --db-path ... --encrypted-root ...`
