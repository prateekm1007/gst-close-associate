# R4 defect register — R3 audit findings → closure plan

Base: `98fc153c37dbe8a2f0fc4a2e144ac262e938d668` (R3 HEAD, verified), branch `r4`.
Baseline suite reproduced before modifications (see R4_REPORT for result).

| ID | Directive | Defect (source-verified location to be filled pre-fix) | Fix plan |
|---|---|---|---|
| R4-01 | 1.1 | MFA disable requires password only (`/api/auth/mfa/disable`) | Require TOTP or recovery-code step-up; revoke all sessions; audit |
| R4-02 | 1.1 | `authz_gate` not applied in `do_DELETE` | Universal gate in GET/POST/DELETE |
| R4-03 | 1.2 | Permission matrix enforced per-route, not centrally for every mutation | Central `check_permission` on all mutating job/admin paths; distinct integrity/completeness/substantive/approval steps documented + enforced |
| R4-04 | 1.3 | Security-events leaks `auth-unknown` attempts to every firm | Scope to own firm only |
| R4-05 | 1.3/9.1 | Metrics numerator firm-wide vs staff-scoped denominator | Scope audit metrics by user assignments; single denominator |
| R4-06 | 2.1 | Server passes ALL prior invoices (books+portal) as `prior_period_keys`→claimed (server `_run_reconciliation`) | Distinct prior_book / prior_portal / prior_claimed (approval- or filing-backed) sets; portal-only history never blocks |
| R4-07 | 2.2 | `head_mismatch` falls back to supplier-GSTIN state as POS proxy | Explicit POS required; missing → `POS_UNKNOWN` (not claim-ready); head logic supplier-state vs POS |
| R4-08 | 2.3 | RCM eligible added without MATCHED/validity checks (`gst_engine` RCM branch) | Eligible only when matched, portal valid, no material mismatch/duplicate, payment evidence present |
| R4-09 | 2.4 | Import/ISD reference strings treated as evidence; amounts subtracted from at-risk | Verified-evidence binding (server-side verified docs); separate reported/potential/verified/approved amounts; unsupported amounts stay in at-risk |
| R4-10 | 2.5 | `blocked_credit_flag` alone presented as legal classification | Store category/source/rule-version/reviewer; incomplete classification flagged unclassified |
| R4-11 | 3 | QRMP jobs are generic monthly returns | Distinct M1/M2 PMT-06 (+optional IFF), M3 return prep, quarter-end GSTR-2BQ on 14th; state-category deadlines; GSTIN↔state validation; Asia/Kolkata current period; effective-dated extensions hook |
| R4-12 | 4.1 | Imported file period never validated vs job | Declared-period parsing (JSON meta/retPeriod, payload declaration); mismatch quarantined (409, no ingestion) |
| R4-13 | 4.3 | XLSX reader lacks bomb/entry/row limits | Entry count, compressed+uncompressed size, ratio, row/cell caps |
| R4-14 | 5 | Plaintext backup possible unless `GST_ENV=production`; temp snapshot can leak; `DB_PATH` not env-configurable; checker ignores actual DB path | Encrypted-or-refuse by default (`--allow-plaintext` dev only), temp cleanup in `finally`, `GST_DB_PATH`, checker verifies DB/WAL/evidence paths |
| R4-15 | 6 | Verifiers tolerate empty hashes; checkpoint hash formula drift (endpoint vs CLI); no prefix verification | Fail on empty/mismatched hashes everywhere; unified checkpoint_hash; prefix recompute in server + CLI; tamper/truncation/wrong-hash/restore tests |
| R4-16 | 7 | Webhook substitutes known email when `from_addr` missing; queue claim non-atomic; no provider idempotency key; dead-letter doesn't escalate job | Required verified sender; atomic claim (`processing`+claim token); stable Idempotency-Key; dead-letter escalates job state |
| R4-17 | 8 | Retention sweep absent; deletion leaves evidence files/AI rows; no legal hold | Cascading deletion incl. files + ai_decisions; `legal_hold` block; scheduled retention sweep; idempotent purge |
| R4-18 | 9.1 | Reviewer minutes are audit-gap proxy presented as measured; no explicit task timing | `timing_events` start/stop instrumentation; measured_active vs client_wait vs system_wait separated; proxy labelled |
| R4-19 | 9.2 | AI runs inside reconciliation write transaction; HTTP provider allows http://; no PII minimisation; local mode unlabelled in outputs | AI enrichment moved post-commit (separate tx + scheduler sweep); HTTPS-only; GSTIN/email/phone redaction pre-provider; `ai_provider_mode` labelled; official-source registry citations |
| R4-20 | 10 | CI single-version, no static/security scans | 3.10/3.11/3.12 matrix, ruff (F/E9), pip-audit, docs consistency check; protection contexts updated to matrix job names |

External gates (cannot close in this environment, stated not hidden): live-host encryption attestation (§5), real provider credentials (§7), genuine portal exports (§4.2), Phase 7 CA pilot (§11).
