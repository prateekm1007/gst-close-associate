# Engineering Constitution — GST Close Associate (version 1.0, R5)

Concise and binding. Where this conflicts with a feature request, this document
wins until amended by a reviewed change that says so explicitly.

## Article 1 — Financial correctness is deterministic
1.1 All monetary arithmetic uses `Decimal`; tax-head comparisons are per-head
(CGST/SGST/IGST/cess never netted). 1.2 One unified eligibility gate decides
claim-readiness for every channel (normal, RCM, import, ISD); verified evidence
never overrides invalid arithmetic, identity, duplicate, cross-period-claim or
other financial blockers. 1.3 The five ITC layers (reported → potential →
evidence-verified → claim-ready → CA-approved) are separate numbers with
invoice-level provenance; CA approval binds an immutable snapshot hash and is
invalidated by any underlying change. 1.4 Rule sets are versioned and
effective-dated (`RULE_SET_VERSION`, calendar extensions); statutory tables
(state categories, due days) live in one place and cite their source.

## Article 2 — Security defaults fail closed
2.1 No default credentials; demo mode is explicit; first CA bootstraps securely
with forced password change + MFA. 2.2 Server-resolved identity only (sessions,
CSRF, RBAC + client assignments, central permission matrix); header/body role
claims are ignored. 2.3 Backups are encrypted by default; plaintext requires an
explicit dev-only flag and is refused in production however activated. 2.4
Encryption at rest for live storage is a deployment attestation verified by
`encryption_check.py` on actual resolved paths (DB/WAL/SHM/evidence/temp/
backups, symlink-resolved, keys never beside data). 2.5 Uploads are size/type/
structure-limited before parsing; bodies are size-limited before reading.

## Article 3 — Evidence and audit integrity
3.1 Evidence = stored bytes + server SHA-256 + firm/client/job/exception binding
+ version + uploader/verifier + retention/legal-hold semantics. 3.2 Four-eyes:
designated high-risk evidence cannot be verified by its uploader; CA-owned
categories are CA-verified. Integrity, completeness, substantive review and CA
approval are separate audited states. 3.3 The audit log is hash-chained;
checkpoints are retained outside the DB and verified by prefix recomputation.
Tamper-evident is claimed; WORM is claimed only if immutable storage is used.

## Article 4 — Bounded AI
4.1 AI tools: explain, extract, draft, propose — nothing else. 4.2 Citations
must resolve to registered official sources (id/version/effective date) or
verified internal evidence IDs; fabricated/unknown/stale citations are rejected
to deterministic fallback + human review. 4.3 HTTPS-only model transport, PII
redacted before provider calls, tenant-scoped context, every decision audited.
Template mode is labelled honestly when no model is configured.

## Article 5 — Honest measurement and claims
5.1 Interventions and time are measured (audit-derived counts, explicit timing
events); proxies are labelled proxies; estimated savings stay null until a real
baseline study. 5.2 Synthetic results are labelled synthetic; external gates
(host attestation, real providers, genuine portal exports, paid pilot) are
never marked complete on code support alone. 5.3 Reports cite exact SHAs, run
IDs and line-level evidence; failures are reported, not hidden.

## Article 6 — Release discipline
6.1 Protected main; CI (test matrix, lint, dependency scan, docs checks) must be
green; releases cut from exact SHAs on release branches; history never rewritten.
6.2 Golden fixtures are checksummed; expected values are hand-derived and
changes require cited authority. 6.3 No expansion (TDS/ITR/new professions)
until the Phase 7 real-world gate passes.
