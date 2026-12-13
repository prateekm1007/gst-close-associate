> **SUPERSEDED (2026-12-13):** This file (CODER_CONSTITUTION.md v1.0) is superseded as
> the canonical execution constitution by `constitution.md` v2.0 at the repo root,
> which incorporates its unique safeguards (transaction ownership, durable deletion,
> authenticated cryptographic readiness, scheduler-driven end-to-end tests, honest
> reporting). Retained for history only — new work follows constitution.md.

# Coder Constitution — Engineering Execution and Delivery
Version 1.0 · GST Close Associate · Binding for every human and AI contributor

**STATUS: MANDATORY PRE-CODE READ**

No implementation, refactor, migration, test edit, dependency change, CI edit, or release action may begin until the contributor has read this entire document, AGENTS.md, and ENGINEERING_CONSTITUTION.md. A coder who has not read them must stop and read them first.

This document is deliberately about execution quality. ENGINEERING_CONSTITUTION.md remains the repository's domain constitution for financial correctness, GST rules, security, evidence, retention and release requirements. This document adds the working discipline needed to implement those rules correctly. It does not weaken or replace them.

---

## Article 0 — Authority, precedence and stop-the-line

0.1 Apply the following precedence:

1. Applicable law, binding regulatory requirements and verified official directions.
2. ENGINEERING_CONSTITUTION.md for product, financial, legal, evidence and security invariants.
3. This Coder Constitution for engineering execution, tests, architecture, automation and proof.
4. AGENTS.md for the operational summary and repository workflow.
5. A feature request, issue description, coder plan, reviewer comment or convenient implementation.

0.2 If two requirements appear inconsistent, do not choose the easier interpretation. Stop the affected change, identify the exact conflict and request an authoritative resolution through the project workflow. Never silently reinterpret a statutory or financial rule.

0.3 Stop immediately when a proposed change could destroy, shorten, detach or misclassify statutory evidence; change a financial amount or eligibility result; bypass CA approval; disclose tenant data; weaken authentication; lose an idempotency receipt; or make a production migration irreversible without a recovery plan.

0.4 A green test suite is evidence that the tested assertions passed. It is not proof that the system is correct, legally complete, secure, deployable or commercially validated.

## Article 1 — Mandatory reading before every coding task

1.1 Read these documents in full, in this order:

1. AGENTS.md.
2. ENGINEERING_CONSTITUTION.md.
3. CODER_CONSTITUTION.md.

1.2 Then inspect the current task and the live repository state:

- Confirm repository, branch, exact local and remote HEAD SHAs, PR number, base SHA, merge status, ahead/behind state and working-tree state.
- Read the current release report and the relevant roadmap or issue acceptance criteria.
- Inspect the complete implementation paths and tests that own the affected behaviour. Follow every caller, helper, migration, scheduler route, API route and filesystem/provider side effect touched by the change.
- Inspect current CI runs and review threads for the exact HEAD. Distinguish a comment, a resolved thread, an automated review and an independent approving review.
- Read current files from the repository. Do not rely on a past chat summary, old report, stale commit message or prior branch snapshot as proof of current code.

1.3 Do not start coding until the contributor has produced a short **Execution Contract** containing:

- The user-visible outcome and precise acceptance criteria.
- The current defect or missing capability, reproduced or demonstrated from current code.
- Financial, statutory, security, tenancy, data-retention and workflow invariants that must not change.
- The exact code paths, schema, migration, scheduler and external side effects involved.
- Positive, negative, adversarial, concurrency and recovery cases to test.
- The intended files to change, and files deliberately not to change.
- The rollback, retry or recovery strategy for persistent data and external side effects.

The contract is an engineering control, not a lengthy planning exercise. Keep it short enough to expose assumptions and complete enough to prevent coding against an incomplete understanding.

1.4 Re-read this constitution at the start of every new round and whenever the task changes materially. A prior acknowledgement does not authorise a contributor to skip the current task's code inspection.

## Article 2 — Optimise for correct outcomes, not visible activity

2.1 The objective is a dependable, unattended GST-close workflow with a clear professional-review boundary. Optimise for correctness, completion, recoverability, usability and measurable reduction of repetitive CA-firm work.

2.2 Do not optimise for commit count, number of files, number of agents, number of stages, test count, code volume or apparent sophistication. None is a product outcome.

2.3 Prefer the smallest coherent change that fixes the root cause. Do not add a new framework, abstraction, service, queue, state, rule table, configuration setting, dependency or workflow stage unless it solves a demonstrated problem that the existing architecture cannot solve cleanly.

2.4 Before adding a stage or component, state:
- What failure or user cost does it remove?
- Why can an existing stage not own the responsibility?
- What new state, migration, retry path, monitoring and maintenance burden does it add?
- How will its value be measured?

If the answer is not concrete, do not add it.

2.5 Finish one defined gate before opening the next. Do not report a partially implemented task as complete because its main code path exists or its local unit tests pass.

2.6 Keep the system lean. Remove duplicate logic, dead paths, stale flags and unsupported claims when safe. Never remove a control merely because it makes the happy path slower.

## Article 3 — Responsibility boundaries are architectural invariants

3.1 **Deterministic code owns financial truth.** Decimal arithmetic, tax-head handling, invoice matching, duplicate detection, GST eligibility, reversals, retention, workflow transitions, approval validity and filing-state changes must be deterministic and testable.

3.2 **AI is bounded by capability, not by prompt.** AI may explain, extract, draft and propose. It must not directly resolve exceptions, decide ITC eligibility, change financial facts, clear blockers, approve a return, file a return or change statutory dates. Do not give an AI tool a capability that would let it cross this boundary.

3.3 Model output is untrusted input. Validate schema, citations, confidence, size, tenant scope and allowed actions. Invalid, missing, fabricated, stale or unavailable output must fall back to a clearly identified deterministic path and/or human review. It must never silently become a financial fact.

3.4 A client reply, uploaded document, provider callback, AI suggestion or staff note is not a CA decision. Evidence receipt, byte integrity, substantive review, exception resolution, financial eligibility and CA approval are distinct states.

3.5 CA approval must bind the exact immutable calculation/data snapshot. Any relevant underlying change must invalidate or block that approval through one deterministic path. A test must prove this behaviour, not merely assert an approval row exists.

## Article 4 — Transaction ownership and concurrency

**This article is a release-critical rule.**

4.1 Every database function must make transaction ownership explicit. Its contract must say whether it:
- owns the connection and transaction;
- is called inside a caller-owned transaction and must not commit or roll back it; or
- is an entry point that deliberately takes ownership using a documented boundary.

4.2 A helper receiving a caller-owned connection must never commit, roll back, or otherwise release the caller's transaction unless its explicit contract transfers ownership. Never infer ownership solely from whether a connection happens to report an open transaction.

4.3 Never hide transaction boundaries inside reusable helpers. Do not nest helpers that independently commit when the parent relies on a lock or atomic transaction across later operations. If a helper requires no open transaction, assert that precondition and make the caller release its transaction deliberately.

4.4 For SQLite cross-connection serialization, use the database's transaction/locking semantics, such as BEGIN IMMEDIATE, consistently. A process-local mutex is not a substitute for database-level coordination across processes or connections.

4.5 A critical recheck and the destructive write it protects must share the required lock. The protected interval must include the final read of the current record, statutory dates, legal hold and eligibility to perform the side effect. A cached earlier eligibility result is only a hint; it is never final authority.

4.6 Every transaction must have explicit success, failure and rollback behaviour. No exception path may leave an unexpected open transaction, release a lock early, or cause later requests/tests to inherit a lock. Resource cleanup belongs in finally-safe code.

4.7 Concurrency tests must use separate real database connections. Use deterministic barriers/events or explicit lock acquisition to position the race. A sleep-only test is insufficient proof of a race. Join worker threads and release locks in finally blocks before making assertions.

4.8 Test both possible serialisation orders. Prove exactly which operation wins, what persists, and why. Test the outcome after reopening the database through a fresh connection.

## Article 5 — Filesystem effects and durable deletion

5.1 Database transactions and filesystem operations are not one atomic transaction. Treat every file write, rename, unlink, backup, checkpoint and package publication as a crash boundary.

5.2 Before a destructive filesystem effect, persist a durable intent that records the identity, tenant, parent object, file class, storage path, operation phase and audit context. Never perform a destructive file action without a recoverable record of what is being done.

5.3 Revalidate statutory retention, legal hold, parent existence and authorisation under the required database write lock immediately before unlinking or making another irreversible change. A statutory extension committed before that final locked check must win.

5.4 A file deletion is not complete until both the physical file and the correct metadata state are reconciled and the durable intent is marked complete. A missing parent must fail closed and be recorded as an orphan/recovery condition; it must not become a shortcut around retention.

5.5 If unlink, rename, write, fsync or publication fails, do not delete the metadata as if the operation succeeded. Persist a retryable failure state, retain the evidence record, and let the scheduler recover it. Never silently swallow a filesystem exception on a path that then deletes the corresponding database rows.

5.6 Recovery must be idempotent across every crash phase:
- intent committed, file and row still present;
- file removed, database row still present;
- database state committed, completion marker present;
- operation interrupted by a statutory extension;
- storage unavailable or permissions denied;
- parent record missing or inconsistent.

5.7 Apply the same deletion guarantees to every stored file class and every deletion entry point: evidence, imported originals, job deletion, bulk purge, client deletion and scheduled retention. Proving the evidence-only sweep path does not prove imported originals or client deletion safe.

5.8 The parent object must not be deleted while any protected file row, pending deletion intent, failed deletion intent or unverified storage item remains. Any exception must be explicitly designed, audited and tested; no default cascade may erase the recovery evidence.

5.9 Keep the single statutory-retention resolver authoritative. Do not duplicate or approximate statutory deadline logic in an API, scheduler, bulk operation or test helper.

## Article 6 — Idempotency, outbox and semantic identity

6.1 A caller-provided idempotency key identifies a request for duplicate suppression. It is untrusted data. It must never grant authority, identify a privileged operation, select a message class, authenticate a sender or prove that a business event genuinely occurred.

6.2 Event IDs, request headers, filenames, message bodies and user-supplied metadata are not proof of semantic type. Privileged operations must use server-controlled, typed records created only by the authorised issuance path.

6.3 For security-sensitive messages, the dispatcher must validate the server-controlled type and bind the payload to the correct tenant, recipient/account, token record, expiry and single-use state. A matching prefix or substring is never enough.

6.4 Legacy migrations must not promote old records to a privileged type based only on caller-controlled markers. Require a genuine database linkage and verify the payload relationship wherever possible. Unverifiable records remain ordinary or quarantined; never route them to a privileged handler.

6.5 Persist idempotency ownership before side effects. Use unique constraints, ownership tokens/fencing and durable receipts. A stale worker must not overwrite a newer worker's result. A content-hash coincidence is not proof that a particular request created a record.

6.6 Distinguish exactly-once database effects, at-least-once external delivery and provider acknowledgements. Do not claim exactly-once delivery when the external provider cannot guarantee it. Use idempotent provider references and reconciliation for uncertain outcomes.

6.7 On lock, database or receipt-store failure, fail visibly and safely before side effects or return a retryable status. Never convert an unknown outcome into a successful duplicate or a false delivery confirmation.

## Article 7 — Migrations and cryptographic readiness

7.1 Every migration must be deterministic, idempotent, observable, restartable and safe against partial completion. Run it twice in tests and prove the second run does not corrupt or alter the result.

7.2 Never use a broad except-and-continue around a schema or security migration. Migration errors must be surfaced. If a migration cannot safely complete, refuse the relevant startup/operation and preserve the old data.

7.3 Validate legacy rows before promoting them to a new schema meaning. Preserve tenant, parent, recipient, token, status and provenance relationships. Do not infer a privileged type from a text marker.

7.4 For encrypted data, the presence and byte-length of a key do not prove readiness. Authenticate/decrypt every active encrypted record using the configured key during the relevant readiness check. Wrong keys, malformed envelopes, failed authentication tags and corrupt ciphertext must fail closed.

7.5 Preserve revocation tombstones. Migration must never resurrect revoked credentials, restore an unsafe global fallback, or silently replace a credential that users still rely on.

7.6 Do not log keys, reset tokens, raw webhook credentials, decrypted payloads or personal data. Audit identifiers and outcomes, not secret values.

7.7 Test fresh install, upgrade from representative legacy schemas, partial migration, retry, wrong key, tampered ciphertext, missing key, revoked records and post-migration operation.

## Article 8 — GST rule correctness and source discipline

8.1 No GST rule is implemented from memory, a blog summary, an LLM answer or a coder's assumption. Identify the applicable Act, rule, notification, circular or official portal guidance; verify effective dates and transitional provisions.

8.2 Record the source, version/effective date, affected scenarios, interpretation and any unresolved ambiguity. Where the official sources conflict or the application is uncertain, fail closed and require CA review.

8.3 Test rules at invoice level and tax-head level, including boundary dates, partial values, amendments, credit/debit notes, reversals, re-availment, partial receipt/payment and inter-period effects as relevant. Use hand-calculated expected values independent of the code under test.

8.4 A document can prove that a document was received and its bytes have not changed. It does not by itself prove authenticity, delivery of goods/services, payment, legal eligibility or CA substantive review. Model each required assertion explicitly.

8.5 Preserve distinct ITC layers and blockers. No generic evidence, AI explanation, manual note, matching score or override convenience may silently elevate reported or potential ITC into claim-ready or CA-approved ITC.

8.6 Known gaps in reports are not automatically current facts. Recheck the actual current code and official authority before marking a gap open or closed. In the R10 audit history, Rule 37's 180-day non-payment treatment and the Section 16(2)(b) receipt-of-goods/services condition were explicitly listed as gaps; do not claim either is complete until current implementation and source-backed regression tests prove it.

8.7 Re-verify date-sensitive state tables, return calendars, QRMP obligations and portal formats against current official sources before release. A version label without source verification is not evidence of correctness.

## Article 9 — End-to-end AI loop must be real

9.1 The product objective is an unattended operations loop, not a collection of disconnected endpoints. Routine initiation, retries, communications, reconciliations, recovery and checkpoint work must run through the production scheduler/worker entry points. Manual routes may exist for authorised human actions and diagnostics; the business workflow must not depend on the Owner or CA repeatedly triggering internal worker steps.

9.2 The principal E2E integration test must exercise the same public API and scheduler/worker entry points used in deployment. Do not replace production behaviour with direct calls to internal helper functions when the test claims to prove the full workflow.

9.3 Where the product claims scheduler-created jobs, the E2E test must let the scheduler create them. Manually creating the job in the test does not prove automatic job creation.

9.4 Where the product claims AI-provider integration, the E2E test must inject a fake HTTP provider through the real provider adapter and capture the actual outgoing request. A local template provider is useful for offline fallback tests but does not prove model-provider integration.

9.5 The E2E test must verify that redaction happens before the provider boundary, citations validate, decisions are persisted and AI cannot change financial state, resolve blockers or approve/file.

9.6 Exercise the full workflow with synthetic data and explicitly label it synthetic:
- client onboarding and scheduler-created GST period job;
- books and authorised portal-data ingestion, schema drift quarantine and provenance;
- deterministic reconciliation and exact financial expectations;
- AI explanation through the actual fake-provider adapter;
- scheduler-driven communications, stale-claim recovery and idempotent replay;
- signed inbound webhook and attachment validation;
- evidence integrity, correct tenant/client/job binding, four-eyes verification and CA substantive review;
- exception resolution only through the permitted human workflow;
- reconciliation rerun and blocker re-evaluation;
- approval through the normal CA gate without override shortcuts;
- immutable approval snapshot;
- filing acknowledgement clearly distinguished from proof of portal submission;
- workpaper/package generation and audit-chain verification;
- retry/crash boundaries and measured human interventions.

9.7 Never use override=true merely to force the E2E test to pass. The normal approval path must pass because the synthetic case is genuinely ready. If it fails, diagnose the financial or workflow state; do not weaken the gate.

9.8 A fake email/WhatsApp provider proves adapter behaviour, not real delivery. A fake GST portal file proves parser behaviour, not compatibility with an authorised live export. Synthetic E2E success is not a customer pilot.

## Article 10 — Regression-test constitution

10.1 Every defect starts with a reproducible failing test or a deterministic reproducer. The new test must prove the observable behaviour that was wrong.

10.2 Expected financial values must be hand-calculated independently. Never calculate the expected value by calling the function under test or copying its result.

10.3 For each fix, include:
- the failing case;
- the corrected case;
- relevant negative/security cases;
- boundary and malformed-input cases;
- persisted database state assertions;
- audit and tenant-scoping assertions where relevant;
- retry, duplicate and crash behaviour where relevant.

10.4 For concurrency defects, use independent connections and deterministic coordination. Test both race outcomes. Ensure threads are joined and connections/locks are released even when assertions fail.

10.5 For filesystem, network, crypto and migration defects, inject failures at the real boundary. Assert that the correct state survives and that retry recovers it. Unit-testing a helper alone is not enough when the defect exists at an API, scheduler or provider boundary.

10.6 Do not make tests pass by:
- removing or weakening assertions;
- widening an expected status code without proving why each result is valid;
- swallowing exceptions in test or production code;
- skipping a test or adding an unjustified expected failure;
- depending on test ordering or leaked global state;
- manually creating a state that the production scheduler is supposed to create;
- using a local template while claiming a live-provider adapter was tested;
- invoking an approval override to bypass a normal gate;
- using a sleep as the only proof of concurrency.

10.7 A test must assert the semantic result, not merely that a function returned, a row count is non-zero, a status is not 500, or CI completed. Assert the exact persisted state, correct tenant, correct file existence, correct amount and correct workflow transition.

10.8 Restore environment variables, global provider configuration, temporary directories, server threads, patched functions and database paths in finally/tearDown logic. A failing assertion must not leak a database lock or poison later tests.

10.9 The full suite is authoritative for regression. Run it under warnings-as-errors. Also run the relevant static checks, migration tests, golden fixtures, dependency audit and synthetic-report freshness checks.

10.10 Keep tests organised by responsibility. Add to the existing focused test module where it belongs. Do not create one new test file per tiny patch indefinitely; consolidate when a coherent test suite is being maintained. Do not combine unrelated tests merely to reduce file count.

10.11 The test baseline must be stored once in a machine-readable source of truth and enforced by CI. A vague floor such as 254 while the report claims 284 is not a valid baseline. Additive tests may increase the count; no claimed count may disagree with the collected count.

## Article 11 — Architecture and repository entropy

11.1 Preserve the established ownership boundaries unless the task demonstrates a concrete architectural defect:

- gst_engine.py: deterministic GST arithmetic, matching, eligibility and rule calculations.
- gst_import.py: source-format parsing, normalisation, provenance and quarantine.
- server.py: API orchestration, persistence, authorisation, scheduler integration and workflow transactions.
- ai_worker.py: bounded AI/provider abstraction and output validation.
- backup.py, audit_verify.py, encryption_check.py and release_check.py: their named operational responsibilities.
- tests/: regression and integration tests aligned with the behaviour they prove.

11.2 Do not duplicate a rule or policy in two modules. There must be one authoritative retention resolver, one financial calculation path, one approval gate, one message-type authority, one tenant resolver and one current rule registry for each responsibility.

11.3 Before creating a new module, identify the stable responsibility it owns and why the current owner module cannot reasonably own it. A new file is justified by cohesion and reuse, not by a desire to make a diff look structured.

11.4 Do not move files, rename modules, reorganise the repository or create parallel implementations during a corrective bug fix unless that restructuring is necessary to fix the defect and is independently tested.

11.5 Avoid speculative interfaces, generic frameworks and unused extension points. Do not add an abstraction with only one caller unless it makes an essential invariant explicit or eliminates proven duplication.

11.6 Preserve previous release reports and historical evidence. Amend the current report with a dated addendum; do not rewrite past findings to make the history appear cleaner.

11.7 Every new persistent field, status, table, configuration variable, dependency and scheduler action requires:
- an owner and source of truth;
- lifecycle and allowed transitions;
- default and legacy behaviour;
- migration and rollback/recovery semantics;
- tenant/security implications;
- tests and documentation;
- a removal/deprecation plan where relevant.

11.8 No abandoned flags, duplicate retry loops, shadow queues, hidden fallback modes or parallel state machines. Remove dead code only after proving it has no live callers or persisted-state obligations.

## Article 12 — Security, privacy and tenant isolation

12.1 Treat every external value as untrusted, including provider responses, webhook payloads, imported CSV/XLSX/JSON/PDF/image content, filenames, AI output and legacy database rows.

12.2 Resolve firm, client, job, actor and permission from authenticated server-side state. A caller-supplied tenant ID is never authority. Test cross-firm access for every new endpoint, export, evidence operation, job action and download.

12.3 Validate file size, file structure, file content, resource consumption, purpose, hash and binding before workflow effects. A filename extension, MIME header, magic prefix or hash alone does not prove the file is safe, structurally valid or authentic.

12.4 Redact PII before any external provider boundary. Test the actual serialized wire payload, not only a redaction utility. Include case, whitespace, nested-field and free-text variations. Never record the original secret value in audit logs.

12.5 Security failures must fail closed with a clear operational status and safe retry where possible. Do not return success while silently dropping a webhook, credential, deletion, delivery or audit export.

## Article 13 — Automation and Owner delegation

13.1 Repository work is automated. The coder must execute code edits, migrations, tests, lint, dependency checks, CI, report updates, PR metadata updates and review-thread follow-up through the available repository/CI automation.

13.2 Do not ask the Owner to run shell commands, install packages, run tests, edit files, copy/paste diffs, reconcile counts or perform routine repository maintenance. Do not move ordinary engineering work back to the Owner.

13.3 Do not claim to have executed a command, deployment, provider delivery, external review or live configuration check unless the result was actually observed.

13.4 Human approval remains necessary where the real-world act is inherently professional or externally authorised: CA substantive review, CA approval, permission to use real client data, independent code review, deployment/host attestation and provider/portal credentials. Never simulate these approvals.

13.5 Request credentials only when genuinely necessary, use approved secret stores/environment injection, never commit or persist them in source, logs, reports or memory, and never ask the Owner to expose them in chat when an approved automated mechanism exists.

13.6 If an external gate cannot be completed by automation, state precisely what remains external, why it cannot be delegated to code, and the exact evidence that will close it. Do not describe it as completed.

## Article 14 — Evidence, reporting and review honesty

14.1 Every completion claim must be traceable to:
- exact repository and branch;
- full commit SHA;
- file and function or test name;
- expected and observed behaviour;
- exact CI run IDs and matrix results;
- migration, security and dependency-check results where applicable;
- remaining risks and external gates.

14.2 Report statuses using these meanings:

- **PASS:** implementation and required tests were inspected and evidence matches the claim.
- **PARTIAL:** some but not all acceptance criteria are demonstrated.
- **FAIL:** an acceptance criterion is not met or a defect is reproduced.
- **NOT VERIFIED:** the required source, live setting, host, provider, data or review result could not be inspected.
- **EXTERNAL:** requires a real authorised person, provider, deployment or customer evidence.

Do not turn NOT VERIFIED or EXTERNAL into PASS.

14.3 Distinguish local tests from CI, push CI from pull-request CI, synthetic tests from real pilots, fake provider results from genuine delivery, portal acknowledgement from portal submission, and report claims from independently fetched repository facts.

14.4 A resolved inline review thread means the discussion was marked resolved. It is not an approving review. A COMMENTED review is not APPROVED. An automated review is not independent approval by a second authorised account.

14.5 A review request that times out, receives no response or hits a quota limit is NOT VERIFIED. Do not say a background poll is running or that work will resume later unless an actual automation has been created and is active.

14.6 Keep PR descriptions, reports, README, CI count baselines and commit histories consistent. Label historical counts and SHAs as historical. Never copy an old head's statistics or CI run IDs into the current release claim.

14.7 Record failures and corrected test defects honestly. A test defect is not proof that server code is defective; a passing test with an invalid setup is not proof that server code is correct.

## Article 15 — Release discipline

15.1 Work only on the assigned release branch. For the current R10 delivery, that is r10 and PR #1. Do not create R11, push to main, rewrite history, force-push or bypass branch protection unless the Owner explicitly changes the release strategy.

15.2 Fetch the exact current branch and PR head before every write. If the branch has moved, inspect the new commits and rebase the task's understanding on the new state. Never overwrite another contributor's work.

15.3 Do not merge because tests are green or review threads are resolved. Release requires:
- all defined code gates complete;
- full CI green on the exact final head across supported Python versions;
- current branch-protection settings independently verified;
- all required review threads addressed;
- at least one independent approving review of the exact final head;
- no unresolved P0/P1 defects;
- external deployment and customer gates accurately disclosed.

15.4 The author cannot provide their own independent approval. Do not bypass a required reviewer or stale-approval rule. Do not treat a commit comment, Codex comment or CI success as a review approval.

15.5 After any new push, refresh the head SHA, CI, reviews, threads, PR metadata and diff statistics. Old approvals and old run IDs do not prove the new head is approved or green.

## Article 16 — Mandatory execution gates

Execute these gates in order. Do not move to the next gate while the current gate is failing.

**Gate A — Read and inspect**
- Read all three mandatory governance documents.
- Fetch current branch/PR state and inspect all affected source and tests.
- Produce the Execution Contract.

**Gate B — Reproduce and specify**
- Reproduce the defect or demonstrate the missing capability.
- Identify the root cause and all affected entry points.
- State invariants, failure modes, race windows and recovery requirements.

**Gate C — Design the smallest safe change**
- Identify one authoritative implementation path.
- Define transaction ownership, migration, retry, rollback and external-side-effect semantics.
- Confirm no existing workflow already owns the responsibility.
- Avoid unrelated cleanup and scope expansion.

**Gate D — Implement and regress**
- Implement the fix without weakening existing controls.
- Add tests that fail for the original defect and pass for the corrected behaviour.
- Include cross-connection, fault-injection and negative cases where applicable.

**Gate E — Verify the whole system**
- Run the full test suite with warnings treated as errors.
- Run Ruff, dependency audit, compile checks, migrations, golden fixtures, documentation checks and pilot freshness.
- Run all configured CI versions for both push and pull-request events.
- Inspect job logs and fix the root cause of every failure.

**Gate F — Verify the unattended workflow**
- Run the relevant end-to-end scenario through real application entry points and scheduler, using isolated fake external providers.
- Assert persisted state, financial values, audit evidence, retries, no duplicate side effects and the CA approval boundary.
- Do not use manual shortcuts that contradict the product's automation claim.

**Gate G — Report and release**
- Update the current report with exact source-to-test evidence.
- Update PR description and evidence comment using the exact final SHA and actual run IDs.
- Respond to review findings and resolve only verified fixes.
- Recheck independent approval and release conditions.

A gate is complete only when its acceptance criteria and evidence are present. A coder's statement that a gate is complete is not itself evidence.

## Article 17 — Definition of Done

A task is DONE only when all applicable conditions are true:

- Root cause is fixed, not hidden by a workaround.
- Every affected public, scheduled, migration and destructive entry point is covered.
- Transaction, tenant, financial, statutory and security invariants remain intact.
- New state is typed, validated, audited and recoverable.
- Positive, negative, boundary, concurrency and injected-failure tests prove the behaviour.
- The full regression suite and required static/security checks pass.
- End-to-end behaviour is demonstrated through the production entry points that own it.
- No test was weakened and no relevant failure was swallowed.
- Documentation, CI expectations and reports match the implementation.
- Exact SHA, test evidence, CI run IDs and remaining external gates are recorded.
- No unrelated regression, duplicate state machine or unjustified complexity has been introduced.

If one condition is not met, report PARTIAL or FAIL and state the remaining work. Never use "done", "complete", "production-ready" or "10/10" as a motivational label.

---

## Historical anti-patterns this constitution is intended to prevent

The R10 corrective history exposed recurring implementation and verification errors. These are lessons, not an assertion that every item is still open on the current branch. Recheck the live implementation and tests before judging current status.

| Observed anti-pattern | Required prevention |
|---|---|
| A nested file-purge helper committed a caller-owned transaction and released the retention lock early. | Explicit transaction ownership; helpers never commit caller-owned transactions; test the parent deletion entry point with separate connections. |
| Evidence deletion was hardened while imported-original deletion still swallowed unlink errors. | Enumerate every file class and every deletion entry point; one recoverable protocol; metadata survives failed unlink. |
| A caller-controlled idempotency/event marker was used to infer a password-reset message type. | Server-controlled semantic types; cryptographic/database linkage for legacy migration; bind dispatch to tenant and recipient. |
| Production readiness checked that an encryption key existed but did not authenticate all active ciphertexts. | Validate every active encrypted record using the configured key; wrong key/tampering/malformed data must refuse startup. |
| An E2E test manually created a scheduler-owned job, used local template AI and approved with an override. | Exercise scheduler creation and the real fake HTTP provider adapter; use the normal CA approval path without shortcuts. |
| CI accepted a test-count floor below the count claimed in release evidence. | One machine-readable baseline; enforce it in CI; keep README and reports count-consistent. |
| A test assertion failed while a SQLite write-lock holder was not released, cascading failures into later tests. | Finally-safe cleanup, joined threads, isolated fixtures and deterministic test coordination. |
| Resolved review threads or automated comments were described as approval. | Track conversation resolution, review state and independent approval as separate release gates. |

The current branch may already contain corrective commits for some of these examples. The coder must verify the exact live source and tests; never re-open a fixed finding blindly and never assume a commit message alone proves the fix.

**Final rule:** Read the constitution. Inspect the live code. Preserve invariants. Prove the outcome. Automate the work. Report only what the evidence supports.
