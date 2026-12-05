# Closure 018 — PostgreSQL Restore and Evidence Replay Acceptance

**Status:** CI fixture acceptance PASS; production recovery objectives NOT established  
**Date:** 2026-12-05  
**Branch:** `remediation/nova-continuity-phase-1`  
**Acceptance commit:** `ca01c12`  
**CI run:** [47531752859](https://github.com/dmorris0509-afk/nova-continuity/actions/runs/47531752859)  
**Pull request:** [#1 — OPEN, unmerged](https://github.com/dmorris0509-afk/nova-continuity/pull/1)

## Objective

Demonstrate an isolated, encrypted PostgreSQL backup and restore using a non-empty representative fixture; reconcile source and restored table counts; export evidence from the restored database; verify the custody package; and independently replay the signed event ledger.

## Result

All CI jobs passed: unit tests, container build, and PostgreSQL integration. The PostgreSQL integration job reported `CI PostgreSQL encrypted restore acceptance: PASS`.

### Recovery sequence verified

1. Applied migrations using the migration principal.
2. Created two non-empty events using the application ledger append path and an ephemeral Ed25519 test signer.
3. Added a receipt and file-event fixture.
4. Dumped the source database using the restricted runtime principal.
5. Encrypted the dump with an ephemeral age recipient, decrypted it, and compared plaintext bytes with `cmp`.
6. Created a separate empty restore database and restored the archive with PostgreSQL 16 tools.
7. Compared source and restored row counts.
8. Exported ledger evidence from the restored database using a PostgreSQL `REPEATABLE READ; READ ONLY` snapshot.
9. Signed the evidence manifest using a temporary Ed25519 custody key and verified it against the separately supplied public key.
10. Independently replayed the exported ledger against a separately generated test trust file.

### Row-count reconciliation

| Table | Source | Restored | Result |
|---|---:|---:|---|
| events | 2 | 2 | PASS |
| ledger | 2 | 2 | PASS |
| legacy_event_baselines | 0 | 0 | PASS |
| receipts | 1 | 1 | PASS |
| file_events | 1 | 1 | PASS |
| contracts | 0 | 0 | PASS |
| idempotency_records | 0 | 0 | PASS |

### Evidence verification

- Export record counts: 2 events, 2 ledger records, 0 legacy baselines.
- Custody package verification: `PASS`; `custody_signature_verified: true`; no package errors.
- Independent ledger replay: `PASS`; 2 ledger records cryptographically processed; 2 ledger records present; no legacy-coverage warning.
- Export SHA-256: `a337b68ea4cb029a26e9ebe6554af2d8eee5be46218b63959da8bf68bd6ba7bf`.
- Snapshot interval: `2026-12-05T14:39:59.511344+00:00` to `2026-12-05T14:39:59.518853+00:00` (approximately 7.5 ms for the read-only evidence snapshot operation).
- Snapshot strategy: PostgreSQL `REPEATABLE READ; READ ONLY`; snapshot token `819:819:`.

## Boundaries and limitations

- This is a disposable CI fixture, not a production database recovery.
- The fixture uses ephemeral test-only age and Ed25519 keys. It does not prove production key custody, off-site retention, or independent physical custodian identity.
- The evidence verifier explicitly does not prove database completeness, source identity, or snapshot correctness beyond the supplied fixture and test harness.
- A production RPO or RTO is **not established**. The fixture's event timestamps are seeded test data, not an observed production recovery point. Restore duration was not separately instrumented as a dedicated metric in this run; no RTO claim is made.
- Production readiness remains NOT APPROVED / BLOCKED pending production-environment evidence, operational controls, key custody, retention, and recovery-objective validation.

## Closure decision

**CI acceptance for Closure 018: PASS.** The previously missing populated-ledger replay is now demonstrated after an isolated PostgreSQL restore. This closes the CI fixture acceptance objective only; it does not close production readiness or authorize a production recovery claim.
