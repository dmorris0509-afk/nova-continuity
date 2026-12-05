# Integrity Closure 018 — Non--empty Evidence Fixture and PostgreSQL Restore Gate

**Status: PARTIAL — NON-EMPTY EVIDENCE FIXTURE PASS; POSTGRESQL RESTORE NOT COMPLETED**  
**Environment:** detached worktree at the Closure 017 baseline; isolated SQLite fixture; ephemeral test signing key  
**Production data or credentials:** not used  
**Production readiness decision:** remains BLOCKED

## Objective

Advance recovery acceptance using a representative non-empty evidence fixture, then complete a PostgreSQL restore into a separate empty target database, reconcile source and target counts, export restored evidence, verify custody, and independently replay the restored ledger.

## Evidence obtained

The isolated SQLite fixture exercised the application's event and ledger evidence path with non-empty records:

| Check | Result | Observed evidence |
|---|---|---|
| Non-empty event fixture | PASS | 5 events |
| Signed ledger fixture | PASS | 5 v3 signed ledger records |
| Receipt evidence | PASS | 1 receipt |
| File-event evidence | PASS | 1 file event |
| Custody package signing | PASS | Manifest signed with a separate ephemeral Ed25519 key |
| Custody package verification | PASS | Export integrity and signature verification passed |
| Independent ledger replay | PASS | Independent verifier replayed all 5 records successfully |
| PostgreSQL source/target restore | NOT RUN | Separate PostgreSQL restore target was not created; the attempted operation was blocked by the command safety control |
| PostgreSQL row-count reconciliation | NOT RUN | No restored PostgreSQL target exists |
| Restored PostgreSQL evidence export | NOT RUN | No restored PostgreSQL target exists |
| Restore duration / recovery-point gap | NOT MEASURED | No PostgreSQL restore was performed |

The fixture command reported:

```json
{
  "fixture_events": 5,
  "fixture_ledger_records": 5,
  "receipts": 1,
  "file_events": 1,
  "package_signature": "PASS",
  "independent_ledger_replay": "PASS",
  "replay_records": 5
}
```

## Interpretation

The non-empty SQLite fixture demonstrates that the evidence-export, custody-signing, package-verification, and independent ledger-replay path can process a small representative set of records. This closes an evidence-fixture gap left by the empty PostgreSQL source database used in Closure 017.

It does **not** demonstrate PostgreSQL backup restoration, PostgreSQL data equivalence, recovery of application data from an encrypted backup, or restore performance. SQLite fixture results must not be represented as PostgreSQL restore acceptance. No PostgreSQL restore, source/target row reconciliation, restored-database export, RPO, or RTO claim is made.

## Required follow-up acceptance gates

1. In an explicitly authorized isolated PostgreSQL environment, restore the encrypted custom-format archive into a newly created empty target database without dropping or overwriting existing objects.
2. Populate or restore representative non-empty source data and record source counts before backup.
3. Reconcile source and restored counts for events, ledger records, legacy baselines, receipts, file events, contracts, and idempotency records; explain any intentionally excluded tables.
4. Generate a read-only evidence export from the restored PostgreSQL database using `scripts/export_ledger_evidence.py`.
5. Sign the export manifest using a separately held ephemeral custody key and verify the package against its out-of-band public key.
6. Run `scripts/verify_ledger_export.py` with the original ledger signer's public key and independently maintained signer lifecycle trust. Require an explicit PASS.
7. Record backup start/end, restore start/end, archive age, and observed recovery-point gap. Report measured durations only.
8. Preserve the restore log, count reconciliation, export manifest, signature-verification result, and replay result as reviewable evidence.

## Security and scope

The SQLite fixture and custody signing used test-only data and an ephemeral Ed25519 key. No production database or credential was used. The work was performed in a detached worktree, not the original repository or active remediation branch. PostgreSQL restore acceptance remains blocked pending a permitted, explicitly authorized isolated execution path.
