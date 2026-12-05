# Integrity Closure 017 — Recovery Drill Evidence Report

**Status: PARTIAL — RESTORE ACCEPTANCE NOT COMPLETED**  
**Environment:** isolated local PostgreSQL 16.16 container; ephemeral test credentials; ephemeral age identity  
**Production data or credentials:** not used  
**Production readiness decision:** remains BLOCKED

## Objective

Exercise the encrypted PostgreSQL backup path and validate whether a backup can be decrypted and presented as a valid PostgreSQL custom-format archive. A complete recovery acceptance additionally requires restoring into a separate empty database, reconciling record counts, and independently replaying the restored event ledger.

## Evidence obtained

| Check | Result | Evidence |
|---|---|---|
| Dedicated database roles | PASS | `scripts/db-roles.sql` provisioned bootstrap, migrator, and runtime roles in isolated PostgreSQL 16.16 |
| Alembic migrations as migrator | PASS | `alembic upgrade head` completed against isolated `nova` database |
| Runtime-role database dump | PASS | `pg_dump -Fc` completed using `nova_runtime` |
| Encrypted backup creation | PASS | `age` encrypted the custom-format dump to an ephemeral recipient |
| Encrypted artifact checksum | PASS | SHA-256 sidecar created and checked during the encryption/decryption round trip |
| Decryption | PASS | `age -d` produced a byte-identical dump (`cmp` passed) |
| PostgreSQL archive readability | PASS | PostgreSQL `pg_restore --list` parsed the decrypted custom-format archive; 62 TOC entries; server source 16.16 |
| Restore into a second database | NOT RUN | Execution was blocked by the available command safety control; no restore is claimed |
| Restored row-count reconciliation | NOT RUN | No restored database exists |
| Independent restored-ledger replay | NOT RUN | Source database contained zero events and zero ledger records; no replay claim is possible |

## Interpretation

This is evidence that the isolated runtime role can produce a PostgreSQL custom-format backup and that an encrypted backup can be decrypted without byte changes. The decrypted archive is structurally readable by PostgreSQL tooling.

This is **not** a completed backup-and-restore drill. No restore operation was executed, no second database was validated, and no application-level data or ledger recovery was demonstrated. The source database was an empty schema acceptance fixture (`events=0`, `ledger=0`, `legacy_event_baselines=0`). Accordingly, this report does not establish a recovery point objective, recovery time objective, production backup completeness, or recoverability of real Nova Continuity data.

## Required follow-up acceptance gates

1. In a separately authorized isolated environment, restore the encrypted archive into a newly created empty target database without dropping or overwriting existing objects.
2. Compare source and target counts for events, ledger records, legacy baselines, receipts, file events, contracts, and idempotency records.
3. Generate a read-only evidence export from the restored database using `scripts/export_ledger_evidence.py`.
4. Sign the export manifest using an independently held, ephemeral custody key and verify the package against its out-of-band public key.
5. Run `scripts/verify_ledger_export.py` with the original ledger signer's public key and independently maintained signer lifecycle trust. Require PASS, not merely successful process exit.
6. Perform application-level read checks and document actual backup age, backup duration, restore duration, and observed recovery-point gap.
7. Repeat with a representative non-empty test dataset before claiming recovery acceptance.

## Security and scope

The bootstrap, migration, runtime, age recipient, age identity, and test signing material used for this exercise were ephemeral and confined to the isolated acceptance environment. No production database, production secret, original repository, or legacy persistent volume was modified. The isolated PostgreSQL container and its test database are disposable; no production or customer data was present.
