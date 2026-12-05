# Closure 019 — Production Recovery Evidence Inventory

**Assessment date:** 2026-12-05  
**Branch:** `remediation/nova-continuity-phase-1`  
**Scope:** repository artifacts and committed operational configuration only  
**Disposition:** **INVENTORY COMPLETE — PRODUCTION RECOVERY NOT APPROVED / BLOCKED**

## 1. Executive finding

Closure 018 establishes a successful disposable CI PostgreSQL encrypted-backup/restore fixture with non-empty signed-ledger evidence, row-count reconciliation, custody-package verification, and independent ledger replay. It does not establish that a production deployment exists, that production backups are running, or that any production recovery objective has been met.

This Closure 019 inventory reviewed the production-readiness assessment, Closures 017 and 018, `OPERATIONS.md`, `docker-compose.yml`, the backup and restore scripts, the CI workflow, and the tracked operational/assurance file inventory. No production host, database, cloud account, secret manager, backup destination, monitoring platform, or external operational record was accessed. Accordingly, target-environment facts are classified as **not evidenced**, not assumed absent in the real world.

No production credentials, private keys, database contents, or live infrastructure were accessed or changed. The original repository and its working branch were not touched.

## 2. Evidence classification

- **VERIFIED — repository:** directly present in reviewed, committed code/configuration or prior acceptance report; does not imply deployment.
- **ASSERTED / PROCEDURAL:** documented as an instruction or intended operational practice, without independent execution evidence.
- **NOT EVIDENCED:** no qualifying repository evidence or target-environment evidence was available in this assessment.
- **NOT APPLICABLE TO PRODUCTION:** a test-only result whose scope explicitly excludes production.

## 3. Control inventory

| Control | Repository evidence | Status | Risk / limitation | Minimum next evidence |
|---|---|---|---|---|
| Production deployment identity and ownership | Compose deployment example and operational instructions exist; no target deployment record, environment fingerprint, deployment owner, or production endpoint evidence was found in the reviewed materials. | NOT EVIDENCED | It is not established whether a production environment exists or which commit/configuration it runs. | Authorized deployment record: environment identifier, owner, commit, schema revision, configuration fingerprint excluding secrets, ingress boundary, and reviewer. |
| Backup automation and cadence | `scripts/backup-postgres.sh` performs a timestamped custom-format dump using `nova_runtime`, encrypts with `age`, and writes a SHA-256 sidecar. No scheduler or backup orchestration is defined in the tracked workflow inventory. | VERIFIED — script; NOT EVIDENCED — operation | A script is not proof of scheduled execution, successful completion, or backup freshness. | Scheduler/job definition and redacted execution history showing frequency, last success, duration, artifact identity, and failure alerts. |
| Backup retention and deletion controls | `OPERATIONS.md` instructs operators to retain copies off-host and protect the backup directory. No numeric retention schedule, lifecycle policy, deletion approval, or immutability control was found. | ASSERTED / PROCEDURAL; NOT EVIDENCED — enforcement | Backups may be unavailable, prematurely deleted, or alterable by the same administrative boundary. | Approved retention schedule and destination policy; object-lock/immutability or equivalent evidence; access and deletion audit. |
| Off-host / off-account custody | Operations text says to retain copies off-host and keep the age identity separate from the database host and backup destination. No actual destination, account boundary, custody roster, or copy verification was supplied. | ASSERTED / PROCEDURAL; NOT EVIDENCED — deployment | Geographic/account separation and independent access control are unproven. | Redacted destination configuration, account/ownership boundary, successful copy verification, and custodian/access evidence. |
| Encryption and integrity | Backup script requires `AGE_RECIPIENT`, encrypts the dump, and emits SHA-256. Closure 018 CI used ephemeral age material and verified byte-preserving decrypt plus restore. | VERIFIED — implementation and CI fixture | Does not prove production recipient authenticity, key recovery, key availability, or protection of the checksum manifest from coordinated alteration. | Production key custody/recovery ceremony, independently preserved recipient fingerprint, rotation/revocation procedure, and a production-independent integrity check. |
| Backup-key recovery and rotation | Documentation prescribes keeping age identity separately; repository does not provide evidence of an actual protected identity backup, recovery ceremony, rotation, or tested key-loss procedure. | NOT EVIDENCED | Encrypted backups may be permanently unrecoverable if the identity is lost or unavailable. | Authorized recovery-key custody record and witnessed test of retrieval/decryption using a controlled non-production backup. |
| Restore procedure | `scripts/restore-postgres.sh` verifies the SHA-256 sidecar, decrypts with an explicitly supplied identity, and restores into an explicitly supplied target without dropping objects. | VERIFIED — implementation | Script requires a prepared empty target and leaves application-level checks to the operator. | Target-specific approved runbook, operator/reviewer assignment, preflight and post-restore evidence. |
| Restore acceptance | Closure 018 CI demonstrates a non-empty disposable PostgreSQL restore, seven table-count matches, custody verification, and independent ledger replay. | VERIFIED — CI fixture only | No production backup or production target was restored. CI fixture does not prove deployment-specific completeness or recoverability. | A separately authorized production-like restore using representative sanitized data and independent verification. Production restore only under explicit authorization. |
| Restore cadence and drill ownership | CI runs on push, pull request, and manual dispatch. No scheduled workflow or periodic restore-drill owner/cadence was found. | NOT EVIDENCED | Recovery capability can silently decay between code changes. | Named owner, approved drill interval, scheduled execution, preserved logs/artifact hashes, and escalation path. |
| RPO | Closure 018 explicitly says production RPO is not established; no approved target or measured recovery-point gap was found. | NOT EVIDENCED | Maximum acceptable data loss is unknown. | Authorized business-impact decision defining target RPO, plus measured backup age and observed recovery-point gap in drills. |
| RTO | Closure 018 explicitly says restore duration was not separately instrumented and makes no RTO claim; no approved target was found. | NOT EVIDENCED | Recovery-time expectations and service restoration criteria are unknown. | Authorized RTO target and timed end-to-end restore, verification, application-readiness, and service-return measurements. |
| Database role separation | Compose separates bootstrap, migrator, and runtime accounts; CI verifies a runtime role cannot create schema objects. | VERIFIED — configuration and CI test | Production role provisioning, credential isolation, and existing-volume migration are not verified. | Target-environment role/grant audit and negative privilege tests; reviewed plan for legacy-volume transition. |
| Existing data-volume transition | Operations text states the v2 volume is fresh-volume-only and legacy data is not migrated automatically. | VERIFIED — documented constraint | Existing installations could be stranded or cut over incorrectly without a separately tested migration plan. | Identify actual deployment volume lineage and approve/test a non-destructive migration and rollback plan. |
| Secret-manager integration | Compose injects database, API, and signer-related secrets through environment interpolation. `OPERATIONS.md` explicitly says this is not a secret-manager integration. | VERIFIED — repository limitation; NOT EVIDENCED — external control | Host/process/Docker daemon access may expose deployment secrets. | Approved secret manager or protected injection design, access audit, rotation/revocation evidence, and restricted daemon/host access. |
| Monitoring and backup alerts | No centralized monitoring/alerting configuration, backup-failure notification path, or tested alert record was found. `OPERATIONS.md` identifies centralized alerting as not provisioned by the closure. | NOT EVIDENCED | Failed or stale backups may go undetected. | Named monitoring owner, backup/restore/ledger/health alert rules, delivery test, and incident escalation evidence. |
| Incident response and evidence preservation | `OPERATIONS.md` contains a file/database reconciliation procedure and signer compromise/revocation guidance. No complete production recovery incident runbook, on-call ownership, or tested incident exercise was found. | PARTIAL — procedural guidance; NOT EVIDENCED — operational readiness | Guidance is not proof that responders can access evidence, authority, systems, and custodians under incident conditions. | Approved incident/recovery runbook, named roles and contacts, access path, evidence-preservation checklist, and tabletop/exercise record. |
| TLS / ingress | Compose binds API to loopback; operations require a separately managed TLS reverse proxy before remote exposure. No proxy/certificate configuration or deployed ingress evidence was found. | VERIFIED — safe default; NOT EVIDENCED — remote deployment | Remote exposure is not approved by repository configuration alone. | Deployment ingress/TLS configuration, certificate lifecycle evidence, external exposure review, and authenticated administrative access test. |
| Supply-chain and runtime hardening | Prior Closure 015 records mutable image/action references; current Compose and workflow use version tags rather than immutable digests/SHAs. API image is configured non-root in the Closure 016 operational record. | PARTIAL | Image provenance/pinning and target host hardening remain unproven. | Immutable image/action pinning, vulnerability review, runtime configuration evidence, and target host/container assessment. |

## 4. Verified recovery evidence that may be carried forward

Closure 018 reports a disposable CI run with:

- two events and two signed ledger records;
- one receipt and one file event;
- encrypted backup/decryption byte comparison;
- restore into a separate empty PostgreSQL database;
- matching counts for events, ledger, legacy baselines, receipts, file events, contracts, and idempotency records;
- custody package signature verification with no package errors; and
- independent ledger replay PASS for both ledger records.

This evidence is valid for the CI fixture acceptance scope only. The fixture uses ephemeral test keys and seeded test data. It is not evidence of production data completeness, backup cadence, retention, independent physical custody, production key recoverability, or measured RPO/RTO.

## 5. Minimum evidence package to advance production recovery assurance

Before a production recovery claim or approval, collect the following from an explicitly authorized target environment:

1. **Deployment identity:** environment, owner, deployment commit, schema revision, configuration fingerprint excluding secrets, network/ingress boundary.
2. **Backup operation:** schedule, latest successful backup, artifact identifier/hash, start/end, size, source identity, and failure-alert path.
3. **Custody:** destination/account boundary, retention/immutability policy, authorized access roster, age identity recovery and rotation evidence.
4. **Recovery objectives:** approved RPO and RTO with business owner and acceptance criteria.
5. **Restore drill:** isolated restore target, start/end times, source backup age, observed recovery-point gap, row reconciliation, custody verification, independent ledger replay, application read checks, and reviewer sign-off.
6. **Operational response:** runbook owner, incident escalation, evidence preservation, monitoring alert delivery, and exercise record.

Every artifact should identify its source, acquisition time, custodian, integrity hash, and reviewer. Secrets and private keys must not be copied into the repository or assurance report.

## 6. Decision

**Closure 019 inventory: COMPLETE. Production recovery assurance: NOT APPROVED / BLOCKED.**

The next valid step is evidence acquisition from the actual deployment and backup operators, not another recovery architecture or another synthetic fixture. No production system was accessed or modified in this closure. No RPO, RTO, production backup, or production restore claim is made.
