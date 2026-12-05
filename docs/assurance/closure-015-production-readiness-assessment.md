# Integrity Closure 015 — Production Readiness & Independent Assurance Boundary

**Assessment date:** 2026-12-05  
**Repository baseline:** e923fb81c6495d67bfc6922451aa932f7add8a5d  
**Assessment scope:** repository artifacts, automated tests, container configuration, deployment validation, operations documentation, and the controlled Closure 014 evidence demonstration.  
**Decision:** **NOT APPROVED FOR PRODUCTION — BLOCKED**

## Executive decision

The repository demonstrates a meaningful application-level integrity design and a successful controlled PostgreSQL evidence-export/replay demonstration. This assessment does not establish that any production environment has been deployed, configured correctly, independently operated, or secured. Production release is blocked until the operational and infrastructure gates below are evidenced in the target environment.

This is a repository-level assurance assessment, not a penetration test, external audit, compliance certification, or attestation of a live deployment.

## Evidence-backed findings

| Control area | Finding | Status | Evidence / boundary |
|---|---|---|---|
| Application authentication | Scoped bearer-token authorization exists; production validation rejects wildcard scopes and the legacy single-token fallback. | PASS — code/test | backend/main.py, backend/deployment_validation.py, backend/tests/test_deployment_validation.py |
| Administrative attribution | Every signers:admin token must map to one attributable principal ID. | PASS — code/test | Deployment validation and tests; does not independently establish the human identity behind an ID. |
| Ledger signing | Ed25519 signatures, trusted public-key registry, signer lifecycle policy, and signer/public-key consistency checks are implemented. | PASS — code/test | backend/ledger/*, deployment validation, ledger tests. Key custody remains external. |
| Governance authorization | Root authorization and recovery quorum checks are implemented; distinct configured public keys are required. | PASS — code/test | backend/ledger/trust.py, governance tests. Does not prove distinct people, devices, or institutions. |
| Evidence export | Controlled PostgreSQL 16.16 run used REPEATABLE READ; READ ONLY; package verification and independent replay passed. | PASS — controlled demonstration | Closure 014 acceptance report at /tmp/nova-closure014/acceptance-report.json; ephemeral test only, not production evidence. |
| Tamper response | Export-byte, event-binding, chain, signature, and attestation tampering were rejected in the controlled demonstration. | PASS — controlled demonstration | Closure 014 tests and acceptance report. |
| Offline custody signing | Export host produces unsigned package; separate offline signer signs after checking manifest digest, byte length, record counts, and key-file permissions. | PASS — code/test | scripts/sign_evidence_manifest.py; this software separation does not itself prove separate physical custody. |
| Database migration | Entrypoint validates production configuration and applies Alembic migrations before API startup. | PASS — code path | scripts/entrypoint.sh; migration review still required for each target database and release. |
| API health check | /health performs SELECT 1 against the configured database. | PASS — limited | backend/main.py; this is liveness/database reachability only, not full readiness, ledger integrity, dependency, or service capability assurance. |
| Backup and restore | Operations text says to back up PostgreSQL and signing keys independently, but the repository has no defined automated backup schedule, retention policy, restore procedure with acceptance criteria, or measured RPO/RTO. No successful restore drill was completed as part of Closure 015. | BLOCKED | No backup automation or restore-drill artifact found in repository. |
| Database privilege separation | Compose creates PostgreSQL user nova and the API uses the same credentials. This account owns the application database and the API/migration process share it; no separate restricted runtime role is provisioned by the supplied Compose file. | BLOCKED | docker-compose.yml; least-privilege runtime DB role and separate migration role are not implemented in this deployment definition. |
| Container privilege | Dockerfile does not define a non-root USER; container process therefore runs as root by default. | BLOCKED | Dockerfile; no non-root runtime test or filesystem permission profile is supplied. |
| Transport security | Compose binds API to host loopback, and operations documentation requires a TLS reverse proxy before remote exposure. No TLS proxy, certificate lifecycle, or external ingress configuration is included here. | BLOCKED for remote deployment | docker-compose.yml, OPERATIONS.md; loopback-only binding is a useful default, not a complete remote deployment. |
| Secret custody | Compose injects database and application secrets as environment variables. Documentation notes Docker daemon users can inspect container configuration. No secret-manager integration or deployed access-control evidence is included. | BLOCKED for production assurance | docker-compose.yml, OPERATIONS.md; repository checks secret format/consistency, not custody or access control. |
| Monitoring and incident response | No repository-defined centralized audit-log sink, alerting policy, incident-response playbook, or tested notification path was identified. | BLOCKED | Repository search and operations review; target-environment evidence is absent. |
| CI database coverage | CI runs unit/integration test suite and builds the container, but does not provision PostgreSQL for CI, run the Closure 014 PostgreSQL acceptance flow, or perform backup/restore testing. | BLOCKED for continuous assurance | .github/workflows/ci.yml; Closure 014 was manually run against isolated local PostgreSQL. |
| Supply-chain pinning | Dockerfile uses mutable python:3.11-slim; Compose uses mutable postgres:16-alpine; GitHub Actions use major-version tags. | BLOCKED for hardened release | Dockerfile, docker-compose.yml, .github/workflows/ci.yml; digest pinning and update policy remain outstanding. |
| Filesystem/database atomicity | Existing operations documentation acknowledges a crash window between workspace file replacement and database commit, with manual reconciliation required. | BLOCKED for strong crash consistency | backend/main.py, backend/workspace_fs.py, OPERATIONS.md; current compensating behavior is not a distributed transaction. |

## Validation performed

- Full repository test suite at Closure 014: **97 passed, 1 skipped**, one existing Starlette/AnyIO deprecation warning.
- Focused deployment validation, phase-2 security, and file-save rollback tests during Closure 015: **31 passed**, one existing deprecation warning.
- Python compilation, git diff --check, Compose configuration validation, and Docker image build passed at Closure 014.
- GitHub CI at Closure 014: **4/4 jobs passed**.
- Controlled PostgreSQL 16.16 export, manifest signature, package verification, ledger replay, and adversarial tamper tests passed as documented in Closure 014.

The test suite's skipped test includes the Docker end-to-end test, which requires a separately running configured Compose stack. CI does not currently provision a PostgreSQL service for the full integration suite.

## Mandatory release gates

Production approval remains blocked until each gate has a named owner, target environment, evidence artifact, and reviewer:

1. **Database privilege separation:** create a restricted runtime DB role with only required DML/SELECT permissions; use a separate migration role for Alembic. Demonstrate the API cannot perform schema administration or access unrelated databases.
2. **Backup and recovery:** define encrypted backup cadence, retention, off-host/off-account custody, key backup/recovery, restore ordering, integrity checks, RPO, and RTO. Execute a restore drill into a clean isolated target and verify migrations, event/ledger counts, ledger signatures, evidence export, and replay.
3. **Container hardening:** run as non-root; use read-only root filesystem where practical; drop Linux capabilities; define resource limits; use a pinned base-image digest; verify file and workspace ownership/permissions.
4. **Secrets:** move production secrets to an approved secret manager or protected deployment injection mechanism; restrict Docker daemon access; define rotation, revocation, recovery, and audit procedures.
5. **Transport and ingress:** configure TLS termination, certificate renewal, trusted proxy behavior, request-size/time limits, network policy, and explicit public exposure review. Do not expose the API directly without this gate.
6. **Operational monitoring:** centralize security-relevant logs without secrets, define alerts for health failures, ledger verification failures, signer revocations, authorization failures, backup failures, and restore failures. Add an incident-response and evidence-preservation runbook.
7. **Continuous PostgreSQL assurance:** add a CI job with an ephemeral PostgreSQL service to run migrations, PostgreSQL-specific concurrency and evidence-export acceptance tests, plus a periodic restore drill. Preserve outputs and artifact hashes.
8. **Filesystem consistency:** close or formally accept the workspace/database crash window. Prefer a recoverable outbox/staging protocol with crash-injection tests; otherwise document the residual risk and operational reconciliation service-level target.
9. **Supply-chain control:** pin Python/PostgreSQL base images and GitHub Actions to immutable digests/SHAs where feasible; establish dependency/image vulnerability review and controlled update cadence.
10. **Target deployment evidence:** record the actual deployment commit, configuration fingerprint (excluding secrets), schema revision, network exposure, secret custody evidence, operational owners, and independent pre/post ledger verification.

## Release decision rules

- **PASS:** control is implemented and the stated test/evidence exists within the stated scope.
- **BLOCKED:** control is absent, not tested, or requires evidence from a target environment that is not available in this repository assessment.
- No inferred production pass is permitted from a local test, documentation statement, configuration example, or successful container build.
- Reassess only after all mandatory gates are evidenced. Any residual risk must have an explicit owner, rationale, expiry/review date, and authorized acceptance.

## Final disposition

**NOT APPROVED FOR PRODUCTION — BLOCKED.**

The application-level evidence chain has passed its controlled acceptance demonstration. The remaining work is operational hardening and independent assurance, not another cryptographic feature layer. No production database, live secrets, or original repository state was changed during this assessment.
