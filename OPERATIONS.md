# Nova Continuity operations

## Local tests
Use Python 3.11:
`python -m pip install -r backend/requirements.txt`
`python -m pytest backend/tests -q`

## Container deployment
1. Copy `.env.example` to `.env`.
2. Replace every placeholder. Never commit `.env`.
3. Generate an Ed25519 signing keypair. Put the 32-byte private key hex in `LEDGER_SIGNER_KEY`; put the matching public key hex under the exact same signer ID in `TRUSTED_SIGNER_PUBLIC_KEYS`. Keep the private key in a secret manager or protected deployment secret store, never in source control.
4. Configure separate random bearer tokens in `API_TOKENS`, assigning only the scopes each operator needs. Do not use the compatibility `API_AUTH_TOKEN` fallback in production.
5. Set `CORS_ORIGINS` to the exact trusted browser origins; leave empty when browser cross-origin access is not required.
6. Run `docker compose up --build -d`; the API container applies Alembic migrations before starting Uvicorn.
7. Verify `GET /health` and test protected routes with a least-privilege token.

## Authorization scopes
- `events:read`, `events:write`
- `receipts:read`, `receipts:write`
- `files:read`, `files:write`
- `transitions:write`
- `ledger:verify`

The token-to-scope mapping is a JSON object in `API_TOKENS`. Keep tokens in a secret manager or deployment secret store, rotate them deliberately, and do not put secrets in source control, logs, screenshots, or issue comments.

## Signer trust and rotation
Ledger verification uses `TRUSTED_SIGNER_PUBLIC_KEYS`, keyed by signer ID. Verification does not derive trust from the ledger row or the private signing key. To rotate, deploy the new public key under a new signer ID before signing with the corresponding private key. Keep old public keys available while historical records signed by them remain in the ledger. Removing an old key intentionally makes those historical records unverifiable. Version 3 cryptographically binds the signer ID to each new signature; earlier versions do not provide that attribution guarantee.

## Signer lifecycle and trust governance

`SIGNER_POLICIES` is a JSON object mapping every signer ID in `TRUSTED_SIGNER_PUBLIC_KEYS` to exactly one lifecycle status:

- `active`: may create new signatures and remains trusted for verification. Exactly one signer—the configured `LEDGER_SIGNER_ID`—must be active for a production deployment.
- `retired`: may not create new signatures; its public key remains trusted so historical signatures continue to verify. Retired public keys must remain in the registry while their records need verification.
- `revoked`: may not create new signatures. Signatures made by this key remain cryptographically checkable, but `/ledger/verify` returns `valid: false`, `reason: signer revoked`, and `trust_adjudication_required: true`. Revocation is a trust decision, not proof that every prior signature was forged.

### Controlled rotation

1. Generate a new Ed25519 keypair in the approved custody boundary. Never transmit or commit the private key in a ticket, repository, or chat.
2. Add the new public key to `TRUSTED_SIGNER_PUBLIC_KEYS` and its ID with `active` status to `SIGNER_POLICIES`; mark the previous signer `retired`. Keep both public keys.
3. Deploy the new private key, signer ID, public-key registry, and lifecycle policy as one reviewed configuration change. Startup validation checks that the configured signing key matches the active registry entry.
4. Verify the complete ledger. Confirm new records use the new signer ID and historical records signed by the retired key still verify.
5. Preserve the approved change record and the pre/post verification outputs. Do not rewrite old signatures or remove retired public keys merely to simplify configuration.

### Compromise and revocation

1. Stop new writes using the affected signer by removing its active deployment role and marking it `revoked`; activate a separately generated replacement signer only after its public key and custody are independently checked.
2. Preserve the compromised key's public key and all ledger/backup evidence. Do not destroy forensic material or silently relabel old signatures.
3. Run ledger verification. A revoked signer causes trust verification to fail while reporting whether its signature remains cryptographically valid. This deliberately does not infer when compromise began: ledger `created_at` is not, by itself, an independently trusted timestamp.
4. Require an authorized human adjudication of affected records using independent evidence before treating any historical record as trusted. Record the decision as a new, attributable governance artifact; never edit the original ledger rows.
5. Keep the signer revoked. Re-enrollment requires a new key and signer ID, not reuse of the compromised identity.

The lifecycle map is deployment configuration in this release, not an on-ledger registry or hardware-backed key manager. Configuration changes require controlled review and deployment access.

## Operational boundaries
The Compose stack binds the API to loopback on port 8000 by default. Put a properly configured TLS reverse proxy in front before remote exposure. PostgreSQL is not published to a host port by this Compose file. Back up PostgreSQL and signing keys independently. The current Compose configuration injects secrets as container environment variables; users with Docker daemon access can inspect container configuration, so restrict Docker socket/daemon access and prefer a managed secret-injection mechanism for deployments that support it. The example Compose file expects a hexadecimal PostgreSQL password so the value can be safely embedded in the connection URL; generate a random password rather than reusing a human password. Pin base-image versions/digests and review updates as part of deployment change control.

The production entrypoint runs `python -m backend.deployment_validation` before Alembic migration or API startup. It rejects placeholder or undersized database/bearer secrets, wildcard token scopes, malformed Ed25519 key material, signer/public-key mismatch, and non-PostgreSQL production database URLs. This is configuration validation, not proof of secret-manager custody, host hardening, network security, or production certification. A process crash after the file replacement but before the database commit can leave workspace bytes without a corresponding `File.Saved` event. A failed compensation returns HTTP 503 and explicitly identifies the affected workspace path as requiring manual reconciliation; it does not restore the file automatically.

### File/database recovery boundary

If a `/file/save` request returns a `manual reconciliation required` response, or the process/database fails during a save:

1. Stop further writes to the affected workspace and preserve the current workspace directory and database as separate forensic copies. Do not overwrite either copy during investigation.
2. Check database availability and run `/ledger/verify`. Preserve the complete result; an invalid result is not a reason to rewrite ledger history.
3. Inspect the latest `FileEvent` records for the affected path and compare their event IDs with the corresponding signed `File.Saved` event payloads. This establishes the recorded history, not necessarily the bytes on disk at crash time.
4. Compare the preserved workspace bytes with a known-good, time-matched workspace backup. If no reliable matching backup exists, the correct file contents cannot be reconstructed from the event record alone; obtain an authorized owner decision before restoring or recording a corrective change.
5. After the authorized recovery, perform a new normal `/file/save` operation so the corrective state receives a new signed event. Preserve the incident copies and recovery decision alongside the operational evidence.

A successful HTTP response and the compensating rollback tests do not prove crash consistency or atomicity across PostgreSQL and the filesystem. Complete a security review, backup/restore drill, and deployment-specific threat assessment before production use.

## PostgreSQL acceptance check
After applying migrations to an isolated PostgreSQL test database and configuring `DATABASE_URL`, `LEDGER_SIGNER_KEY`, and `LEDGER_SIGNER_ID`, run:

`PYTHONPATH=. python scripts/phase5_postgres_acceptance.py`

The script creates a uniquely named acceptance contract and event, verifies idempotent replay and the trusted-key ledger chain, and leaves the test records in place for inspection. Run it only against a dedicated test database; it does not delete existing contracts or data.

## Event integrity and legacy coverage

- All API-created events must be appended through the signed ledger writer. Direct ORM inserts into `events` are not an authorized event-ingestion path.
- Ledger binding version 1 verifies the historical payload-only digest. Version 2 hashes the complete event identity and content (`id`, `timestamp`, `name`, `parentId`, `payload`, and `metadata`) but does not bind signer identity. Version 3 retains complete event binding and includes `signer_id` and `binding_version` in the signed chain digest. New appends use version 3. Versions 1 and 2 remain verifiable for historical integrity, but are reported as incomplete coverage; do not rewrite historical signatures.
- Migration `20261205_02` classifies pre-existing events without ledger records in `legacy_event_baselines` as `pre-ledger-unsigned`. This is an explicit historical classification, not a signature or proof of authenticity. `/ledger/verify` reports incomplete coverage (`valid: false`) while any such baseline events remain.
- A successful verification requires every event to have a ledger record and every ledger record to pass sequence, chain, event-binding, and trusted-signature checks.
- PostgreSQL ledger writes use a transaction-scoped advisory lock. This is a single-database serialization mechanism and a throughput tradeoff; it does not coordinate independent databases or regions.
- Migration `20261205_02` is intentionally non-reversible because dropping its legacy classifications would erase provenance. Restore a tested backup and use a reviewed forward migration for rollback/recovery; do not run an automatic downgrade as a recovery plan.


## Authorized signer trust-change evidence

Signer lifecycle status remains deployment configuration. After deploying a reviewed `SIGNER_POLICIES` change, an operator can record a signed, attributable receipt through `POST /signers/{signer_id}/trust-changes`. The request requires the `signers:admin` scope, and the bearer token must map to a stable operator identity in `API_TOKEN_PRINCIPALS`. Production startup validation requires every administrative token to have exactly one such identity. Never use a person's display name alone when an organization has a durable operator or service-principal identifier.

The endpoint only records a receipt when the signer exists in `TRUSTED_SIGNER_PUBLIC_KEYS` and the deployed lifecycle policy already equals the requested new status. It does not deploy or mutate configuration. The receipt is appended as `Signer.TrustPolicyChanged` through the signed event ledger and includes the signer public-key SHA-256 fingerprint, prior status as attested by the operator, new status observed in deployed configuration, reason, change reference, and principal ID. `GET /signers/trust-changes` lists these receipts; its output is backed by normal ledger verification.

This is a post-deployment attestation, not proof that the claimed prior status was historically active, not an approval workflow, and not an independently timestamped external authorization. Preserve the source change ticket, deployment logs, reviewed configuration diff, and before/after verification output alongside the ledger receipt. The active ledger signer signs the receipt; therefore the active signer and its custody must be independent of the signer whose status is being changed. No schema migration is required.

## Independent governance authority for signer changes

Signer enrollment, retirement, and revocation now require an Ed25519 authorization signed by a governance authority whose public key is configured separately as `GOVERNANCE_AUTHORITY_PUBLIC_KEY`. The corresponding private key is an offline/bootstrap authority credential: it must not be stored in this application, its container, the operational ledger signer environment, or the ordinary API-token configuration. Provision the initial key through the bootstrap ceremony below. The governance public key must be controlled independently of the operational ledger signer. Every normal root rotation also requires a configured recovery-custodian quorum. Emergency recovery can replace a suspected-compromised current root without its signature, but only with the same independently configured quorum. Both event types are replayed from the immutable `GOVERNANCE_BOOTSTRAP_PUBLIC_KEY` anchor.

The authorization signs a canonical JSON object containing `authorization_id`, `signer_id`, the exact signer `public_key`, `prior_status`, `new_status`, `reason`, `change_reference`, `issued_at`, and `expires_at`. The signature is Ed25519 over the canonical JSON encoding of all fields except `signature`. Authorizations expire, have a maximum 24-hour validity interval, and each authorization ID may be consumed only once. Enrollment is represented by `prior_status: absent` and `new_status: active`; the signer key and active policy must already be deployed and match the signed authorization. Retirement and revocation require the prior signer key to match the signed key and the deployed policy to match the signed new status.

The endpoint still requires an attributable `signers:admin` API principal to submit the authorization and attest the deployment. The independent governance signature is the authority evidence; the API principal is the deployment actor. The resulting receipt is appended to the operational signed ledger and preserves the governance signature, root-key fingerprint, authorization ID, exact signer-key fingerprint, state transition, validity window, reason, and change reference. The endpoint records evidence only; it does not mutate deployment configuration or activate a key. New enrollment uses `prior_status: absent` and records a pre-deployment authorization receipt; deploy the matching public key and active lifecycle status only after this authorization has been recorded. Retirement and revocation receipts are post-deployment attestations and require the deployed registry and status to match the root-signed authorization.

This creates cryptographic separation between governance authorization and operational event signing. Configure `GOVERNANCE_RECOVERY_PUBLIC_KEYS` as a JSON object mapping stable custodian IDs to Ed25519 public keys, and `GOVERNANCE_RECOVERY_THRESHOLD` as an integer of at least two and no greater than the number of custodians. Production startup fails closed unless at least two valid custodian keys and a valid threshold are configured. Each rotation requires both the current-root signature and the recovery quorum. The recovery quorum is independently sufficient for emergency root replacement if the current root is compromised.

Custodian private keys must be held separately by distinct people or institutions, not copied into the application, operational signer environment, or one shared workstation. The service verifies distinct configured custodian IDs; it cannot prove that the people, devices, or key stores are actually independent. This is cryptographic threshold authorization, not hardware-backed custody, HSM enforcement, trusted external time, or an independent governance log. The bootstrap public key and recovery public-key registry remain out-of-band trust anchors and must be independently preserved. Do not claim production-grade root custody from this implementation alone.

### Independent governance evidence attestations

The governance evidence surface records quorum-signed references to evidence maintained outside the application. It does not upload, fetch, inspect, or independently validate the referenced evidence. The content hash is supplied by the submitting custodians; the service preserves that hash, reference, assertion, verification method, observation time, deployment identifiers, custodian signatures, and attributable API actor in the operational signed ledger.

`POST /governance/evidence-attestations` requires `signers:admin` and an attributable `API_TOKEN_PRINCIPALS` identity. The request supports four attestation types: `custody-ceremony`, `custodian-independence`, `recovery-approval`, and `deployment-verification`. Required fields are `attestation_id`, `attestation_type`, `subject`, `evidence_reference`, `evidence_sha256`, `assertion`, `verification_method`, `observed_at`, `issued_at`, and `expires_at`. Deployment attestations may additionally include a full `deployment_commit` and `configuration_sha256`. `recovery_signatures` must contain signatures from the configured threshold of distinct recovery custodians over the canonical JSON of every request field except `recovery_signatures` itself. The authorization window is limited to 24 hours, IDs are one-time, and expired requests are rejected.

Prepare the unsigned attestation JSON with all fields except `recovery_signatures`. Each custodian independently signs that exact JSON using `scripts/sign_governance_recovery.py`, with their own owner-only private-key file and expected registered public key. Combine the returned signatures into the `recovery_signatures` object and submit the complete JSON to the endpoint. `GET /governance/evidence-attestations` returns the recorded attestations and the current operational ledger verification result. Preserve the original evidence object, its SHA-256 digest, the signed authorization JSON, each custodian signature, the API response, and the ledger verification output in the external governance register.

Interpretation boundary: a successful response proves that the service accepted a threshold of signatures corresponding to configured public keys over the submitted attestation fields and recorded them in the signed ledger. It does not prove that custodians are different people, that the referenced evidence exists, that its digest matches its bytes, that the verification method was performed, or that the assertion is true. A deployment-verification attestation is a signed human/custodian claim about a deployment, not an automatic deployment measurement. Independent reviewers must retrieve the referenced evidence, recompute its hash, verify deployment identifiers against the source system, and record their findings independently.

### Governance root bootstrap and rotation

**Initial bootstrap ceremony**

1. Generate the first governance Ed25519 keypair on a controlled offline workstation. Keep the private key in an offline custody boundary with owner-only file permissions; do not generate it on the application host.
2. Independently record the public-key fingerprint, key ID, ceremony date, custodians, approval evidence, and recovery instructions in the organization's out-of-band governance register. Have the responsible authority verify the fingerprint through a second channel.
3. Set both `GOVERNANCE_BOOTSTRAP_PUBLIC_KEY` and `GOVERNANCE_AUTHORITY_PUBLIC_KEY` to that public key for the initial deployment. The bootstrap value is immutable for this trust lineage. Protect the bootstrap fingerprint and the register through independent backups.
4. Run deployment validation and preserve the configuration review, public-key fingerprint, custody record, and deployment evidence. A configuration file alone is not proof that the ceremony was authorized.

**Successor rotation**

1. Generate a new Ed25519 keypair offline. Preserve the successor private key in the same independent custody boundary; never place it on the application host.
2. Prepare a rotation JSON object with exactly: `rotation_id`, `prior_public_key`, `new_public_key`, `reason`, `change_reference`, `issued_at`, and `expires_at`. The validity window must not exceed 24 hours.
3. On the offline workstation, sign it using the CURRENT root private key:

```sh
python scripts/sign_governance_root_rotation.py \
  --authorization root-rotation.json \
  --current-root-private-key /secure/offline/current-root-private-key.hex
```

4. Obtain signatures over the exact unsigned rotation JSON from at least `GOVERNANCE_RECOVERY_THRESHOLD` distinct custodians. Each custodian uses `scripts/sign_governance_recovery.py` with their own owner-only private-key file and the matching configured public key. Combine the resulting `{custodian_id: signature}` entries into `recovery_signatures`, then add the current-root signature using `scripts/sign_governance_root_rotation.py`.
5. Submit the signed request to `POST /governance/root-rotations` using an attributable `signers:admin` operator identity. The service verifies the current root and recovery quorum against the configured registry and reconstructed chain, then records a `Governance.RootRotated` event signed by the operational ledger signer. The response explicitly says `successor-authorized-not-deployed`; it does not activate the new root.
6. Review `GET /governance/root-rotations`. Confirm the chain is valid and the successor fingerprint matches the offline ceremony record. Preserve the signed request, response, event ID, ledger verification, and approvals.
7. Only after successful verification, deploy `GOVERNANCE_AUTHORITY_PUBLIC_KEY` as the successor. Keep `GOVERNANCE_BOOTSTRAP_PUBLIC_KEY` and the recovery-custodian registry unchanged. Startup validation checks the configured quorum; `/governance/root-rotations` reconstructs the active key by replaying signed events.
8. Verify the reconstructed chain after deployment. Do not delete prior governance events or replace trust anchors to make a failed chain appear valid.

**Compromise and recovery**

- If the current root is suspected compromised, stop governance changes and preserve the repository, deployment configuration, signed authorizations, ledger, and backups. Do not trust new signatures from that root merely because they verify cryptographically.
- A successor rotation signed by a compromised root cannot independently restore trust. Stop normal rotations and use `POST /governance/root-recoveries` with an emergency recovery authorization signed by the configured recovery quorum. The authorization includes `recovery_id`, `prior_public_key`, `new_public_key`, `reason`, `change_reference`, `compromise_statement`, `issued_at`, and `expires_at`; it must be valid for no more than 24 hours. Each custodian signs the exact unsigned JSON with `scripts/sign_governance_recovery.py`. The endpoint records `Governance.RootRecovered` and returns `successor-authorized-not-deployed`; deploy the successor only after independently reviewing the event and evidence.
- If the bootstrap private key is lost, the recovery quorum can still authorize a successor because replay is anchored to the bootstrap **public** key, not its private key. If the bootstrap public key or recovery-custodian registry itself is unavailable or untrusted, this implementation cannot establish a trustworthy lineage automatically; a separately reviewed trust-lineage migration and human adjudication are required. Never silently overwrite either trust anchor.
- The chain provides cryptographic continuity and tamper detection relative to the bootstrap public key; it does not prove that the bootstrap key was originally authorized, that custodians were uncompromised, or that event timestamps are externally trusted.

### Creating an offline governance authorization

Prepare a JSON file containing exactly the unsigned authorization fields listed above. On a controlled offline workstation, store the governance private key in a file readable only by its owner (`chmod 600 governance-private-key.hex`) and run:

```sh
python scripts/sign_governance_authorization.py \\
  --authorization signer-change.json \\
  --private-key /secure/offline/governance-private-key.hex
```

The tool prints the signed request JSON. Transfer only that signed request to the authorized deployment operator/API workflow. Never copy the private-key file to the application host, repository, container, or API environment. Independently compare the derived public key with the deployed `GOVERNANCE_AUTHORITY_PUBLIC_KEY` before issuing authorizations.

### Independent offline verification of governance evidence (Closure 011)

`scripts/verify_governance_evidence.py` independently checks an exported evidence-attestation bundle without calling the application API or mutating its database. The input bundle is either `{ "attestations": [{ "payload": <recorded-event-payload> }] }` or a single `{ "payload": <recorded-event-payload> }`. Export the exact `payload` object returned by `GET /governance/evidence-attestations`.

The verifier requires a separate trust file, distributed and governed independently from the bundle:

```json
{
  "recovery_public_keys": {
    "custodian-a": "<64-character Ed25519 public-key hex>",
    "custodian-b": "<64-character Ed25519 public-key hex>"
  },
  "recovery_threshold": 2
}
```

Run it with `PYTHONPATH=. python scripts/verify_governance_evidence.py bundle.json --trust recovery-trust.json --evidence-root ./evidence --expected-commit <independently-established-commit> --expected-config-sha256 <independently-established-config-sha256> --output verification-report.json`. Evidence references must be relative paths beneath `--evidence-root`; the verifier rejects path traversal. Without evidence bytes, or without independently established deployment comparison values, the relevant checks are `UNVERIFIABLE`, not `PASS`. Exit codes are 0 for PASS, 1 for FAIL, and 2 for UNVERIFIABLE.

The verifier checks the configured recovery-key uniqueness, Ed25519 quorum signatures over the original request fields, evidence-file SHA-256 when bytes are supplied, and deployment commit/configuration equality only when independent expected values are supplied. Reports are deterministic for identical inputs. Keep the trust file and external expected deployment values outside the attestation bundle's custody boundary; a self-supplied trust file is not an independent trust anchor. This tool does not establish real-world custodian identity, key custody, truth of assertions, trusted time, or the fact that a deployment was live. It verifies supplied artifacts and comparisons only.

### Independent event-ledger replay and attestation reconciliation (Closure 012)

`scripts/verify_ledger_export.py` independently replays a read-only JSON export of the event ledger. It recomputes event-binding hashes, v1/v2 historical chain hashes and v3 signer-bound chain hashes, checks sequential ledger order and previous-hash linkage, verifies each operational Ed25519 signature, reconciles every event to exactly one ledger record or an explicit legacy baseline, and independently re-verifies the recovery-custodian signatures on every `Governance.EvidenceAttested` event.

Export the complete `events`, `ledger`, and `legacy_event_baselines` tables into the documented JSON schema in the script's module docstring. Each event must include `seq`, `id`, `timestamp`, `name`, `parentId`, `payload`, `metadata`, and `created_at`. Each ledger row must include `seq`, `event_seq`, `prev_hash`, `payload_hash`, `chain_hash`, `signature_hex` (hex-encoded bytes), `signer_id`, `binding_version`, and `created_at`. Include all legacy baseline rows with `event_seq`, `event_id`, and `classification`.

The separately governed trust JSON must include `trusted_signer_public_keys`, `signer_policies`, `governance_recovery_public_keys`, and `governance_recovery_threshold`. Example invocation: `PYTHONPATH=. python scripts/verify_ledger_export.py ledger-export.json --trust independent-trust.json --output replay-report.json`. Exit codes are 0 for PASS, 1 for FAIL, and 2 for INCOMPLETE. A fully cryptographically valid export containing explicitly classified unsigned legacy events is INCOMPLETE, not PASS. Any missing/unclassified events, ledger gaps, hash mismatches, invalid/untrusted signatures, signer revocation, or attestation quorum/reconciliation failures produce FAIL.

The verifier sorts ledger rows by their declared sequence and validates the sequence and hash chain; it does not treat JSON array presentation order as ledger order. It is independent of the application's verification endpoint but consumes an exported snapshot. Therefore the export's completeness and authenticity must be established through a separate acquisition/custody process; this tool cannot prove that the exporting database supplied every row, that the snapshot was taken atomically, or that trust anchors are authentic. Preserve the raw export, trust file, acquisition record, and generated report together under independent evidence custody. This replay does not establish physical custodian identity, key custody, trusted time, or assertion truth.

### Authenticated evidence export and custody package (Closure 013)

The export pipeline creates an **unsigned** read-only snapshot package containing `ledger-export.json` and `manifest.json`. It uses a SQLAlchemy transaction to read `events`, `ledger`, and `legacy_event_baselines` in sequence order. PostgreSQL uses `REPEATABLE READ` and `SET TRANSACTION READ ONLY`, and records the PostgreSQL transaction snapshot token. SQLite uses one read transaction. Other dialects are labeled with a generic transaction strategy; no stronger isolation guarantee is claimed.

The unsigned manifest binds the export SHA-256, byte length, record counts, explicit non-secret source ID, source dialect, snapshot strategy/token, acquisition timestamps, and exporter version. **The database export host never receives the custody private key.** Transfer the package to a separately controlled custody workstation. There, `scripts/sign_evidence_manifest.py` signs the manifest using a dedicated Ed25519 custody key. This key must not be the API operational signer or governance recovery key. Keep the private key on the offline workstation with owner-only permissions (`chmod 600`); do not place it in the repository, application environment, container, or database host. The exporter refuses to overwrite a non-empty output directory.

Example workflow:

```bash
# On the authorized source/export host, use a read-only database credential where available.
PYTHONPATH=. .venv311/bin/python scripts/export_ledger_evidence.py \
  --database-url "$DATABASE_URL" \
  --source-id nova-prod-primary \
  --output-dir /secure/staging/nova-export-001

# Transfer the unsigned package to the independently controlled custody workstation.
# On that workstation, generate or access the separately governed Ed25519 key.
chmod 600 /secure/offline/nova-evidence-custody.key
PYTHONPATH=. .venv311/bin/python scripts/sign_evidence_manifest.py \
  /secure/staging/nova-export-001 \
  --custody-signing-key-file /secure/offline/nova-evidence-custody.key

# Record the custody public key through an independent channel and transfer the
# signed package to an independent verification host.
PYTHONPATH=. .venv311/bin/python scripts/verify_evidence_package.py \
  /secure/evidence/nova-export-001 \
  --trusted-custody-public-key <out-of-band-custody-public-key-hex>

# Only after package verification succeeds, replay the ledger using the separate
# operational and recovery trust anchors described in Closure 012.
PYTHONPATH=. .venv311/bin/python scripts/verify_ledger_export.py \
  /secure/evidence/nova-export-001/ledger-export.json \
  --trust /secure/trust/independent-ledger-trust.json \
  --output /secure/evidence/nova-export-001/replay-report.json
```

The offline signer refuses insecure key-file permissions, symlinks, malformed keys, and already-signed manifests. The package verifier requires the custody public key through an independent channel; trusting only the public key embedded in the manifest would not authenticate the package. The raw export, signed manifest, out-of-band public-key record, acquisition authorization, source identity record, package verification report, and replay report should be preserved together in independently controlled evidence storage. Use a read-only database role and a controlled host; the tool's SELECT-only behavior is not a substitute for database-level least privilege.

Interpretation boundary: a valid package signature and matching digest establish that the supplied export bytes match a manifest signed by the holder of the corresponding custody private key. They do not prove that the source database is genuine, that the snapshot includes every intended row, that the acquisition host or operator is trustworthy, or that the signer is independent. PostgreSQL snapshot semantics are stronger than the generic fallback; SQLite's transaction is local and must not be described as a PostgreSQL-grade externally coordinated snapshot. Closure 013 provides authenticated package custody and reproducible integrity checks, not proof of source completeness or physical custody independence.

### Closure 014 controlled PostgreSQL acceptance evidence

A controlled acceptance run was executed against an isolated ephemeral PostgreSQL 16.16 instance and a dedicated empty database, not the existing application database. The current exporter, separate offline-signing step, package verifier, and ledger replay were exercised end to end. The snapshot reported `REPEATABLE READ; READ ONLY`; the exported fixture contained 2 events, 2 v3 ledger records, and 0 legacy baselines. The out-of-band custody manifest signature and export digest verified, and the independent replay returned PASS with the two-custodian attestation quorum verified.

Negative acceptance cases were also exercised: changing export bytes after manifest signing caused package verification to FAIL; changing a ledger event payload caused replay to FAIL on event binding, chain hash, and operational signature; the attestation's own reconciliation returned FAIL when its event payload was tampered; and tampering an earlier ledger event caused the later attestation record to be classified as descending from an invalid prior record. The verifier does not allow a later attestation to retain a PASS sub-result when its ledger chain ancestry has failed.

The ephemeral test database and test signing keys were generated solely for this acceptance run. The machine-local acceptance package and report were written under `/tmp/nova-closure014/`; they are not production evidence and must not be represented as such. The controlled run demonstrates PostgreSQL snapshot behavior and end-to-end mechanics, not completeness or trustworthiness of any production database, source host, or real-world custodian.

## Integrity Closure 016 — operational hardening

### Database privilege separation

The revised Compose topology uses a bootstrap-only PostgreSQL account, a `nova_migrator` owner account for Alembic, and a `nova_runtime` application account with DML privileges only. The API service receives only `RUNTIME_PASSWORD`; the one-shot migration service receives `MIGRATION_PASSWORD`. Role provisioning is performed by `scripts/provision-db-roles.sh` and `scripts/db-roles.sql`. Set three independent high-entropy values in the deployment environment: `POSTGRES_PASSWORD`, `MIGRATION_PASSWORD`, and `RUNTIME_PASSWORD`. Never reuse a value.

**Volume transition warning:** the Compose volume is deliberately versioned as `nova-continuity-postgres-v2`. Existing `nova-postgres` data is not migrated, mounted, or deleted by this change. Provisioning is intended for a newly initialized v2 volume. Existing installations require a separately reviewed, backed-up ownership/role migration before cutover; do not point the new services at the legacy volume.

### Non-root application

The API image runs as UID/GID 10001 (`nova`). The workspace directory is created and owned by that account. Verify mounted volumes and any externally mounted paths are writable by UID 10001 before deployment.

### Encrypted backups and restore

`scripts/backup-postgres.sh` requires `age`, Docker Compose, `AGE_RECIPIENT`, `BACKUP_DIR`, and `RUNTIME_PASSWORD`. It produces a custom-format `pg_dump` encrypted to the offline age recipient and writes a SHA-256 sidecar. Store the age identity separately from the database host and backup destination. Protect backup directory permissions and retain copies off-host.

`scripts/restore-postgres.sh` verifies the checksum, decrypts with an offline `AGE_IDENTITY`, and restores to an explicitly supplied `RESTORE_DATABASE_URL` using `pg_restore` without dropping existing objects. The target must be a newly prepared, empty isolated database. After restore, independently verify expected row counts, event/ledger replay, signer trust, and application behavior. This script is a procedure, not evidence that a recovery drill has passed. Record backup age, restore duration, RPO/RTO, and verification results for every drill.

### Secrets and transport security

The Compose configuration continues to consume deployment secrets through environment interpolation; this is not a secret-manager integration. Restrict host access, `.env` permissions, Docker daemon access, and process inspection. Use independent high-entropy credentials and rotate them under change control. API publication remains loopback-bound (`127.0.0.1:8000`); terminate TLS at a separately managed reverse proxy or ingress with valid certificates, strict TLS policy, and authenticated administrative access. No TLS proxy, certificate automation, managed secret store, or centralized alerting is provisioned by this closure.

### Acceptance boundaries

The PostgreSQL CI job checks that a runtime role cannot create schema objects. It is a narrow privilege regression test, not a full migration/restore acceptance. The Compose role-provisioning flow assumes a fresh v2 data volume. Production remains blocked until an existing-volume migration plan, an encrypted backup/restore drill with independently checked ledger replay, TLS ingress, production secret custody, monitoring/incident response, and documented RPO/RTO are evidenced.
