# Nova Continuity operations

## Local tests
Use Python 3.11:
`python -m pip install -r backend/requirements.txt`
`python -m pytest backend/tests -q`

## Container deployment
1. Copy `.env.example` to `.env`.
2. Replace every placeholder. Never commit `.env`.
3. Generate an Ed25519 signing keypair. Put the 32-byte private key hex in `LEDGER_SIGNER_KEY`; put the matching public key hex under the exact same signer ID in `TRUSTED_SIGNER_PUBLIC_KEYS`.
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

## Operational boundaries
The Compose stack binds the API to loopback on port 8000 by default. Put a properly configured TLS reverse proxy in front before remote exposure. Back up PostgreSQL and signing keys independently. The filesystem and database cannot participate in one atomic transaction; file-save rollback is compensating behavior, not a distributed transaction. Complete a security review, backup/restore drill, and deployment-specific threat assessment before production use.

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
