#!/bin/sh
# Disposable CI-only encrypted PostgreSQL restore acceptance. Never run against production.
set -eu
: "${PGPASSWORD:?CI bootstrap password required}"
: "${MIGRATION_PASSWORD:?CI migration password required}"
: "${RUNTIME_PASSWORD:?CI runtime password required}"
: "${DATABASE_URL:?CI migration database URL required}"
: "${SOURCE_PSQL_URL:?CI source psql URL required}"
: "${PYTHON:?Python executable required}"
command -v age >/dev/null 2>&1
command -v docker >/dev/null 2>&1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
target_url="postgresql+psycopg://postgres:${PGPASSWORD}@localhost:5432/nova_restore_test"
target_cli_url="postgresql://postgres:${PGPASSWORD}@localhost:5432/nova_restore_test"
pg_container=$(docker ps -q --filter ancestor=postgres:16-alpine | head -n 1)
test -n "$pg_container"
export PGPASSWORD
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"
export CI_TRUST_FILE="$work/ledger-trust.json"
# Migrations are applied by the migration principal, never the runtime principal.
DATABASE_URL="$DATABASE_URL" "$PYTHON" -m alembic upgrade head
# Representative, non-empty source rows; event is explicitly classified as legacy.
psql "$SOURCE_PSQL_URL" -v ON_ERROR_STOP=1 <<'SQL'
INSERT INTO events (id, timestamp, name, payload, metadata) VALUES ('ci-restore-event-001', 1796472000, 'Recovery.CI.Fixture', '{"fixture":true}', '{"source":"ci-restore"}');
INSERT INTO legacy_event_baselines (event_seq, event_id, classification)
SELECT seq, id, 'pre-ledger-unsigned' FROM events WHERE id='ci-restore-event-001';
INSERT INTO receipts (id, "eventId", status, details) VALUES ('ci-restore-receipt-001', 'ci-restore-event-001', 'accepted', 'CI restore fixture');
INSERT INTO file_events (id, "eventId", path, timestamp) VALUES ('ci-restore-file-001', 'ci-restore-event-001', 'fixture/recovery.txt', 1796472000);
SQL
# Add one genuinely signed v3 ledger event with an ephemeral test-only signer.
"$PYTHON" - <<'PYLEDGER'
import json, os
from pathlib import Path
from nacl.signing import SigningKey
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from backend.ledger.append import append_event_with_ledger
from backend.ledger.crypto import LocalSigner
key = SigningKey.generate()
signer_id = "ci-restore-ephemeral-signer"
engine = create_engine(os.environ["DATABASE_URL"].replace("postgresql://", "postgresql+psycopg://", 1))
with Session(engine) as db:
    append_event_with_ledger(db, {"id":"ci-restore-ledger-event-001", "timestamp":1796472001, "name":"Recovery.CI.SignedFixture", "payload":{"fixture":True,"purpose":"independent-replay"}, "metadata":{"source":"ci-restore"}}, LocalSigner(key.encode().hex()), signer_id=signer_id)
Path(os.environ["CI_TRUST_FILE"]).write_text(json.dumps({"trusted_signer_public_keys":{signer_id:key.verify_key.encode().hex()},"signer_policies":{},"governance_recovery_public_keys":{},"governance_recovery_threshold":None}, sort_keys=True))
engine.dispose()
PYLEDGER
# Ensure runtime can read all objects created by this migration set, including the migration table.
psql -h localhost -U postgres -d nova_test -v ON_ERROR_STOP=1 -c 'GRANT USAGE ON SCHEMA public TO nova_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA public TO nova_runtime; GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO nova_runtime'
# Dump using the restricted runtime principal, then encrypt with an ephemeral CI-only age key.
if ! docker exec -e PGPASSWORD="$RUNTIME_PASSWORD" "$pg_container" pg_dump -h localhost -U nova_runtime -d nova_test -Fc > "$work/source.dump" 2> "$work/pg_dump.log"; then cat "$work/pg_dump.log" >&2; exit 1; fi
age-keygen -o "$work/age-key" 2> "$work/age-keygen.log"
recipient=$(awk 'tolower($0) ~ /public key:/ {print $NF}' "$work/age-keygen.log")
test -n "$recipient"
age -r "$recipient" -o "$work/source.dump.age" "$work/source.dump"
age -d -i "$work/age-key" -o "$work/decrypted.dump" "$work/source.dump.age"
cmp "$work/source.dump" "$work/decrypted.dump"
# Create a distinct empty target DB; no DROP/overwrite operation is used.
docker exec -e PGPASSWORD="$PGPASSWORD" "$pg_container" psql -h localhost -U postgres -d postgres -v ON_ERROR_STOP=1 -c 'CREATE DATABASE nova_restore_test'
docker exec -i -e PGPASSWORD="$PGPASSWORD" "$pg_container" pg_restore --exit-on-error --no-owner --dbname="$target_cli_url" < "$work/decrypted.dump"
# Compare relevant source and restored row counts.
for table in events ledger legacy_event_baselines receipts file_events contracts idempotency_records; do
  source_count=$(psql "$SOURCE_PSQL_URL" -Atqc "SELECT count(*) FROM public.\"$table\"")
  target_count=$(psql "$target_cli_url" -Atqc "SELECT count(*) FROM public.\"$table\"")
  printf '%s source=%s restored=%s\n' "$table" "$source_count" "$target_count"
  test "$source_count" = "$target_count"
done
# Export from the restored PostgreSQL database and verify custody package.
"$PYTHON" scripts/export_ledger_evidence.py --database-url "$target_url" --output-dir "$work/export" --source-id ci-restored-postgres
"$PYTHON" -c 'from nacl.signing import SigningKey; import pathlib,sys; p=pathlib.Path(sys.argv[1]); p.write_text(SigningKey.generate().encode().hex()); p.chmod(0o600)' "$work/custody.key"
"$PYTHON" scripts/sign_evidence_manifest.py "$work/export" --custody-signing-key-file "$work/custody.key" > "$work/sign-result.json"
public_key=$("$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1]))["custody_signer_public_key"])' "$work/sign-result.json")
"$PYTHON" scripts/verify_evidence_package.py "$work/export" --trusted-custody-public-key "$public_key"
"$PYTHON" scripts/verify_ledger_export.py "$work/export/ledger-export.json" --trust "$work/ledger-trust.json" > "$work/ledger-replay.json"
cat "$work/ledger-replay.json"
printf 'CI PostgreSQL encrypted restore acceptance: PASS\n'
