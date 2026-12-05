#!/bin/sh
# Encrypted custom-format PostgreSQL backup; requires age and Docker Compose.
set -eu
: "${AGE_RECIPIENT:?Set AGE_RECIPIENT to the offline backup recipient}"
: "${BACKUP_DIR:?Set BACKUP_DIR to a protected destination}"
mkdir -p "$BACKUP_DIR"
umask 077
stamp=$(date -u +%Y%m%dT%H%M%SZ)
plain="$BACKUP_DIR/nova-$stamp.dump"
encrypted="$plain.age"
manifest="$encrypted.sha256"
trap 'rm -f "$plain"' EXIT
# Read-only dump uses runtime role; password supplied only to container environment.
docker compose exec -T -e PGPASSWORD="${RUNTIME_PASSWORD:?Set RUNTIME_PASSWORD}" db pg_dump -h 127.0.0.1 -U nova_runtime -d nova -Fc > "$plain"
test -s "$plain"
age -r "$AGE_RECIPIENT" -o "$encrypted" "$plain"
shasum -a 256 "$encrypted" > "$manifest"
printf 'Encrypted backup: %s\nSHA-256 manifest: %s\n' "$encrypted" "$manifest"
