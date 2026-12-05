#!/bin/sh
# Restore into an explicitly prepared, empty target database; never drops objects.
set -eu
: "${BACKUP_FILE:?Set BACKUP_FILE to the .dump.age file}"
: "${AGE_IDENTITY:?Set AGE_IDENTITY to the offline age identity file}"
: "${RESTORE_DATABASE_URL:?Set RESTORE_DATABASE_URL to an isolated empty target DB}"
command -v age >/dev/null 2>&1 || { echo 'age is required' >&2; exit 1; }
shasum -a 256 -c "$BACKUP_FILE.sha256"
umask 077
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
age -d -i "$AGE_IDENTITY" -o "$tmp" "$BACKUP_FILE"
test -s "$tmp"
pg_restore --exit-on-error --no-owner --dbname="$RESTORE_DATABASE_URL" "$tmp"
printf 'Restore command completed. Run application-level ledger and row-count verification before acceptance.\n'
