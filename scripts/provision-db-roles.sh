#!/bin/sh
set -eu
: "${POSTGRES_PASSWORD:?required}"
: "${MIGRATION_PASSWORD:?required}"
: "${RUNTIME_PASSWORD:?required}"
PGPASSWORD="$POSTGRES_PASSWORD" psql "host=db port=5432 dbname=postgres user=nova_bootstrap" \
  -v migration_password="$MIGRATION_PASSWORD" -v runtime_password="$RUNTIME_PASSWORD" \
  -f /scripts/db-roles.sql
