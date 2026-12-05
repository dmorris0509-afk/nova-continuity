#!/bin/sh
set -eu
python -m backend.deployment_validation
alembic -c /app/alembic.ini upgrade head
exec /app/scripts/api-entrypoint.sh
