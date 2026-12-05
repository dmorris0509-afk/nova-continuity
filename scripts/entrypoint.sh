#!/bin/sh
set -eu
python -m backend.deployment_validation
alembic -c /app/alembic.ini upgrade head
exec uvicorn backend.main:app --host 0.0.0.0 --port 8000
