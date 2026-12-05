"""PostgreSQL-only privilege regression; activated by TEST_POSTGRES_URL."""
import os
import uuid
import pytest
from sqlalchemy import create_engine, text

URL = os.getenv("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL is not configured")


def test_runtime_role_can_dml_but_cannot_own_schema():
    engine = create_engine(URL)
    table = "closure016_probe_" + uuid.uuid4().hex
    try:
        with engine.connect() as connection:
            with pytest.raises(Exception):
                connection.execute(text(f'CREATE TABLE public."{table}" (id integer primary key)'))
                connection.rollback()
            connection.rollback()
            # The provisioned acceptance fixture table is owned by the migration role.
            connection.execute(text("INSERT INTO public.runtime_probe (id, value) VALUES (916, 'closure016')"))
            connection.execute(text("UPDATE public.runtime_probe SET value='verified' WHERE id=916"))
            value = connection.execute(text("SELECT value FROM public.runtime_probe WHERE id=916")).scalar_one()
            assert value == "verified"
            connection.rollback()
    finally:
        engine.dispose()
