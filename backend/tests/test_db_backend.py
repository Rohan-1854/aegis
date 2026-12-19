"""Guard: when CI asks for Postgres, the suite must really be talking to Postgres."""
import os

import pytest

from app.core.db import engine


@pytest.mark.skipif(not os.getenv("AEGIS_TEST_DATABASE_URL"), reason="SQLite run")
def test_suite_runs_on_requested_database():
    assert engine.dialect.name == "postgresql"
    with engine.connect() as c:
        assert c.exec_driver_sql("select version()").scalar().startswith("PostgreSQL 17")
