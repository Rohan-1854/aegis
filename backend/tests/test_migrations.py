"""Exercise migration guards without touching the configured runtime database."""
from argparse import Namespace
from datetime import datetime, timezone
import os
from pathlib import Path
import secrets

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from app.core.db import check_revision


@pytest.mark.skipif(not os.getenv("AEGIS_TEST_DATABASE_URL"), reason="needs PostgreSQL")
def test_concurrent_deployment_fails_before_migrating(monkeypatch):
    url = os.environ["AEGIS_TEST_DATABASE_URL"]
    monkeypatch.setenv("AEGIS_MIGRATION_URL", url)
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    with sa.create_engine(url, poolclass=sa.pool.NullPool).begin() as holder:
        holder.execute(sa.select(sa.func.pg_advisory_xact_lock(0x41454749, 1)))
        with pytest.raises(RuntimeError, match="Another Aegis migration"):
            command.upgrade(config, "head")
    command.check(config)


@pytest.fixture
def migration():
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    url = os.getenv("AEGIS_TEST_DATABASE_URL")
    if not url:
        with sa.create_engine("sqlite://").begin() as conn:
            config.attributes["connection"] = conn
            yield config, conn
        return

    # Each case has its own empty schema, separate from the API suite.
    schema = "migration_test_" + secrets.token_hex(8)
    admin = sa.create_engine(url, poolclass=sa.pool.NullPool)
    isolated = sa.create_engine(url, poolclass=sa.pool.NullPool,
                                connect_args={"options": f"-csearch_path={schema}"})
    with admin.begin() as conn:
        conn.execute(sa.schema.CreateSchema(schema))
    try:
        with isolated.begin() as conn:
            assert sa.inspect(conn).default_schema_name == schema
            config.attributes["connection"] = conn
            yield config, conn
    finally:
        with admin.begin() as conn:
            conn.execute(sa.schema.DropSchema(schema, cascade=True))


def test_empty_and_stale_databases(migration):
    config, conn = migration
    with pytest.raises(RuntimeError, match="revision mismatch"):
        check_revision(conn)
    command.upgrade(config, "0001_baseline")
    with pytest.raises(RuntimeError, match="revision mismatch"):
        check_revision(conn)
    command.upgrade(config, "head")
    command.upgrade(config, "head")
    check_revision(conn)
    command.check(config)


def test_legacy_adoption_preserves_site(migration):
    config, conn = migration
    baseline = ScriptDirectory.from_config(config).get_revision("0001_baseline").module.schema
    baseline.create_all(conn)
    with pytest.raises(RuntimeError, match="explicit adoption"):
        command.upgrade(config, "head")
    now = datetime.now(timezone.utc)
    conn.execute(baseline.tables["users"].insert().values(
        id="owner", username="owner", display_name="Owner", webauthn_user_handle=b"test", created_at=now))
    conn.execute(baseline.tables["sites"].insert().values(
        id="site", user_id="owner", host="example.org", verify_token="test", verified=True, created_at=now))
    config.cmd_opts = Namespace(x=["adopt=baseline"])
    command.upgrade(config, "head")
    sites = sa.Table("sites", sa.MetaData(), autoload_with=conn)
    assert conn.execute(sa.select(sites.c.verified, sites.c.verify_failures)).one() == (True, 0)
    check_revision(conn)


def test_refuse_schema_drift(migration):
    config, conn = migration
    baseline = ScriptDirectory.from_config(config).get_revision("0001_baseline").module.schema
    baseline.create_all(conn)
    conn.exec_driver_sql("ALTER TABLE sites ADD COLUMN unexpected INTEGER")
    config.cmd_opts = Namespace(x=["adopt=baseline"])
    with pytest.raises(RuntimeError, match="differ"):
        command.upgrade(config, "head")
    with pytest.raises(RuntimeError, match="revision mismatch"):
        check_revision(conn)
