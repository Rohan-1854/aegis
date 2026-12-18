"""Use a separately supplied migrator connection only."""
from alembic import context
from sqlalchemy import create_engine, func, pool, select
import os

from app.core.db import Base
from app.modules.alerts import models as alerts
from app.modules.sitescan import models as sitescan
from app.modules.vault import models as vault


def migrate(connection):
    context.configure(connection=connection, target_metadata=Base.metadata,
                      compare_type=True, compare_server_default=True)
    with context.begin_transaction():
        context.run_migrations()


connection = context.config.attributes.get("connection")
if connection is not None:  # tests use an isolated transaction
    migrate(connection)
else:
    engine = create_engine(os.environ["AEGIS_MIGRATION_URL"], poolclass=pool.NullPool)
    if engine.dialect.name != "postgresql":
        raise RuntimeError("Use PostgreSQL for deployed migrations")
    with engine.begin() as conn:
        # Reserve the same transaction-scoped lock for every Aegis revision.
        # Concurrent deployment jobs must fail before inspecting the version.
        if not conn.scalar(select(func.pg_try_advisory_xact_lock(0x41454749, 1))):
            raise RuntimeError("Another Aegis migration is running. Retry after it finishes.")
        migrate(conn)
