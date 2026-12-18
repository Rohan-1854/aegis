"""First PostgreSQL policy set. Role provisioning is a separate admin step."""
from pathlib import Path

from alembic import op

revision = "0003_direct_policies"
down_revision = "0002_site_proof"


def upgrade():
    connection = op.get_bind()
    if connection.dialect.name != "postgresql":
        return
    schema = connection.dialect.default_schema_name
    if schema != "public" and not schema.startswith("migration_test_"):
        raise RuntimeError("Unexpected deployment schema")
    quoted = connection.dialect.identifier_preparer.quote_identifier(schema)
    # Only a frozen SQL resource and a dialect-quoted identifier enter this script.
    # All DDL, function ownership changes and permission revocations are atomic.
    script = Path(__file__).with_suffix(".sql").read_text(encoding="utf-8")
    connection.exec_driver_sql(script.replace("@schema@", quoted), execution_options={"no_parameters": True})


def downgrade():
    raise RuntimeError("Restore the verified backup rather than disabling row protection")
