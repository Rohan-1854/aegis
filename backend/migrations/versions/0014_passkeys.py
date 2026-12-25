"""Let a signed-in person add a passkey, or remove one with another."""
from pathlib import Path

from alembic import op

revision = "0014_passkeys"
down_revision = "0013_family_revoke"


def upgrade():
    connection = op.get_bind()
    if connection.dialect.name == "sqlite":
        return
    schema = connection.dialect.default_schema_name
    if schema != "public" and not schema.startswith("migration_test_"):
        raise RuntimeError("Unexpected deployment schema")
    quoted = connection.dialect.identifier_preparer.quote_identifier(schema)
    script = Path(__file__).with_suffix(".sql").read_text(encoding="utf-8")
    connection.exec_driver_sql(script.replace("@schema@", quoted), execution_options={"no_parameters": True})


def downgrade():
    raise RuntimeError("Restore a verified backup rather than reverting credential policies")
