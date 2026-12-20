"""Serialize family writes and invalidate outstanding invitations on leave."""
from pathlib import Path

from alembic import op

revision = "0013_family_revoke"
down_revision = "0012_account_recovery"


def upgrade():
    connection = op.get_bind()
    if connection.dialect.name == "sqlite":
        connection.exec_driver_sql("DELETE FROM vault_invites WHERE vault_id IN (SELECT id FROM vaults WHERE needs_rotation)")
        return
    schema = connection.dialect.default_schema_name
    if schema != "public" and not schema.startswith("migration_test_"):
        raise RuntimeError("Unexpected deployment schema")
    quoted = connection.dialect.identifier_preparer.quote_identifier(schema)
    script = Path(__file__).with_suffix(".sql").read_text(encoding="utf-8")
    connection.exec_driver_sql(script.replace("@schema@", quoted), execution_options={"no_parameters": True})


def downgrade():
    raise RuntimeError("Old clients cannot safely write frozen vaults")
