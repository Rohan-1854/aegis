"""One recovery credential and at most one reservation per account."""
from pathlib import Path

from alembic import op
import sqlalchemy as sa

revision = "0012_account_recovery"
down_revision = "0011_alert_budget"


def upgrade():
    op.create_table(
        "account_recovery",
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("digest", sa.String(64), unique=True, nullable=False),
        sa.Column("reserved_ceremony_id", sa.String(64), unique=True),
        sa.Column("reserved_until", sa.DateTime(timezone=True)),
    )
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
    raise RuntimeError("Restore a verified backup rather than reverting credential retirement")
