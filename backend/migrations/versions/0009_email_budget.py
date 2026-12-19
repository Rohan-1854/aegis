"""Charge a global email issuance budget and write only keyed destination digests."""
from pathlib import Path

from alembic import op
import sqlalchemy as sa

revision = "0009_email_budget"
down_revision = "0008_code_guard"


def upgrade():
    policy = op.create_table(
        "email_budget_policy",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("hourly_limit", sa.Integer(), nullable=False),
        sa.CheckConstraint("id = 1 AND hourly_limit > 0", name="valid_email_budget"),
    )
    op.bulk_insert(policy, [{"id": 1, "hourly_limit": 100}])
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
    raise RuntimeError("Restore a verified backup to revert the email quota transition")
