"""Limit external alert fanout and classify terminal delivery failures."""
from pathlib import Path

from alembic import op
import sqlalchemy as sa

revision = "0011_alert_budget"
down_revision = "0010_telegram_binding"


def upgrade():
    connection = op.get_bind()
    policy = op.create_table(
        "alert_budget_policy",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("hourly_limit", sa.Integer(), nullable=False),
        sa.CheckConstraint("id = 1 AND hourly_limit > 0", name="valid_alert_budget"),
    )
    op.bulk_insert(policy, [{"id": 1, "hourly_limit": 60}])
    for field in ("external_charged", "external_suppressed"):
        op.add_column("notifications", sa.Column(field, sa.Integer(), server_default="0", nullable=False))
    op.add_column("notifications", sa.Column("charged_at", sa.DateTime(timezone=True)))
    op.create_index("ix_notifications_charged_at", "notifications", ["charged_at"])
    op.add_column("alert_deliveries", sa.Column("failed_at", sa.DateTime(timezone=True)))
    if connection.dialect.name == "sqlite":
        connection.exec_driver_sql("UPDATE alert_deliveries SET error='other' WHERE error IS NOT NULL")
        connection.exec_driver_sql("UPDATE alert_channels SET last_error='other' WHERE last_error IS NOT NULL")
        return
    schema = connection.dialect.default_schema_name
    if schema != "public" and not schema.startswith("migration_test_"):
        raise RuntimeError("Unexpected deployment schema")
    quoted = connection.dialect.identifier_preparer.quote_identifier(schema)
    script = Path(__file__).with_suffix(".sql").read_text(encoding="utf-8")
    connection.exec_driver_sql(script.replace("@schema@", quoted), execution_options={"no_parameters": True})


def downgrade():
    raise RuntimeError("Restore a verified backup rather than removing alert budgets")
