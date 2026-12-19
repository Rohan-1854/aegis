"""Move email-code issuance, quotas and verification behind guarded database functions."""
from pathlib import Path

from alembic import op
import sqlalchemy as sa

revision = "0007_alert_code_worker"
down_revision = "0006_alert_policies"


def upgrade():
    connection = op.get_bind()
    if connection.dialect.name != "postgresql":
        # The migration guard tests use SQLite. Production privileges and RLS are PostgreSQL-only,
        # but keep the portable table shape in sync so Alembic's metadata check remains meaningful.
        if connection.dialect.name == "sqlite":
            op.create_table(
                "alert_code_requests",
                sa.Column("id", sa.String(36), primary_key=True),
                sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
                sa.Column("channel_id", sa.String(36), nullable=False),
                sa.Column("address_key", sa.String(254), nullable=False),
                sa.Column("status", sa.String(10), nullable=False),
                sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
                sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
                sa.Column("retry_until", sa.DateTime(timezone=True), nullable=True),
                sa.Column("code_expires_at", sa.DateTime(timezone=True), nullable=True),
                sa.CheckConstraint(
                    "status IN ('pending','claimed','sending','sent','failed','verified')",
                    name="alert_code_request_status",
                ),
            )
            for column in ("user_id", "channel_id", "address_key", "status", "created_at"):
                op.create_index(f"ix_alert_code_requests_{column}", "alert_code_requests", [column])
            with op.batch_alter_table("alert_codes", recreate="always") as batch:
                batch.add_column(sa.Column("issue_request_id", sa.String(36), nullable=True))
                batch.create_foreign_key(
                    "fk_alert_codes_issue_request_id_alert_code_requests",
                    "alert_code_requests", ["issue_request_id"], ["id"], ondelete="CASCADE"
                )
            op.create_index("ix_alert_codes_issue_request_id", "alert_codes", ["issue_request_id"])
        return
    schema = connection.dialect.default_schema_name
    if schema != "public" and not schema.startswith("migration_test_"):
        raise RuntimeError("Unexpected deployment schema")
    quoted = connection.dialect.identifier_preparer.quote_identifier(schema)
    script = Path(__file__).with_suffix(".sql").read_text(encoding="utf-8")
    connection.exec_driver_sql(script.replace("@schema@", quoted), execution_options={"no_parameters": True})


def downgrade():
    raise RuntimeError("Restore the verified backup rather than disabling row protection")
