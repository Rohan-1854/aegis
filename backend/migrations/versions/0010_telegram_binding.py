"""Require authenticated Telegram confirmation."""
from pathlib import Path

from alembic import op
import sqlalchemy as sa

revision = "0010_telegram_binding"
down_revision = "0009_email_budget"


def upgrade():
    op.create_table(
        "telegram_bindings",
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("token_hash", sa.String(64), unique=True),
        sa.Column("chat_id", sa.BigInteger()),
        sa.Column("code_hash", sa.String(64)),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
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
    raise RuntimeError("Restore a verified backup rather than enabling unconfirmed bindings")
