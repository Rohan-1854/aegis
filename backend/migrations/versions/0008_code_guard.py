"""Add account-scoped Code Guard repository and report rows."""
from pathlib import Path

from alembic import op
import sqlalchemy as sa

revision = "0008_code_guard"
down_revision = "0007_alert_code_worker"


def upgrade():
    connection = op.get_bind()
    if connection.dialect.name == "sqlite":
        op.create_table(
            "code_guard_repos",
            sa.Column("id", sa.String(36), nullable=False),
            sa.Column("user_id", sa.String(36), nullable=False),
            sa.Column("full_name", sa.String(200), nullable=False),
            sa.Column("repo_id", sa.BigInteger(), nullable=True),
            sa.Column("owner_id", sa.BigInteger(), nullable=True),
            sa.Column("challenge_digest", sa.String(64), nullable=False),
            sa.Column("challenge_expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("state", sa.String(12), nullable=False),
            sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("verification_expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_proved_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_authorized_sha", sa.String(40), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint("state IN ('pending','verified','unavailable','lost','expired')",
                               name="code_guard_repo_state"),
            sa.CheckConstraint("repo_id IS NULL OR repo_id > 0", name="code_guard_repo_id_positive"),
            sa.CheckConstraint("owner_id IS NULL OR owner_id > 0", name="code_guard_owner_id_positive"),
            sa.CheckConstraint(
                "state NOT IN ('verified','unavailable','lost','expired') OR "
                "(repo_id IS NOT NULL AND owner_id IS NOT NULL AND verified_at IS NOT NULL "
                "AND verification_expires_at IS NOT NULL AND last_proved_at IS NOT NULL "
                "AND last_authorized_sha IS NOT NULL)",
                name="code_guard_repo_verified_fields",
            ),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("id", "user_id", name="uq_code_guard_repos_id_user"),
            sa.UniqueConstraint("user_id", "full_name", name="uq_code_guard_repos_user_name"),
            sa.UniqueConstraint("user_id", "repo_id", name="uq_code_guard_repos_user_repo"),
        )
        op.create_index("ix_code_guard_repos_user_state", "code_guard_repos", ["user_id", "state"])
        op.create_table(
            "code_guard_reports",
            sa.Column("id", sa.String(36), nullable=False),
            sa.Column("integration_id", sa.String(36), nullable=False),
            sa.Column("user_id", sa.String(36), nullable=False),
            sa.Column("commit_sha", sa.String(40), nullable=False),
            sa.Column("complete", sa.Boolean(), nullable=False),
            sa.Column("result", sa.JSON(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["integration_id", "user_id"], ["code_guard_repos.id", "code_guard_repos.user_id"],
                                    ondelete="CASCADE", name="fk_code_guard_reports_repo_user"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_code_guard_reports_repo_created", "code_guard_reports", ["integration_id", "created_at"])
        op.create_index("ix_code_guard_reports_user_created", "code_guard_reports", ["user_id", "created_at"])
        return

    if connection.dialect.name != "postgresql":
        raise RuntimeError("Code Guard migration requires PostgreSQL")
    schema = connection.dialect.default_schema_name
    if schema != "public" and not schema.startswith("migration_test_"):
        raise RuntimeError("Unexpected deployment schema")
    quoted = connection.dialect.identifier_preparer.quote_identifier(schema)
    script = Path(__file__).with_suffix(".sql").read_text(encoding="utf-8")
    connection.exec_driver_sql(script.replace("@schema@", quoted), execution_options={"no_parameters": True})


def downgrade():
    raise RuntimeError("Restore the verified backup rather than weakening tenant isolation")
