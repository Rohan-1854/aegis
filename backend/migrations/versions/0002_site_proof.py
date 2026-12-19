"""Count consecutive absent ownership proofs without changing legacy verification."""
from alembic import op
import sqlalchemy as sa

revision = "0002_site_proof"
down_revision = "0001_baseline"


def upgrade():
    op.add_column("sites", sa.Column("verify_failures", sa.Integer(), nullable=False, server_default="0"))


def downgrade():
    op.drop_column("sites", "verify_failures")
