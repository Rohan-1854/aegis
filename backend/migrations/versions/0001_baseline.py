"""Frozen pre-Alembic schema. Never import live ORM definitions here."""
from alembic import context, op
from alembic.autogenerate import compare_metadata
import sqlalchemy as sa

revision = "0001_baseline"
down_revision = None
schema = sa.MetaData()

sa.Table('alert_state', schema,
    sa.Column('key', sa.String(length=64), nullable=False),
    sa.Column('value', sa.String(length=200), nullable=False),
    sa.PrimaryKeyConstraint('key')
)

sa.Table('audit_events', schema,
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('user_id', sa.String(length=36), nullable=True),
    sa.Column('action', sa.String(length=64), nullable=False),
    sa.Column('outcome', sa.String(length=16), nullable=False),
    sa.Column('ip', sa.String(length=64), nullable=True),
    sa.Column('user_agent', sa.String(length=256), nullable=True),
    sa.Column('details', sa.JSON(), nullable=True),
    sa.Column('prev_hash', sa.String(length=64), nullable=False),
    sa.Column('row_hash', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_audit_events_action", schema.tables["audit_events"].c["action"], unique=False)
sa.Index("ix_audit_events_created_at", schema.tables["audit_events"].c["created_at"], unique=False)
sa.Index("ix_audit_events_user_id", schema.tables["audit_events"].c["user_id"], unique=False)

sa.Table('challenges', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('challenge', sa.LargeBinary(length=64), nullable=False),
    sa.Column('purpose', sa.String(length=16), nullable=False),
    sa.Column('user_id', sa.String(length=36), nullable=True),
    sa.Column('pending_username', sa.String(length=64), nullable=True),
    sa.Column('pending_display_name', sa.String(length=128), nullable=True),
    sa.Column('pending_user_handle', sa.LargeBinary(length=64), nullable=True),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
)

sa.Table('users', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('username', sa.String(length=64), nullable=False),
    sa.Column('display_name', sa.String(length=128), nullable=False),
    sa.Column('webauthn_user_handle', sa.LargeBinary(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('webauthn_user_handle')
)
sa.Index("ix_users_username", schema.tables["users"].c["username"], unique=True)

sa.Table('alert_channels', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('user_id', sa.String(length=36), nullable=False),
    sa.Column('type', sa.String(length=16), nullable=False),
    sa.Column('label', sa.String(length=120), nullable=False),
    sa.Column('target', sa.JSON(), nullable=False),
    sa.Column('verified', sa.Boolean(), nullable=False),
    sa.Column('min_severity', sa.String(length=8), nullable=False),
    sa.Column('fail_count', sa.Integer(), nullable=False),
    sa.Column('last_error', sa.String(length=200), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_alert_channels_user_id", schema.tables["alert_channels"].c["user_id"], unique=False)

sa.Table('credentials', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('user_id', sa.String(length=36), nullable=False),
    sa.Column('credential_id', sa.LargeBinary(length=1024), nullable=False),
    sa.Column('public_key', sa.LargeBinary(length=2048), nullable=False),
    sa.Column('sign_count', sa.Integer(), nullable=False),
    sa.Column('transports', sa.JSON(), nullable=True),
    sa.Column('nickname', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_credentials_credential_id", schema.tables["credentials"].c["credential_id"], unique=True)
sa.Index("ix_credentials_user_id", schema.tables["credentials"].c["user_id"], unique=False)

sa.Table('notifications', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('user_id', sa.String(length=36), nullable=False),
    sa.Column('kind', sa.String(length=64), nullable=False),
    sa.Column('severity', sa.String(length=8), nullable=False),
    sa.Column('title', sa.String(length=160), nullable=False),
    sa.Column('body', sa.Text(), nullable=False),
    sa.Column('link', sa.String(length=200), nullable=False),
    sa.Column('dedupe_key', sa.String(length=160), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('read_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_notifications_created_at", schema.tables["notifications"].c["created_at"], unique=False)
sa.Index("ix_notifications_dedupe_key", schema.tables["notifications"].c["dedupe_key"], unique=False)
sa.Index("ix_notifications_user_id", schema.tables["notifications"].c["user_id"], unique=False)

sa.Table('sessions', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('user_id', sa.String(length=36), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('ip', sa.String(length=64), nullable=True),
    sa.Column('user_agent', sa.String(length=256), nullable=True),
    sa.Column('revoked', sa.Boolean(), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_sessions_token_hash", schema.tables["sessions"].c["token_hash"], unique=True)
sa.Index("ix_sessions_user_id", schema.tables["sessions"].c["user_id"], unique=False)

sa.Table('sites', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('user_id', sa.String(length=36), nullable=False),
    sa.Column('host', sa.String(length=253), nullable=False),
    sa.Column('verify_token', sa.String(length=64), nullable=False),
    sa.Column('verified', sa.Boolean(), nullable=False),
    sa.Column('verified_method', sa.String(length=8), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('user_id', 'host')
)
sa.Index("ix_sites_user_id", schema.tables["sites"].c["user_id"], unique=False)

sa.Table('vault_health', schema,
    sa.Column('user_id', sa.String(length=36), nullable=False),
    sa.Column('score', sa.Integer(), nullable=False),
    sa.Column('total', sa.Integer(), nullable=False),
    sa.Column('weak', sa.Integer(), nullable=False),
    sa.Column('reused', sa.Integer(), nullable=False),
    sa.Column('breached', sa.Integer(), nullable=False),
    sa.Column('expiring', sa.Integer(), nullable=False),
    sa.Column('breach_checked', sa.Boolean(), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('user_id')
)

sa.Table('vault_unlock_methods', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('user_id', sa.String(length=36), nullable=False),
    sa.Column('type', sa.String(length=16), nullable=False),
    sa.Column('credential_id', sa.String(length=1400), nullable=True),
    sa.Column('salt', sa.LargeBinary(length=32), nullable=False),
    sa.Column('kdf', sa.JSON(), nullable=True),
    sa.Column('wrapped_uk', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_vault_unlock_methods_credential_id", schema.tables["vault_unlock_methods"].c["credential_id"], unique=False)
sa.Index("ix_vault_unlock_methods_user_id", schema.tables["vault_unlock_methods"].c["user_id"], unique=False)

sa.Table('vault_user_keys', schema,
    sa.Column('user_id', sa.String(length=36), nullable=False),
    sa.Column('public_key', sa.LargeBinary(length=32), nullable=False),
    sa.Column('enc_private_key', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('user_id')
)

sa.Table('vaults', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('owner_id', sa.String(length=36), nullable=False),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('enc_name', sa.JSON(), nullable=True),
    sa.Column('key_epoch', sa.Integer(), nullable=False),
    sa.Column('needs_rotation', sa.Boolean(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['owner_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_vaults_owner_id", schema.tables["vaults"].c["owner_id"], unique=False)

sa.Table('alert_codes', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('user_id', sa.String(length=36), nullable=False),
    sa.Column('channel_id', sa.String(length=36), nullable=True),
    sa.Column('purpose', sa.String(length=16), nullable=False),
    sa.Column('code_hash', sa.String(length=64), nullable=False),
    sa.Column('attempts', sa.Integer(), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['channel_id'], ['alert_channels.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_alert_codes_code_hash", schema.tables["alert_codes"].c["code_hash"], unique=False)
sa.Index("ix_alert_codes_user_id", schema.tables["alert_codes"].c["user_id"], unique=False)

sa.Table('alert_deliveries', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('notification_id', sa.String(length=36), nullable=False),
    sa.Column('channel_id', sa.String(length=36), nullable=False),
    sa.Column('status', sa.String(length=10), nullable=False),
    sa.Column('attempts', sa.Integer(), nullable=False),
    sa.Column('next_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('error', sa.String(length=200), nullable=True),
    sa.Column('sent_at', sa.DateTime(timezone=True), nullable=True),
    sa.ForeignKeyConstraint(['channel_id'], ['alert_channels.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['notification_id'], ['notifications.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_alert_deliveries_channel_id", schema.tables["alert_deliveries"].c["channel_id"], unique=False)
sa.Index("ix_alert_deliveries_notification_id", schema.tables["alert_deliveries"].c["notification_id"], unique=False)
sa.Index("ix_alert_deliveries_status", schema.tables["alert_deliveries"].c["status"], unique=False)

sa.Table('site_scans', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('site_id', sa.String(length=36), nullable=False),
    sa.Column('score', sa.Integer(), nullable=False),
    sa.Column('grade', sa.String(length=2), nullable=False),
    sa.Column('deep', sa.Boolean(), nullable=False),
    sa.Column('result', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['site_id'], ['sites.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_site_scans_site_id", schema.tables["site_scans"].c["site_id"], unique=False)

sa.Table('vault_emergency', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('owner_id', sa.String(length=36), nullable=False),
    sa.Column('vault_id', sa.String(length=36), nullable=False),
    sa.Column('contact_user_id', sa.String(length=36), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('wait_hours', sa.Integer(), nullable=False),
    sa.Column('enc_secret', sa.JSON(), nullable=False),
    sa.Column('mac', sa.String(length=64), nullable=True),
    sa.Column('wrapped_vk', sa.JSON(), nullable=True),
    sa.Column('requested_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['contact_user_id'], ['users.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['owner_id'], ['users.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['vault_id'], ['vaults.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_vault_emergency_contact_user_id", schema.tables["vault_emergency"].c["contact_user_id"], unique=False)
sa.Index("ix_vault_emergency_owner_id", schema.tables["vault_emergency"].c["owner_id"], unique=False)

sa.Table('vault_invites', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('vault_id', sa.String(length=36), nullable=False),
    sa.Column('created_by', sa.String(length=36), nullable=False),
    sa.Column('enc_secret', sa.JSON(), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('accepted_user_id', sa.String(length=36), nullable=True),
    sa.Column('mac', sa.String(length=64), nullable=True),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['accepted_user_id'], ['users.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['vault_id'], ['vaults.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_vault_invites_vault_id", schema.tables["vault_invites"].c["vault_id"], unique=False)

sa.Table('vault_items', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('vault_id', sa.String(length=36), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('enc_key', sa.JSON(), nullable=False),
    sa.Column('data', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['vault_id'], ['vaults.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_vault_items_vault_id", schema.tables["vault_items"].c["vault_id"], unique=False)

sa.Table('vault_members', schema,
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('vault_id', sa.String(length=36), nullable=False),
    sa.Column('user_id', sa.String(length=36), nullable=False),
    sa.Column('role', sa.String(length=16), nullable=False),
    sa.Column('wrapped_vk', sa.JSON(), nullable=False),
    sa.Column('enc_pin', sa.JSON(), nullable=True),
    sa.Column('added_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['vault_id'], ['vaults.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('vault_id', 'user_id')
)
sa.Index("ix_vault_members_user_id", schema.tables["vault_members"].c["user_id"], unique=False)
sa.Index("ix_vault_members_vault_id", schema.tables["vault_members"].c["vault_id"], unique=False)

sa.Table('vault_files', schema,
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('vault_id', sa.String(length=36), nullable=False),
    sa.Column('item_id', sa.String(length=36), nullable=False),
    sa.Column('enc_key', sa.JSON(), nullable=False),
    sa.Column('enc_meta', sa.JSON(), nullable=False),
    sa.Column('chunk_count', sa.Integer(), nullable=False),
    sa.Column('total_bytes', sa.Integer(), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['item_id'], ['vault_items.id'], ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['vault_id'], ['vaults.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
)
sa.Index("ix_vault_files_item_id", schema.tables["vault_files"].c["item_id"], unique=False)
sa.Index("ix_vault_files_vault_id", schema.tables["vault_files"].c["vault_id"], unique=False)

def upgrade():
    connection = op.get_bind()
    inspector = sa.inspect(connection)
    tables = set(inspector.get_table_names()) - {"alembic_version"}
    if not tables:
        for table in schema.sorted_tables:
            table.create(connection)
        return

    if context.get_x_argument(as_dictionary=True).get("adopt") != "baseline":
        raise RuntimeError("Existing database requires explicit adoption after backup and schema review")
    if tables != set(schema.tables) or compare_metadata(op.get_context(), schema):
        raise RuntimeError("Existing tables differ from the baseline. Resolve drift before migration.")
    for table in schema.tables.values():
        actual = inspector.get_pk_constraint(table.name)["constrained_columns"]
        if actual != list(table.primary_key.columns.keys()) or inspector.get_check_constraints(table.name):
            raise RuntimeError(f"Unexpected constraints on {table.name}")


def downgrade():
    raise RuntimeError("Restore the verified backup to reverse baseline adoption")
