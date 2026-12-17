-- Applied by migrations once Postgres is the primary DB.
-- 1) The app role can append to the audit log but never change or delete history.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM aegis_app;
GRANT INSERT, SELECT ON audit_events TO aegis_app;

-- 2) Row-level security: a request can only see its own user's rows.
--    The API sets the user per transaction:  SET LOCAL app.user_id = '<uuid>';
ALTER TABLE credentials ENABLE ROW LEVEL SECURITY;
CREATE POLICY credentials_owner ON credentials
  USING (user_id = current_setting('app.user_id', true));

ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY sessions_owner ON sessions
  USING (user_id = current_setting('app.user_id', true));

-- Vault, Site Scan etc. tables get the same policy as they're added.
