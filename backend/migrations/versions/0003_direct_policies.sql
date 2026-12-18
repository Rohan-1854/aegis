-- The provisioner owns the schema or holds its grant option. The function
-- owner may not log in and never receives BYPASSRLS or membership in the API.
REVOKE CREATE ON SCHEMA @schema@ FROM PUBLIC;
GRANT USAGE ON SCHEMA @schema@ TO aegis_gate, aegis_api, aegis_worker;
GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

GRANT SELECT ON @schema@.alembic_version TO aegis_api, aegis_worker;
GRANT SELECT, INSERT ON @schema@.credentials, @schema@.sessions TO aegis_api;
GRANT UPDATE(sign_count, last_used_at) ON @schema@.credentials TO aegis_api;
GRANT UPDATE(last_seen_at, revoked) ON @schema@.sessions TO aegis_api;
GRANT SELECT, INSERT ON @schema@.vault_user_keys TO aegis_api;
GRANT SELECT, INSERT, DELETE ON @schema@.vault_unlock_methods TO aegis_api;
GRANT SELECT, INSERT, UPDATE ON @schema@.vault_health TO aegis_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON @schema@.sites TO aegis_api;
GRANT SELECT, INSERT, DELETE ON @schema@.site_scans TO aegis_api;
GRANT SELECT ON @schema@.audit_events TO aegis_api;

-- Fail closed when the setting is missing or reset to an empty string.
CREATE FUNCTION @schema@.aegis_identity() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp
AS $$ SELECT NULLIF(current_setting('aegis.user_id', true), '') $$;
REVOKE ALL ON FUNCTION @schema@.aegis_identity() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_identity() TO aegis_api, aegis_gate;

ALTER TABLE @schema@.credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY credential_owner ON @schema@.credentials TO aegis_api
    USING (user_id = @schema@.aegis_identity()) WITH CHECK (user_id = @schema@.aegis_identity());
ALTER TABLE @schema@.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY session_owner ON @schema@.sessions TO aegis_api
    USING (user_id = @schema@.aegis_identity()) WITH CHECK (user_id = @schema@.aegis_identity());
ALTER TABLE @schema@.vault_unlock_methods ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_unlock_methods FORCE ROW LEVEL SECURITY;
CREATE POLICY unlock_owner ON @schema@.vault_unlock_methods TO aegis_api
    USING (user_id = @schema@.aegis_identity()) WITH CHECK (user_id = @schema@.aegis_identity());
ALTER TABLE @schema@.vault_health ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_health FORCE ROW LEVEL SECURITY;
CREATE POLICY health_owner ON @schema@.vault_health TO aegis_api
    USING (user_id = @schema@.aegis_identity()) WITH CHECK (user_id = @schema@.aegis_identity());
ALTER TABLE @schema@.vault_user_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_user_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY key_owner ON @schema@.vault_user_keys TO aegis_api
    USING (user_id = @schema@.aegis_identity()) WITH CHECK (user_id = @schema@.aegis_identity());
ALTER TABLE @schema@.sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.sites FORCE ROW LEVEL SECURITY;
CREATE POLICY site_owner ON @schema@.sites TO aegis_api
    USING (user_id = @schema@.aegis_identity()) WITH CHECK (user_id = @schema@.aegis_identity());
ALTER TABLE @schema@.site_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.site_scans FORCE ROW LEVEL SECURITY;
CREATE POLICY scan_owner ON @schema@.site_scans TO aegis_api
    USING (EXISTS (SELECT 1 FROM @schema@.sites s WHERE s.id = site_id))
    WITH CHECK (EXISTS (SELECT 1 FROM @schema@.sites s WHERE s.id = site_id));
ALTER TABLE @schema@.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY own_history ON @schema@.audit_events FOR SELECT TO aegis_api
    USING (user_id = @schema@.aegis_identity());

-- Only the non-login definer can read across principals for these lookups.
GRANT SELECT(id, user_id, public_key, sign_count, credential_id) ON @schema@.credentials TO aegis_gate;
CREATE POLICY credential_lookup ON @schema@.credentials FOR SELECT TO aegis_gate USING (true);
CREATE FUNCTION @schema@.aegis_credential(raw bytea)
RETURNS TABLE(id varchar, user_id varchar, public_key bytea, sign_count integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT c.id, c.user_id, c.public_key, c.sign_count
      FROM @schema@.credentials c WHERE c.credential_id = raw $$;
ALTER FUNCTION @schema@.aegis_credential(bytea) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_credential(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_credential(bytea) TO aegis_api;

GRANT SELECT(id, user_id, token_hash, revoked, expires_at, last_seen_at) ON @schema@.sessions TO aegis_gate;
CREATE POLICY session_lookup ON @schema@.sessions FOR SELECT TO aegis_gate USING (true);
CREATE FUNCTION @schema@.aegis_session(digest text)
RETURNS TABLE(id varchar, user_id varchar, revoked boolean, expires_at timestamptz, last_seen_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT s.id, s.user_id, s.revoked, s.expires_at, s.last_seen_at
      FROM @schema@.sessions s WHERE s.token_hash = digest AND NOT s.revoked AND s.expires_at > now() $$;
ALTER FUNCTION @schema@.aegis_session(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_session(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_session(text) TO aegis_api;

GRANT SELECT(user_id, public_key) ON @schema@.vault_user_keys TO aegis_gate;
GRANT SELECT(created_by, accepted_user_id, status) ON @schema@.vault_invites TO aegis_gate;
GRANT SELECT(owner_id, contact_user_id) ON @schema@.vault_emergency TO aegis_gate;
CREATE POLICY peer_lookup ON @schema@.vault_user_keys FOR SELECT TO aegis_gate USING (true);
CREATE FUNCTION @schema@.aegis_peer_key(peer text) RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$ SELECT k.public_key FROM @schema@.vault_user_keys k WHERE k.user_id = peer AND (
    EXISTS (SELECT 1 FROM @schema@.vault_invites i WHERE i.created_by = @schema@.aegis_identity()
        AND i.accepted_user_id = peer AND i.status = 'accepted')
    OR EXISTS (SELECT 1 FROM @schema@.vault_emergency e WHERE e.owner_id = @schema@.aegis_identity()
        AND e.contact_user_id = peer)) $$;
ALTER FUNCTION @schema@.aegis_peer_key(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_peer_key(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_peer_key(text) TO aegis_api;

GRANT SELECT(id, row_hash), INSERT ON @schema@.audit_events TO aegis_gate;
GRANT USAGE ON SEQUENCE @schema@.audit_events_id_seq TO aegis_gate;
CREATE POLICY chain_read ON @schema@.audit_events FOR SELECT TO aegis_gate USING (true);
CREATE POLICY chain_write ON @schema@.audit_events FOR INSERT TO aegis_gate WITH CHECK (true);
CREATE FUNCTION @schema@.aegis_audit_tip() RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(1095063369, 2);
    RETURN (SELECT row_hash FROM @schema@.audit_events ORDER BY id DESC LIMIT 1);
END $$;
REVOKE ALL ON FUNCTION @schema@.aegis_audit_tip() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_audit_tip() TO aegis_api, aegis_worker;
ALTER FUNCTION @schema@.aegis_audit_tip() OWNER TO aegis_gate;

CREATE FUNCTION @schema@.aegis_audit_append(uid text, act text, outcome_value text, addr text,
    agent text, payload json, at_time timestamptz, previous text, digest text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE inserted integer;
BEGIN
    IF previous IS DISTINCT FROM coalesce(@schema@.aegis_audit_tip(), repeat('0', 64))
       OR digest IS NULL OR digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'Invalid audit chain predecessor or digest';
    END IF;
    INSERT INTO @schema@.audit_events (user_id, action, outcome, ip, user_agent, details, created_at, prev_hash, row_hash)
        VALUES (uid, act, outcome_value, addr, agent, payload, at_time, previous, digest) RETURNING id INTO inserted;
    RETURN inserted;
END $$;
REVOKE ALL ON FUNCTION @schema@.aegis_audit_append FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_audit_append TO aegis_api, aegis_worker;
ALTER FUNCTION @schema@.aegis_audit_append OWNER TO aegis_gate;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;
