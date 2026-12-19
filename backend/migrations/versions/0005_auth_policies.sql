ALTER TABLE @schema@.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.users FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON @schema@.users TO aegis_api;
CREATE POLICY own_account ON @schema@.users TO aegis_api
    USING (id = @schema@.aegis_identity()) WITH CHECK (id = @schema@.aegis_identity());
CREATE POLICY account_lookup ON @schema@.users FOR SELECT TO aegis_gate USING (true);
ALTER TABLE @schema@.challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.challenges FORCE ROW LEVEL SECURITY;
GRANT INSERT ON @schema@.challenges TO aegis_api;
GRANT SELECT, DELETE ON @schema@.challenges TO aegis_gate;
CREATE POLICY issue_challenge ON @schema@.challenges FOR INSERT TO aegis_api
    WITH CHECK (purpose IN ('register','login') AND user_id IS NULL);
CREATE POLICY consume_challenge ON @schema@.challenges TO aegis_gate USING (true);

GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;
CREATE FUNCTION @schema@.aegis_username_taken(candidate text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM @schema@.users WHERE username = candidate)
$$;
CREATE FUNCTION @schema@.aegis_peer_profile(peer text)
RETURNS TABLE(id varchar, display_name varchar, username varchar, public_key bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT u.id, u.display_name, u.username, @schema@.aegis_peer_key(peer)
    FROM @schema@.users u WHERE u.id = peer AND @schema@.aegis_peer_key(peer) IS NOT NULL
$$;
CREATE FUNCTION @schema@.aegis_take_challenge(cid text, ceremony text)
RETURNS SETOF @schema@.challenges
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH consumed AS (DELETE FROM @schema@.challenges WHERE id = cid RETURNING *)
    SELECT * FROM consumed WHERE purpose = ceremony AND expires_at > statement_timestamp()
$$;
CREATE FUNCTION @schema@.aegis_purge_challenges() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM @schema@.challenges WHERE expires_at <= statement_timestamp()
$$;
REVOKE ALL ON FUNCTION @schema@.aegis_username_taken(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_username_taken(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_username_taken(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_peer_profile(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_peer_profile(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_peer_profile(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_take_challenge(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_take_challenge(text,text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_take_challenge(text,text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_purge_challenges() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_purge_challenges() TO aegis_api;
ALTER FUNCTION @schema@.aegis_purge_challenges() OWNER TO aegis_gate;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;
