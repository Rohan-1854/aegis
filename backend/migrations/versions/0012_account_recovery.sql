ALTER TABLE @schema@.account_recovery ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.account_recovery FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE ON @schema@.account_recovery TO aegis_gate;
CREATE POLICY gate_recovery ON @schema@.account_recovery TO aegis_gate USING (true) WITH CHECK (true);
GRANT DELETE ON @schema@.credentials TO aegis_gate;
CREATE POLICY gate_retire ON @schema@.credentials FOR DELETE TO aegis_gate USING (true);
GRANT UPDATE(revoked) ON @schema@.sessions TO aegis_gate;
CREATE POLICY gate_revoke ON @schema@.sessions FOR UPDATE TO aegis_gate USING (true) WITH CHECK (revoked);
GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;

CREATE FUNCTION @schema@.aegis_issue_recovery(replacement text, sid text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid text := @schema@.aegis_identity();
BEGIN
    INSERT INTO @schema@.account_recovery(user_id,digest) VALUES(uid,replacement)
    ON CONFLICT(user_id) DO UPDATE SET digest=excluded.digest,reserved_ceremony_id=NULL,reserved_until=NULL;
    -- Recheck after acquiring the recovery row. A concurrent recovery may have revoked this session.
    IF NOT EXISTS (SELECT 1 FROM @schema@.sessions WHERE id=sid AND user_id=uid AND NOT revoked
                   AND expires_at>clock_timestamp()) THEN
        RAISE EXCEPTION 'Inactive session' USING ERRCODE='23514';
    END IF;
END $$;

CREATE FUNCTION @schema@.aegis_reserve_recovery(candidate text, ceremony text) RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE @schema@.account_recovery
    SET reserved_ceremony_id=ceremony,reserved_until=clock_timestamp()+interval '10 minutes'
    WHERE digest=candidate AND (reserved_until IS NULL OR reserved_until<=clock_timestamp())
    RETURNING user_id::text
$$;

CREATE FUNCTION @schema@.aegis_consume_recovery(candidate text, ceremony text, replacement text, fresh bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid text;
BEGIN
    UPDATE @schema@.account_recovery
       SET digest=replacement,reserved_ceremony_id=NULL,reserved_until=NULL
     WHERE digest=candidate AND reserved_ceremony_id=ceremony AND reserved_until>clock_timestamp()
    RETURNING user_id INTO uid;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF EXISTS (SELECT 1 FROM @schema@.credentials WHERE user_id=uid AND credential_id=fresh) THEN
        RAISE EXCEPTION 'Replacement credential required' USING ERRCODE='23514';
    END IF;
    DELETE FROM @schema@.credentials WHERE user_id=uid;
    UPDATE @schema@.sessions SET revoked=true WHERE user_id=uid AND NOT revoked;
    INSERT INTO @schema@.notifications(id,user_id,kind,severity,title,body,link,created_at)
    VALUES(gen_random_uuid()::text,uid,'account.recovered','high','Account recovered',
           'Review your account security in Aegis.','/dashboard',clock_timestamp());
    RETURN uid;
END $$;
REVOKE ALL ON FUNCTION @schema@.aegis_issue_recovery(text,text), @schema@.aegis_reserve_recovery(text,text),
    @schema@.aegis_consume_recovery(text,text,text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_issue_recovery(text,text), @schema@.aegis_reserve_recovery(text,text),
    @schema@.aegis_consume_recovery(text,text,text,bytea) TO aegis_api;
ALTER FUNCTION @schema@.aegis_issue_recovery(text,text) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_reserve_recovery(text,text) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_consume_recovery(text,text,text,bytea) OWNER TO aegis_gate;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;
