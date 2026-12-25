-- Adding and removing passkeys while signed in. The API still has no DELETE on credentials.
CREATE POLICY passkey_step_up ON @schema@.challenges FOR INSERT TO aegis_api
    WITH CHECK (purpose IN ('passkey_confirm','passkey_add','passkey_remove')
                AND user_id=@schema@.aegis_identity());

GRANT SELECT(id) ON @schema@.credentials TO aegis_recovery_owner;
GRANT CREATE ON SCHEMA @schema@ TO aegis_recovery_owner;
-- Remove one passkey of the current account, only while another one (the one that just confirmed)
-- and the calling session are still valid. Ends every other session of the account.
CREATE FUNCTION @schema@.aegis_retire_passkey(target text, kept text, sid text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid text := @schema@.aegis_identity();
BEGIN
    IF uid IS NULL OR target IS NULL OR kept IS NULL OR target = kept THEN RETURN false; END IF;
    -- One at a time per account: otherwise two passkeys could each remove the other.
    PERFORM pg_advisory_xact_lock(hashtext('aegis-passkeys'), hashtext(uid));
    IF NOT EXISTS (SELECT 1 FROM @schema@.credentials WHERE id=kept AND user_id=uid)
       OR NOT EXISTS (SELECT 1 FROM @schema@.sessions WHERE id=sid AND user_id=uid AND NOT revoked
                      AND expires_at>clock_timestamp()) THEN
        RETURN false;
    END IF;
    -- Delete first: a sign-in with this passkey holds its row until its session is stored.
    DELETE FROM @schema@.credentials WHERE id=target AND user_id=uid;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE @schema@.sessions SET revoked=true WHERE user_id=uid AND id<>sid AND NOT revoked;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION @schema@.aegis_retire_passkey(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_retire_passkey(text,text,text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_retire_passkey(text,text,text) OWNER TO aegis_recovery_owner;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_recovery_owner;
