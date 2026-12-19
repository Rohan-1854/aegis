-- Email issuance rows are written only through quota-enforcing functions. The address key is
-- retained for at most 24 hours so deleting and recreating a channel cannot reset its quota.
CREATE TABLE @schema@.alert_code_requests (
    id varchar(36) PRIMARY KEY,
    user_id varchar(36) NOT NULL REFERENCES @schema@.users(id) ON DELETE CASCADE,
    channel_id varchar(36) NOT NULL,
    address_key varchar(254) NOT NULL,
    status varchar(10) NOT NULL,
    created_at timestamptz NOT NULL,
    claimed_at timestamptz NULL,
    retry_until timestamptz NULL,
    code_expires_at timestamptz NULL,
    CONSTRAINT alert_code_request_status CHECK (status IN ('pending','claimed','sending','sent','failed','verified'))
);
CREATE INDEX ix_alert_code_requests_user_id ON @schema@.alert_code_requests(user_id);
CREATE INDEX ix_alert_code_requests_channel_id ON @schema@.alert_code_requests(channel_id);
CREATE INDEX ix_alert_code_requests_address_key ON @schema@.alert_code_requests(address_key);
CREATE INDEX ix_alert_code_requests_status ON @schema@.alert_code_requests(status);
CREATE INDEX ix_alert_code_requests_created_at ON @schema@.alert_code_requests(created_at);

ALTER TABLE @schema@.alert_codes
    ADD COLUMN issue_request_id varchar(36) NULL
    REFERENCES @schema@.alert_code_requests(id) ON DELETE CASCADE;
CREATE INDEX ix_alert_codes_issue_request_id ON @schema@.alert_codes(issue_request_id);

ALTER TABLE @schema@.alert_code_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.alert_code_requests FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON @schema@.alert_code_requests TO aegis_gate;
CREATE POLICY gate_alert_code_requests ON @schema@.alert_code_requests TO aegis_gate
    USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE(attempts), DELETE ON @schema@.alert_codes TO aegis_gate;
CREATE POLICY gate_alert_codes ON @schema@.alert_codes TO aegis_gate USING (true) WITH CHECK (true);
GRANT SELECT(type,target,label,fail_count,last_error) ON @schema@.alert_channels TO aegis_gate;
GRANT INSERT, UPDATE(target,label,verified,fail_count,last_error) ON @schema@.alert_channels TO aegis_gate;
CREATE POLICY gate_linked_telegram ON @schema@.alert_channels FOR INSERT TO aegis_gate
    WITH CHECK (type = 'telegram');
CREATE POLICY gate_update_alert_channel ON @schema@.alert_channels FOR UPDATE TO aegis_gate
    USING (true) WITH CHECK (true);

-- The API can request only Telegram link rows directly. Email hashes and attempts are handled by
-- aegis_verify_email_code and are never readable or writable as arbitrary API rows.
REVOKE SELECT, UPDATE(attempts), DELETE ON @schema@.alert_codes FROM aegis_api;
GRANT INSERT ON @schema@.alert_codes TO aegis_api;
DROP POLICY own_codes ON @schema@.alert_codes;
CREATE POLICY own_telegram_code_insert ON @schema@.alert_codes FOR INSERT TO aegis_api
    WITH CHECK (user_id = @schema@.aegis_identity() AND purpose = 'telegram' AND channel_id IS NULL);
REVOKE UPDATE(verified) ON @schema@.alert_channels FROM aegis_api, aegis_worker;

-- Do not let the worker bypass the guarded link/disable transitions.
REVOKE INSERT ON @schema@.alert_channels FROM aegis_worker;
REVOKE SELECT, DELETE ON @schema@.alert_codes FROM aegis_worker;
DROP POLICY worker_channel_insert ON @schema@.alert_channels;
DROP POLICY worker_code ON @schema@.alert_codes;

GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;

CREATE FUNCTION @schema@.aegis_request_email_code(cid text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid text := @schema@.aegis_identity();
        address text;
        request_id text;
        used integer;
BEGIN
    IF uid IS NULL THEN RETURN NULL; END IF;
    SELECT lower(btrim(c.target ->> 'email')) INTO address
    FROM @schema@.alert_channels c
    WHERE c.id = cid AND c.user_id = uid AND c.type = 'email' AND NOT c.verified
    FOR UPDATE;
    IF address IS NULL OR address = '' THEN RETURN NULL; END IF;

    -- Serialize overlapping channel, address and user requests before checking and charging limits.
    PERFORM pg_advisory_xact_lock(hashtext('aegis-alert-address'), hashtext(address));
    PERFORM pg_advisory_xact_lock(hashtext('aegis-alert-user'), hashtext(uid));
    SELECT count(*) INTO used FROM @schema@.alert_code_requests r
        WHERE r.channel_id = cid AND r.created_at > statement_timestamp() - interval '1 hour';
    IF used >= 3 THEN RETURN NULL; END IF;
    SELECT count(*) INTO used FROM @schema@.alert_code_requests r
        WHERE r.address_key = address AND r.created_at > statement_timestamp() - interval '1 hour';
    IF used >= 3 THEN RETURN NULL; END IF;
    SELECT count(*) INTO used FROM @schema@.alert_code_requests r
        WHERE r.user_id = uid AND r.created_at > statement_timestamp() - interval '1 day';
    IF used >= 10 THEN RETURN NULL; END IF;

    request_id := gen_random_uuid()::text;
    INSERT INTO @schema@.alert_code_requests(id,user_id,channel_id,address_key,status,created_at)
    VALUES (request_id,uid,cid,address,'pending',statement_timestamp());
    RETURN request_id;
END $$;

CREATE FUNCTION @schema@.aegis_claim_email_code()
RETURNS TABLE(issue_id varchar, user_id varchar, channel_id varchar, email text, retry_until timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE picked record;
        v_retry_until timestamptz;
BEGIN
    SELECT r.id,r.user_id,r.channel_id,c.target ->> 'email' AS email
    INTO picked
    FROM @schema@.alert_code_requests r
    JOIN @schema@.alert_channels c ON c.id = r.channel_id
    WHERE r.status = 'pending' AND r.created_at > statement_timestamp() - interval '15 minutes'
      AND c.type = 'email' AND NOT c.verified
    ORDER BY r.created_at,r.id
    FOR UPDATE OF r SKIP LOCKED
    LIMIT 1;
    IF NOT FOUND THEN RETURN; END IF;
    v_retry_until := statement_timestamp() + interval '2 minutes';
    UPDATE @schema@.alert_code_requests r
       SET status = 'claimed', claimed_at = statement_timestamp(), retry_until = v_retry_until
     WHERE r.id = picked.id;
    issue_id := picked.id;
    user_id := picked.user_id;
    channel_id := picked.channel_id;
    retry_until := v_retry_until;
    email := picked.email;
    RETURN NEXT;
END $$;

CREATE FUNCTION @schema@.aegis_begin_email_code(req text, digest text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE row_data record;
BEGIN
    IF digest !~ '^[0-9a-f]{64}$' THEN RETURN false; END IF;
    SELECT r.user_id,r.channel_id INTO row_data
    FROM @schema@.alert_code_requests r
    JOIN @schema@.alert_channels c ON c.id = r.channel_id
    WHERE r.id = req AND r.status = 'claimed' AND r.retry_until > statement_timestamp()
      AND c.type = 'email' AND NOT c.verified
    FOR UPDATE OF r;
    IF NOT FOUND THEN RETURN false; END IF;
    DELETE FROM @schema@.alert_codes WHERE channel_id = row_data.channel_id AND purpose = 'email';
    INSERT INTO @schema@.alert_codes(id,user_id,channel_id,purpose,code_hash,attempts,expires_at,issue_request_id)
    VALUES (gen_random_uuid()::text,row_data.user_id,row_data.channel_id,'email',digest,0,
            statement_timestamp() + interval '15 minutes',req);
    UPDATE @schema@.alert_code_requests
       SET status = 'sending', code_expires_at = statement_timestamp() + interval '15 minutes'
     WHERE id = req AND status = 'claimed';
    RETURN true;
END $$;

CREATE FUNCTION @schema@.aegis_finish_email_code(req text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE @schema@.alert_code_requests SET status = 'sent'
     WHERE id = req AND status = 'sending' AND retry_until > statement_timestamp();
    RETURN FOUND;
END $$;

CREATE FUNCTION @schema@.aegis_fail_email_code(req text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE changed integer;
BEGIN
    DELETE FROM @schema@.alert_codes WHERE issue_request_id = req;
    UPDATE @schema@.alert_code_requests SET status = 'failed'
     WHERE id = req AND status IN ('pending','claimed','sending');
    GET DIAGNOSTICS changed = ROW_COUNT;
    RETURN changed > 0;
END $$;

CREATE FUNCTION @schema@.aegis_reap_email_codes(force_inflight boolean DEFAULT false) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM @schema@.alert_codes c USING @schema@.alert_code_requests r
     WHERE c.issue_request_id = r.id AND
       ((r.status = 'claimed' AND (force_inflight OR r.claimed_at < statement_timestamp() - interval '30 seconds'))
        OR (r.status = 'sending' AND (force_inflight OR r.retry_until <= statement_timestamp())));
    UPDATE @schema@.alert_code_requests r SET status = 'failed'
     WHERE (r.status = 'pending' AND r.created_at <= statement_timestamp() - interval '15 minutes')
        OR (r.status = 'claimed' AND (force_inflight OR r.claimed_at < statement_timestamp() - interval '30 seconds'))
        OR (r.status = 'sending' AND (force_inflight OR r.retry_until <= statement_timestamp()));
    DELETE FROM @schema@.alert_codes WHERE expires_at <= statement_timestamp();
    DELETE FROM @schema@.alert_code_requests WHERE created_at < statement_timestamp() - interval '24 hours';
END $$;

CREATE FUNCTION @schema@.aegis_verify_email_code(cid text, digest text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid text := @schema@.aegis_identity();
        verified_now boolean;
        code_id text;
        stored_digest text;
        tries integer;
        req text;
BEGIN
    IF uid IS NULL OR digest !~ '^[0-9a-f]{64}$' THEN RETURN 'invalid'; END IF;
    SELECT c.verified INTO verified_now FROM @schema@.alert_channels c
     WHERE c.id = cid AND c.user_id = uid AND c.type = 'email' FOR UPDATE;
    IF NOT FOUND THEN RETURN 'missing'; END IF;
    IF verified_now THEN RETURN 'verified'; END IF;
    SELECT c.id,c.code_hash,c.attempts,c.issue_request_id INTO code_id,stored_digest,tries,req
      FROM @schema@.alert_codes c
     WHERE c.channel_id = cid AND c.purpose = 'email' AND c.expires_at > statement_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN RETURN 'expired'; END IF;
    IF tries >= 5 THEN RETURN 'locked'; END IF;
    IF stored_digest = digest THEN
        DELETE FROM @schema@.alert_codes WHERE id = code_id;
        UPDATE @schema@.alert_channels SET verified = true, fail_count = 0, last_error = NULL WHERE id = cid;
        UPDATE @schema@.alert_code_requests SET status = 'verified'
         WHERE id = req AND status IN ('sending','sent');
        RETURN 'verified';
    END IF;
    UPDATE @schema@.alert_codes SET attempts = attempts + 1 WHERE id = code_id RETURNING attempts INTO tries;
    IF tries >= 5 THEN RETURN 'locked'; END IF;
    RETURN 'invalid';
END $$;

CREATE FUNCTION @schema@.aegis_link_telegram(digest text, linked_chat bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE uid text;
        channel text;
BEGIN
    IF linked_chat <= 0 OR digest !~ '^[0-9a-f]{64}$' THEN RETURN false; END IF;
    SELECT c.user_id INTO uid FROM @schema@.alert_codes c
     WHERE c.purpose = 'telegram' AND c.channel_id IS NULL AND c.code_hash = digest
       AND c.expires_at > statement_timestamp() FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    SELECT c.id INTO channel FROM @schema@.alert_channels c
     WHERE c.user_id = uid AND c.type = 'telegram' AND c.target ->> 'chat_id' = linked_chat::text
     FOR UPDATE;
    IF FOUND THEN
        UPDATE @schema@.alert_channels SET verified = true, fail_count = 0, last_error = NULL
         WHERE id = channel;
    ELSE
        INSERT INTO @schema@.alert_channels(id,user_id,type,label,target,verified,min_severity,fail_count,created_at)
        VALUES (gen_random_uuid()::text,uid,'telegram','Telegram',json_build_object('chat_id',linked_chat),true,'medium',0,now());
    END IF;
    DELETE FROM @schema@.alert_codes WHERE purpose = 'telegram' AND code_hash = digest;
    RETURN true;
END $$;

CREATE FUNCTION @schema@.aegis_disable_alert_channel(cid text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE @schema@.alert_channels SET verified = false WHERE id = cid AND verified RETURNING true
$$;

-- Guarded alert-code functions are the only runtime path for these transitions.
REVOKE ALL ON FUNCTION @schema@.aegis_request_email_code(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_request_email_code(text) TO aegis_api;
REVOKE ALL ON FUNCTION @schema@.aegis_claim_email_code() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_claim_email_code() TO aegis_worker;
REVOKE ALL ON FUNCTION @schema@.aegis_begin_email_code(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_begin_email_code(text,text) TO aegis_worker;
REVOKE ALL ON FUNCTION @schema@.aegis_finish_email_code(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_finish_email_code(text) TO aegis_worker;
REVOKE ALL ON FUNCTION @schema@.aegis_fail_email_code(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_fail_email_code(text) TO aegis_worker;
REVOKE ALL ON FUNCTION @schema@.aegis_reap_email_codes(boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_reap_email_codes(boolean) TO aegis_worker;
REVOKE ALL ON FUNCTION @schema@.aegis_verify_email_code(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_verify_email_code(text,text) TO aegis_api;
REVOKE ALL ON FUNCTION @schema@.aegis_link_telegram(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_link_telegram(text,bigint) TO aegis_worker;
REVOKE ALL ON FUNCTION @schema@.aegis_disable_alert_channel(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_disable_alert_channel(text) TO aegis_worker;

ALTER FUNCTION @schema@.aegis_request_email_code(text) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_claim_email_code() OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_begin_email_code(text,text) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_finish_email_code(text) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_fail_email_code(text) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_reap_email_codes(boolean) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_verify_email_code(text,text) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_link_telegram(text,bigint) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_disable_alert_channel(text) OWNER TO aegis_gate;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;
