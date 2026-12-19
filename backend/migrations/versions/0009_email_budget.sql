DROP FUNCTION @schema@.aegis_request_email_code(text);
GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;
GRANT SELECT ON @schema@.email_budget_policy TO aegis_gate;
CREATE FUNCTION @schema@.aegis_request_email_code(cid text, destination text, prior_key text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid text := @schema@.aegis_identity();
    address text;
    request_id text;
    charged_at timestamptz;
    ceiling integer;
BEGIN
    IF uid IS NULL OR destination IS NULL OR destination !~ '^[0-9a-f]{64}$'
       OR (prior_key IS NOT NULL AND prior_key !~ '^[0-9a-f]{64}$') THEN RETURN NULL; END IF;
    SELECT lower(btrim(c.target ->> 'email')) INTO address
    FROM @schema@.alert_channels c
    WHERE c.id = cid AND c.user_id = uid AND c.type = 'email' AND NOT c.verified
    FOR UPDATE;
    IF address IS NULL OR address = '' THEN RETURN NULL; END IF;

    -- A single transaction lock covers all dimensions, including distinct accounts.
    PERFORM pg_advisory_xact_lock(hashtext('aegis-email-global'), 0);
    SELECT hourly_limit INTO ceiling FROM @schema@.email_budget_policy WHERE id=1;
    IF ceiling IS NULL THEN RETURN NULL; END IF;
    charged_at := clock_timestamp();
    IF (SELECT count(*) FROM @schema@.alert_code_requests r
        WHERE r.created_at > charged_at - interval '1 hour') >= ceiling
    OR (SELECT count(*) FROM @schema@.alert_code_requests r
        WHERE r.channel_id = cid AND r.created_at > charged_at - interval '1 hour') >= 3
    -- Dual read through the legacy 24-hour retention period. Never write plaintext.
    OR (SELECT count(*) FROM @schema@.alert_code_requests r
        WHERE r.address_key IN (destination, prior_key, address) AND r.created_at > charged_at - interval '1 hour') >= 3
    OR (SELECT count(*) FROM @schema@.alert_code_requests r
        WHERE r.user_id = uid AND r.created_at > charged_at - interval '1 day') >= 10
    THEN RETURN NULL; END IF;

    request_id := gen_random_uuid()::text;
    INSERT INTO @schema@.alert_code_requests(id,user_id,channel_id,address_key,status,created_at)
    VALUES (request_id,uid,cid,destination,'pending',charged_at);
    RETURN request_id;
END $$;
REVOKE ALL ON FUNCTION @schema@.aegis_request_email_code(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_request_email_code(text,text,text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_request_email_code(text,text,text) OWNER TO aegis_gate;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;
