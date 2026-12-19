DROP FUNCTION @schema@.aegis_link_telegram(text,bigint);
REVOKE INSERT ON @schema@.alert_codes FROM aegis_api;
DROP POLICY own_telegram_code_insert ON @schema@.alert_codes;
CREATE POLICY no_direct_telegram ON @schema@.alert_channels AS RESTRICTIVE FOR INSERT TO aegis_api
    WITH CHECK (type <> 'telegram');
-- The API has column-level target updates for push subscriptions. A verified
-- Telegram destination may only be replaced by deleting and confirming again.
CREATE FUNCTION @schema@.aegis_fixed_telegram_target() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF OLD.type='telegram' AND OLD.target::jsonb IS DISTINCT FROM NEW.target::jsonb THEN
        RAISE EXCEPTION 'Telegram destination requires confirmation';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION @schema@.aegis_fixed_telegram_target() FROM PUBLIC;
CREATE TRIGGER fixed_telegram_target BEFORE UPDATE OF target ON @schema@.alert_channels
    FOR EACH ROW EXECUTE FUNCTION @schema@.aegis_fixed_telegram_target();
ALTER TABLE @schema@.telegram_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.telegram_bindings FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE, DELETE ON @schema@.telegram_bindings TO aegis_gate;
CREATE POLICY gate_binding ON @schema@.telegram_bindings TO aegis_gate USING (true) WITH CHECK (true);
GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;

CREATE FUNCTION @schema@.aegis_begin_telegram(token text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF token IS NULL OR token !~ '^[a-f0-9]{64}$' THEN RAISE EXCEPTION 'Invalid link'; END IF;
    INSERT INTO @schema@.telegram_bindings(user_id,token_hash,attempts,expires_at)
    VALUES (@schema@.aegis_identity(),token,0,clock_timestamp()+interval '15 minutes')
    ON CONFLICT (user_id) DO UPDATE SET token_hash=excluded.token_hash, chat_id=NULL,
        code_hash=NULL, attempts=0, expires_at=excluded.expires_at;
END $$;

CREATE FUNCTION @schema@.aegis_stage_telegram(token text, chat bigint, digest text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF chat IS NULL OR chat <= 0 OR digest IS NULL OR digest !~ '^[a-f0-9]{64}$' THEN RETURN false; END IF;
    UPDATE @schema@.telegram_bindings SET token_hash=NULL,chat_id=chat,code_hash=digest,
        expires_at=clock_timestamp()+interval '10 minutes'
    WHERE token_hash=token AND expires_at>clock_timestamp();
    RETURN FOUND;
END $$;

CREATE FUNCTION @schema@.aegis_confirm_telegram(digest text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid text := @schema@.aegis_identity();
    pending @schema@.telegram_bindings%ROWTYPE;
    existing text;
BEGIN
    SELECT * INTO pending FROM @schema@.telegram_bindings WHERE user_id=uid FOR UPDATE;
    IF NOT FOUND OR pending.code_hash IS NULL OR pending.expires_at<=clock_timestamp() THEN
        RETURN false;
    END IF;
    IF pending.code_hash IS DISTINCT FROM digest THEN
        IF pending.attempts>=4 THEN
            DELETE FROM @schema@.telegram_bindings WHERE user_id=uid;
        ELSE
            UPDATE @schema@.telegram_bindings SET attempts=attempts+1 WHERE user_id=uid;
        END IF;
        RETURN false;
    END IF;
    SELECT id INTO existing FROM @schema@.alert_channels
        WHERE user_id=uid AND type='telegram' AND target->>'chat_id'=pending.chat_id::text FOR UPDATE;
    IF existing IS NULL AND (SELECT count(*) FROM @schema@.alert_channels WHERE user_id=uid)>=10 THEN
        RETURN false;
    END IF;
    -- Fire the existing fanout trigger before adding the new destination.
    INSERT INTO @schema@.notifications(id,user_id,kind,severity,title,body,link,created_at)
    VALUES (gen_random_uuid()::text,uid,'alerts.telegram_added','high',
        'A Telegram alert channel was added to your account','Review your alert channels in Aegis.',
        '/alerts',clock_timestamp());
    IF existing IS NULL THEN
        INSERT INTO @schema@.alert_channels(id,user_id,type,label,target,verified,min_severity,fail_count,created_at)
        VALUES (gen_random_uuid()::text,uid,'telegram','Telegram',json_build_object('chat_id',pending.chat_id),
            true,'medium',0,clock_timestamp());
    ELSE
        UPDATE @schema@.alert_channels SET verified=true, fail_count=0,last_error=NULL WHERE id=existing;
    END IF;
    DELETE FROM @schema@.telegram_bindings WHERE user_id=uid;
    RETURN true;
END $$;

CREATE FUNCTION @schema@.aegis_purge_telegram() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM @schema@.telegram_bindings WHERE expires_at<=statement_timestamp()
$$;
REVOKE ALL ON FUNCTION @schema@.aegis_begin_telegram(text), @schema@.aegis_stage_telegram(text,bigint,text),
    @schema@.aegis_confirm_telegram(text), @schema@.aegis_purge_telegram() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_begin_telegram(text), @schema@.aegis_confirm_telegram(text) TO aegis_api;
GRANT EXECUTE ON FUNCTION @schema@.aegis_stage_telegram(text,bigint,text), @schema@.aegis_purge_telegram() TO aegis_worker;
ALTER FUNCTION @schema@.aegis_begin_telegram(text) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_stage_telegram(text,bigint,text) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_confirm_telegram(text) OWNER TO aegis_gate;
ALTER FUNCTION @schema@.aegis_purge_telegram() OWNER TO aegis_gate;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;
