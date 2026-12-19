-- API requests can see only their own inbox and channels. Delivery rows
-- are created by a trigger and never accept a caller-supplied destination.
ALTER TABLE @schema@.notifications ADD CONSTRAINT notification_severity CHECK (severity IN ('low','medium','high'));
ALTER TABLE @schema@.notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.notifications FORCE ROW LEVEL SECURITY;
ALTER TABLE @schema@.alert_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.alert_channels FORCE ROW LEVEL SECURITY;
ALTER TABLE @schema@.alert_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.alert_codes FORCE ROW LEVEL SECURITY;
ALTER TABLE @schema@.alert_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.alert_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE @schema@.alert_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.alert_state FORCE ROW LEVEL SECURITY;
GRANT SELECT, INSERT, UPDATE(read_at) ON @schema@.notifications TO aegis_api;
CREATE POLICY inbox ON @schema@.notifications TO aegis_api
    USING (user_id = @schema@.aegis_identity())
    WITH CHECK (user_id = @schema@.aegis_identity());
GRANT SELECT, INSERT, DELETE, UPDATE(target,verified,min_severity,fail_count,last_error)
    ON @schema@.alert_channels TO aegis_api;
CREATE POLICY own_channels ON @schema@.alert_channels TO aegis_api
    USING (user_id = @schema@.aegis_identity())
    WITH CHECK (user_id = @schema@.aegis_identity() AND type IN ('push','email','telegram'));
GRANT SELECT, INSERT, DELETE, UPDATE(attempts) ON @schema@.alert_codes TO aegis_api;
CREATE POLICY own_codes ON @schema@.alert_codes TO aegis_api
    USING (user_id = @schema@.aegis_identity())
    WITH CHECK (user_id = @schema@.aegis_identity() AND (
        (purpose = 'telegram' AND channel_id IS NULL) OR
        (purpose = 'email' AND EXISTS (SELECT 1 FROM @schema@.alert_channels c
            WHERE c.id = alert_codes.channel_id AND c.user_id = alert_codes.user_id AND c.type = 'email'))));

GRANT SELECT, INSERT, UPDATE(value) ON @schema@.alert_state TO aegis_worker;
CREATE POLICY worker_state ON @schema@.alert_state TO aegis_worker USING (true);
GRANT SELECT, UPDATE(status,attempts,next_at,error,sent_at) ON @schema@.alert_deliveries TO aegis_worker;
CREATE POLICY worker_delivery ON @schema@.alert_deliveries TO aegis_worker USING (true);
GRANT SELECT, INSERT, UPDATE(verified,fail_count,last_error) ON @schema@.alert_channels TO aegis_worker;
CREATE POLICY worker_channel_read ON @schema@.alert_channels FOR SELECT TO aegis_worker USING (true);
CREATE POLICY worker_channel_update ON @schema@.alert_channels FOR UPDATE TO aegis_worker USING (true);
CREATE POLICY worker_channel_insert ON @schema@.alert_channels FOR INSERT TO aegis_worker WITH CHECK (type = 'telegram');
GRANT SELECT, DELETE ON @schema@.alert_codes TO aegis_worker;
CREATE POLICY worker_code ON @schema@.alert_codes TO aegis_worker
    USING (purpose = 'telegram' OR expires_at < statement_timestamp());
GRANT SELECT, INSERT ON @schema@.notifications TO aegis_worker;
CREATE POLICY worker_inbox ON @schema@.notifications TO aegis_worker
    USING (kind IN ('vault.emergency_released','vault.emergency_available','site.exposed','site.new_problem','site.grade_drop','site.unverified')
        OR EXISTS (SELECT 1 FROM @schema@.alert_deliveries d WHERE d.notification_id = notifications.id AND d.status = 'sending'))
    WITH CHECK (kind IN ('vault.emergency_released','vault.emergency_available','site.exposed','site.new_problem','site.grade_drop','site.unverified'));

GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;
GRANT SELECT(id,user_id,verified,min_severity) ON @schema@.alert_channels TO aegis_gate;
CREATE POLICY enqueue_channels ON @schema@.alert_channels FOR SELECT TO aegis_gate USING (true);
GRANT INSERT ON @schema@.alert_deliveries TO aegis_gate;
CREATE POLICY enqueue_delivery ON @schema@.alert_deliveries FOR INSERT TO aegis_gate WITH CHECK (true);
CREATE FUNCTION @schema@.aegis_fanout() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO @schema@.alert_deliveries(id,notification_id,channel_id,status,attempts,next_at)
    SELECT gen_random_uuid()::text, NEW.id, c.id, 'pending', 0, statement_timestamp()
    FROM @schema@.alert_channels c WHERE c.user_id = NEW.user_id AND c.verified
      AND array_position(ARRAY['low','medium','high'],NEW.severity::text)
       >= array_position(ARRAY['low','medium','high'],c.min_severity::text);
    RETURN NULL;
END $$;
CREATE TRIGGER deliver_notification AFTER INSERT ON @schema@.notifications
    FOR EACH ROW EXECUTE FUNCTION @schema@.aegis_fanout();
REVOKE ALL ON FUNCTION @schema@.aegis_fanout() FROM PUBLIC;
ALTER FUNCTION @schema@.aegis_fanout() OWNER TO aegis_gate;

CREATE FUNCTION @schema@.aegis_due_grants()
RETURNS TABLE(id varchar, owner_id varchar, contact_user_id varchar, requested_at timestamptz, wait_hours integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT g.id,g.owner_id,g.contact_user_id,g.requested_at,g.wait_hours FROM @schema@.vault_emergency g
    WHERE g.status = 'requested' AND g.wait_hours BETWEEN 24 AND 168
      AND g.requested_at + g.wait_hours * interval '1 hour' <= now()
$$;
REVOKE ALL ON FUNCTION @schema@.aegis_due_grants() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_due_grants() TO aegis_worker;
ALTER FUNCTION @schema@.aegis_due_grants() OWNER TO aegis_gate;

-- Only trigger functions may call the private transition notifier.
GRANT SELECT(user_id,dedupe_key,created_at), INSERT ON @schema@.notifications TO aegis_gate;
CREATE POLICY gate_alerts ON @schema@.notifications TO aegis_gate USING (true);
CREATE FUNCTION @schema@.aegis_transition_notice(recipient text, event_kind text, subject text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE dedupe text := event_kind || '|' || subject;
BEGIN
    IF recipient IS NULL OR subject IS NULL THEN RETURN; END IF;
    PERFORM pg_advisory_xact_lock(hashtext(recipient),hashtext(dedupe));
    INSERT INTO @schema@.notifications(id,user_id,kind,severity,title,body,link,dedupe_key,created_at)
    SELECT gen_random_uuid()::text,recipient,t.kind,t.severity,t.title,t.body,t.link,dedupe,statement_timestamp()
    FROM (VALUES
        ('vault.emergency_requested', 'high', 'Emergency access to your Vault was requested', 'One of your emergency contacts asked to open your Vault. If you do nothing, they get read-only access when the waiting time ends. If this isn''t expected, open Aegis and press Deny.', '/dashboard', 10),
        ('vault.emergency_opened', 'high', 'Your Vault was opened with emergency access', 'An emergency contact is viewing your Vault (read-only). If that''s not OK, open Aegis and press Deny.', '/dashboard', 60),
        ('vault.emergency_accepted', 'medium', 'An emergency contact accepted your invite', 'Open your Vault to finish adding them. Aegis checks the invite before trusting it.', '/vault', 10),
        ('vault.invite_accepted', 'medium', 'Someone accepted your family vault invite', 'Open your Vault to let them in. Aegis checks the invite before sharing anything.', '/vault', 10),
        ('vault.member_left', 'medium', 'Someone left a family vault', 'Aegis will change that vault''s key the next time you unlock, so they can''t read new items.', '/vault', 10),
        ('vault.member_removed', 'medium', 'You were removed from a family vault', 'The vault''s owner removed you. Items in that vault are no longer available to you.', '/vault', 10),
        ('vault.family_deleted', 'medium', 'A family vault was deleted', 'The owner deleted a shared vault. Its items are no longer available.', '/vault', 10)
    ) AS t(kind,severity,title,body,link,minutes)
    WHERE t.kind = event_kind AND (event_kind = 'vault.emergency_requested' OR NOT EXISTS (
        SELECT FROM @schema@.notifications n WHERE n.user_id = recipient AND n.dedupe_key = dedupe
          AND n.created_at >= statement_timestamp() - t.minutes * interval '1 minute'));
END $$;
REVOKE ALL ON FUNCTION @schema@.aegis_transition_notice(text,text,text) FROM PUBLIC;
ALTER FUNCTION @schema@.aegis_transition_notice(text,text,text) OWNER TO aegis_gate;

CREATE FUNCTION @schema@.aegis_vault_notice() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE actor text := @schema@.aegis_identity();
        owner_uid text;
        member_uid text;
BEGIN
    IF actor IS NULL THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    CASE TG_TABLE_NAME
    WHEN 'vaults' THEN
        IF OLD.kind = 'family' AND OLD.owner_id = actor THEN
            FOR member_uid IN SELECT m.user_id FROM @schema@.vault_members m
                WHERE m.vault_id = OLD.id AND m.user_id <> actor ORDER BY m.user_id
            LOOP
                PERFORM @schema@.aegis_transition_notice(member_uid,'vault.family_deleted',OLD.id);
            END LOOP;
        END IF;
        RETURN OLD;
    WHEN 'vault_members' THEN
        SELECT owner_id INTO owner_uid FROM @schema@.vaults WHERE id = OLD.vault_id AND kind = 'family';
        IF owner_uid IS NOT NULL AND OLD.user_id <> owner_uid THEN
            IF actor = owner_uid THEN
                PERFORM @schema@.aegis_transition_notice(OLD.user_id,'vault.member_removed',OLD.vault_id);
            ELSIF actor = OLD.user_id THEN
                PERFORM @schema@.aegis_transition_notice(owner_uid,'vault.member_left',OLD.vault_id);
            END IF;
        END IF;
    WHEN 'vault_invites' THEN
        IF OLD.status = 'pending' AND NEW.status = 'accepted' AND NEW.accepted_user_id = actor THEN
            PERFORM @schema@.aegis_transition_notice(NEW.created_by,'vault.invite_accepted',NEW.vault_id);
        END IF;
    WHEN 'vault_emergency' THEN
        IF NEW.contact_user_id = actor AND OLD.status = 'invited' AND NEW.status = 'accepted' THEN
            PERFORM @schema@.aegis_transition_notice(NEW.owner_id,'vault.emergency_accepted',NEW.id);
        ELSIF NEW.contact_user_id = actor AND OLD.status = 'active' AND NEW.status = 'requested' THEN
            PERFORM @schema@.aegis_transition_notice(NEW.owner_id,'vault.emergency_requested',NEW.id);
        END IF;
    WHEN 'audit_events' THEN
        IF NEW.action = 'vault.emergency_opened' AND NEW.outcome = 'success' AND EXISTS (
            SELECT FROM @schema@.vault_emergency g WHERE g.id = (NEW.details ->> 'grant')
              AND g.owner_id = NEW.user_id AND g.contact_user_id = actor AND g.status = 'requested'
              AND g.requested_at + g.wait_hours * interval '1 hour' <= now()) THEN
            PERFORM @schema@.aegis_transition_notice(NEW.user_id,NEW.action,NEW.details ->> 'grant');
        END IF;
    END CASE;
    RETURN NULL;
END $$;
CREATE TRIGGER family_deleted BEFORE DELETE ON @schema@.vaults
    FOR EACH ROW EXECUTE FUNCTION @schema@.aegis_vault_notice();
CREATE TRIGGER member_deleted AFTER DELETE ON @schema@.vault_members
    FOR EACH ROW EXECUTE FUNCTION @schema@.aegis_vault_notice();
CREATE TRIGGER family_accepted AFTER UPDATE OF status ON @schema@.vault_invites
    FOR EACH ROW EXECUTE FUNCTION @schema@.aegis_vault_notice();
CREATE TRIGGER emergency_changed AFTER UPDATE OF status ON @schema@.vault_emergency
    FOR EACH ROW EXECUTE FUNCTION @schema@.aegis_vault_notice();
CREATE TRIGGER emergency_read_notice AFTER INSERT ON @schema@.audit_events
    FOR EACH ROW WHEN (NEW.action = 'vault.emergency_opened') EXECUTE FUNCTION @schema@.aegis_vault_notice();
REVOKE ALL ON FUNCTION @schema@.aegis_vault_notice() FROM PUBLIC;
ALTER FUNCTION @schema@.aegis_vault_notice() OWNER TO aegis_gate;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;

-- Scheduled site monitoring. Proof may be cleared but never acquired by the worker.
GRANT SELECT ON @schema@.sites TO aegis_worker;
CREATE POLICY weekly_sites ON @schema@.sites FOR SELECT TO aegis_worker USING (true);
GRANT SELECT, INSERT ON @schema@.site_scans TO aegis_worker;
CREATE POLICY weekly_reports ON @schema@.site_scans FOR SELECT TO aegis_worker USING (true);
CREATE POLICY weekly_insert ON @schema@.site_scans FOR INSERT TO aegis_worker
    WITH CHECK (EXISTS (SELECT FROM @schema@.sites s WHERE s.id = site_id AND (NOT deep OR s.verified)));

GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;
GRANT SELECT(id,verified,verify_failures), UPDATE(verified,verified_method,verify_failures)
    ON @schema@.sites TO aegis_gate;
CREATE POLICY gate_proof ON @schema@.sites TO aegis_gate USING (true);
CREATE FUNCTION @schema@.aegis_proof_ok(sid text, method text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE @schema@.sites SET verify_failures = 0, verified_method = method
    WHERE id = sid AND verified AND method IN ('dns','file') RETURNING true
$$;
CREATE FUNCTION @schema@.aegis_proof_failed(sid text) RETURNS integer
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE @schema@.sites SET verify_failures = verify_failures + 1
    WHERE id = sid AND verified RETURNING verify_failures
$$;
CREATE FUNCTION @schema@.aegis_unverify(sid text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE @schema@.sites SET verified = false, verified_method = NULL, verify_failures = 0
    WHERE id = sid AND verified AND verify_failures >= 2 RETURNING true
$$;
REVOKE ALL ON FUNCTION @schema@.aegis_proof_ok(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_proof_ok(text,text) TO aegis_worker;
ALTER FUNCTION @schema@.aegis_proof_ok(text,text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_proof_failed(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_proof_failed(text) TO aegis_worker;
ALTER FUNCTION @schema@.aegis_proof_failed(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_unverify(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_unverify(text) TO aegis_worker;
ALTER FUNCTION @schema@.aegis_unverify(text) OWNER TO aegis_gate;
GRANT SELECT(id,site_id,created_at), DELETE ON @schema@.site_scans TO aegis_gate;
CREATE POLICY gate_retention ON @schema@.site_scans TO aegis_gate USING (true);
CREATE FUNCTION @schema@.aegis_prune_reports(sid text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM @schema@.site_scans WHERE site_id = sid AND id IN (
        SELECT id FROM @schema@.site_scans WHERE site_id = sid
        ORDER BY created_at DESC, id DESC OFFSET 20)
$$;
REVOKE ALL ON FUNCTION @schema@.aegis_prune_reports(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_prune_reports(text) TO aegis_worker;
ALTER FUNCTION @schema@.aegis_prune_reports(text) OWNER TO aegis_gate;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;
