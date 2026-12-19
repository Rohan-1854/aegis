-- Temporary owner policies are confined to this transaction under the migration DDL locks.
CREATE POLICY scrub_deliveries ON @schema@.alert_deliveries TO aegis_owner USING (true);
CREATE POLICY scrub_channels ON @schema@.alert_channels TO aegis_owner USING (true);
CREATE POLICY seed_quota ON @schema@.notifications TO aegis_owner USING (true);
UPDATE @schema@.alert_deliveries SET error='other' WHERE error IS NOT NULL;
UPDATE @schema@.alert_channels SET last_error='other' WHERE last_error IS NOT NULL;
UPDATE @schema@.notifications n SET charged_at=n.created_at,
    external_charged=(SELECT count(*) FROM @schema@.alert_deliveries d WHERE d.notification_id=n.id)
WHERE n.created_at > statement_timestamp()-interval '1 hour';
DROP POLICY scrub_deliveries ON @schema@.alert_deliveries;
DROP POLICY scrub_channels ON @schema@.alert_channels;
DROP POLICY seed_quota ON @schema@.notifications;
ALTER TABLE @schema@.alert_deliveries ADD CONSTRAINT delivery_category_only
    CHECK (error IS NULL OR error IN ('invalid_destination','timeout','provider_rejected','provider_unavailable','other'));
ALTER TABLE @schema@.alert_channels ADD CONSTRAINT channel_category_only
    CHECK (last_error IS NULL OR last_error IN ('invalid_destination','timeout','provider_rejected','provider_unavailable','other'));

GRANT SELECT ON @schema@.alert_budget_policy TO aegis_gate;
GRANT SELECT(id,external_charged,charged_at), UPDATE(external_charged,external_suppressed,charged_at)
    ON @schema@.notifications TO aegis_gate;
GRANT SELECT(created_at) ON @schema@.alert_channels TO aegis_gate;
GRANT UPDATE(failed_at) ON @schema@.alert_deliveries TO aegis_worker;
-- Only the future recovery transition running as aegis_gate may insert the exempt kind.
CREATE POLICY no_recovery_spoof ON @schema@.notifications AS RESTRICTIVE FOR INSERT TO aegis_api,aegis_worker
    WITH CHECK (kind <> 'account.recovered');

CREATE OR REPLACE FUNCTION @schema@.aegis_fanout() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    charged integer := 0;
    suppressed integer := 0;
    available bigint;
    event_time timestamptz;
    destination text;
    exempt boolean := NEW.kind = 'account.recovered';
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('aegis-alert-fanout'), hashtext(NEW.user_id));
    event_time := clock_timestamp();
    SELECT COALESCE((SELECT hourly_limit FROM @schema@.alert_budget_policy WHERE id=1),0)
           - COALESCE(sum(n.external_charged),0) INTO available
      FROM @schema@.notifications n WHERE n.user_id=NEW.user_id AND n.id<>NEW.id
        AND n.charged_at > event_time - interval '1 hour';
    FOR destination IN
        SELECT c.id FROM @schema@.alert_channels c WHERE c.user_id=NEW.user_id AND c.verified
        AND (exempt OR array_position(ARRAY['low','medium','high'],NEW.severity::text)
            >= array_position(ARRAY['low','medium','high'],c.min_severity::text))
        ORDER BY c.created_at,c.id
    LOOP
        IF NOT exempt AND charged >= available THEN
            suppressed := suppressed + 1;
            CONTINUE;
        END IF;
        INSERT INTO @schema@.alert_deliveries(id,notification_id,channel_id,status,attempts,next_at)
        VALUES (gen_random_uuid()::text,NEW.id,destination,'pending',0,event_time);
        IF NOT exempt THEN charged := charged + 1; END IF;
    END LOOP;
    UPDATE @schema@.notifications SET external_charged=charged,external_suppressed=suppressed,
        charged_at=event_time WHERE id=NEW.id;
    RETURN NULL;
END $$;

-- A single aggregate interface for retained terminal rows. No access to individual deliveries.
GRANT SELECT(channel_id,status,error,failed_at) ON @schema@.alert_deliveries TO aegis_gate;
CREATE POLICY aggregate_delivery ON @schema@.alert_deliveries FOR SELECT TO aegis_gate USING (true);
GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;
CREATE FUNCTION @schema@.aegis_deadletters()
RETURNS TABLE(day date,channel text,category text,total bigint)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT (d.failed_at AT TIME ZONE 'UTC')::date,
           CASE WHEN c.type IN ('email','telegram','push') THEN c.type::text ELSE 'other' END,
           CASE WHEN d.error IN ('invalid_destination','timeout','provider_rejected','provider_unavailable')
                THEN d.error::text ELSE 'other' END, count(*)
    FROM @schema@.alert_deliveries d JOIN @schema@.alert_channels c ON c.id=d.channel_id
    WHERE d.status='failed' AND d.failed_at IS NOT NULL GROUP BY 1,2,3 ORDER BY 1,2,3
$$;
REVOKE ALL ON FUNCTION @schema@.aegis_deadletters() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_deadletters() TO aegis_owner;
ALTER FUNCTION @schema@.aegis_deadletters() OWNER TO aegis_gate;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;
