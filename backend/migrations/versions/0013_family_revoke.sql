GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;
GRANT SELECT(needs_rotation) ON @schema@.vaults TO aegis_gate;

-- Only a current member (or the holder of a particular invite for acceptance)
-- may acquire a vault lock. No secret material is returned.
CREATE FUNCTION @schema@.aegis_lock_vault(vid text, iid text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF @schema@.aegis_identity() IS NULL THEN RETURN false; END IF;
    IF iid IS NULL THEN
        IF NOT @schema@.aegis_member(vid) THEN RETURN false; END IF;
    ELSIF NOT EXISTS (SELECT 1 FROM @schema@.vault_invites WHERE id=iid AND vault_id=vid) THEN
        RETURN false;
    END IF;
    PERFORM 1 FROM @schema@.vaults WHERE id=vid FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    IF iid IS NULL THEN RETURN @schema@.aegis_member(vid); END IF;
    RETURN EXISTS (SELECT 1 FROM @schema@.vault_invites i JOIN @schema@.vaults v ON v.id=i.vault_id
                   WHERE i.id=iid AND v.id=vid AND NOT v.needs_rotation);
END $$;
REVOKE ALL ON FUNCTION @schema@.aegis_lock_vault(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_lock_vault(text,text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_lock_vault(text,text) OWNER TO aegis_gate;

CREATE OR REPLACE FUNCTION @schema@.aegis_leave(vid text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT @schema@.aegis_lock_vault(vid,NULL) THEN RETURN false; END IF;
    DELETE FROM @schema@.vault_members WHERE vault_id=vid
        AND user_id=@schema@.aegis_identity() AND role <> 'owner';
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE @schema@.vaults SET needs_rotation=true WHERE id=vid;
    DELETE FROM @schema@.vault_invites WHERE vault_id=vid;
    RETURN true;
END $$;

-- Temporary migration-only policy for the table owner under forced RLS.
CREATE POLICY revoke_cleanup ON @schema@.vault_invites TO CURRENT_USER USING (true);
CREATE POLICY frozen_cleanup ON @schema@.vaults FOR SELECT TO CURRENT_USER USING (true);
DELETE FROM @schema@.vault_invites WHERE vault_id IN (SELECT id FROM @schema@.vaults WHERE needs_rotation);
DROP POLICY frozen_cleanup ON @schema@.vaults;
DROP POLICY revoke_cleanup ON @schema@.vault_invites;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;
