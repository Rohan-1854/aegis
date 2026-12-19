-- Helpers run with column grants and explicit policies, never BYPASSRLS.
GRANT CREATE ON SCHEMA @schema@ TO aegis_gate;
-- Only a fixed anonymous/authentication path, the actor's own events and two
-- explicit emergency transitions can write a user's history. The underlying
-- routine verifies the predecessor; Python verify_chain verifies the digest.
ALTER FUNCTION @schema@.aegis_audit_append RENAME TO aegis_chain_insert;
REVOKE EXECUTE ON FUNCTION @schema@.aegis_chain_insert FROM aegis_api, aegis_worker, PUBLIC;
CREATE FUNCTION @schema@.aegis_audit_append(uid text, act text, outcome_value text, addr text,
    agent text, payload json, at_time timestamptz, previous text, digest text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE actor text := @schema@.aegis_identity();
BEGIN
    IF pg_has_role(session_user, 'aegis_worker', 'member') AND NOT pg_has_role(session_user, 'aegis_api', 'member') THEN
        IF act IS NULL OR act NOT IN ('site.scan_deferred','site.verify_unavailable','site.verification_lost',
                                      'alerts.channel_added') THEN
            RAISE EXCEPTION 'Worker audit action denied' USING ERRCODE = '42501';
        END IF;
    ELSIF uid IS DISTINCT FROM actor AND NOT coalesce(
        (actor IS NULL AND act = 'auth.login' AND outcome_value = 'failure')
        OR (act IN ('vault.emergency_requested','vault.emergency_opened') AND EXISTS (
            SELECT 1 FROM @schema@.vault_emergency e
            WHERE e.id = (payload ->> 'grant') AND e.owner_id = uid AND e.contact_user_id = actor
              AND e.status = 'requested' AND (act = 'vault.emergency_requested'
                  OR e.requested_at + e.wait_hours * interval '1 hour' <= now()))), false)
    THEN
        RAISE EXCEPTION 'Audit subject denied' USING ERRCODE = '42501';
    END IF;
    RETURN @schema@.aegis_chain_insert(uid, act, outcome_value, addr, agent, payload, at_time, previous, digest);
END $$;
REVOKE ALL ON FUNCTION @schema@.aegis_audit_append FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_audit_append TO aegis_api, aegis_worker;
ALTER FUNCTION @schema@.aegis_audit_append OWNER TO aegis_gate;
CREATE OR REPLACE FUNCTION @schema@.aegis_peer_key(peer text) RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT k.public_key FROM @schema@.vault_user_keys k WHERE k.user_id = peer AND (
        EXISTS (SELECT 1 FROM @schema@.vault_invites i WHERE i.created_by = @schema@.aegis_identity()
            AND i.accepted_user_id = peer AND i.status = 'accepted')
        OR EXISTS (SELECT 1 FROM @schema@.vault_emergency e WHERE e.owner_id = @schema@.aegis_identity()
            AND e.contact_user_id = peer AND e.status IN ('accepted','active','requested')))
$$;
GRANT SELECT(id, owner_id, kind), UPDATE(needs_rotation) ON @schema@.vaults TO aegis_gate;
GRANT SELECT(vault_id, user_id, role, enc_pin, added_at), DELETE ON @schema@.vault_members TO aegis_gate;
GRANT SELECT(vault_id, total_bytes) ON @schema@.vault_files TO aegis_gate;
GRANT SELECT(id, username, display_name) ON @schema@.users TO aegis_gate;
GRANT SELECT(id, vault_id, expires_at), UPDATE(status, accepted_user_id, mac) ON @schema@.vault_invites TO aegis_gate;
GRANT SELECT(id, vault_id, status, expires_at, wait_hours, requested_at, wrapped_vk),
    UPDATE(status, contact_user_id, mac, requested_at, wrapped_vk) ON @schema@.vault_emergency TO aegis_gate;

ALTER TABLE @schema@.vaults ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vaults FORCE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_members FORCE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_items FORCE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_files FORCE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_invites ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_invites FORCE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_emergency ENABLE ROW LEVEL SECURITY;
ALTER TABLE @schema@.vault_emergency FORCE ROW LEVEL SECURITY;

CREATE POLICY gate_vault ON @schema@.vaults TO aegis_gate USING (true);
CREATE POLICY gate_member ON @schema@.vault_members TO aegis_gate USING (true);
CREATE POLICY gate_usage ON @schema@.vault_files FOR SELECT TO aegis_gate USING (true);
CREATE POLICY gate_invite ON @schema@.vault_invites TO aegis_gate USING (true);
CREATE POLICY gate_emergency ON @schema@.vault_emergency TO aegis_gate USING (true);

CREATE FUNCTION @schema@.aegis_member(vid text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM @schema@.vault_members m
        WHERE m.vault_id = vid AND m.user_id = @schema@.aegis_identity()
          AND m.role IN ('owner','member','admin'))
$$;
CREATE FUNCTION @schema@.aegis_owns(vid text, expected_kind text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM @schema@.vaults v WHERE v.id = vid
        AND v.owner_id = @schema@.aegis_identity() AND (expected_kind IS NULL OR v.kind = expected_kind))
$$;
CREATE FUNCTION @schema@.aegis_released(vid text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM @schema@.vault_emergency g JOIN @schema@.vaults v
        ON v.id = g.vault_id AND v.kind = 'personal' AND v.owner_id = g.owner_id
        WHERE g.vault_id = vid AND g.contact_user_id = @schema@.aegis_identity()
          AND g.status = 'requested' AND g.wait_hours BETWEEN 24 AND 168
          AND g.requested_at + g.wait_hours * interval '1 hour' <= now())
$$;
CREATE FUNCTION @schema@.aegis_roster(vid text)
RETURNS TABLE(user_id varchar, display_name varchar, username varchar, role varchar,
              public_key bytea, enc_pin json, added_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.user_id, u.display_name, u.username, m.role, k.public_key,
        CASE WHEN m.user_id = @schema@.aegis_identity() OR @schema@.aegis_owns(vid, NULL)
             THEN m.enc_pin END, m.added_at
    FROM @schema@.vault_members m JOIN @schema@.users u ON u.id = m.user_id
    LEFT JOIN @schema@.vault_user_keys k ON k.user_id = m.user_id
    WHERE m.vault_id = vid AND @schema@.aegis_member(vid)
$$;
CREATE FUNCTION @schema@.aegis_usage(owner_uid text) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(sum(f.total_bytes), 0) FROM @schema@.vault_files f
    JOIN @schema@.vaults v ON v.id = f.vault_id WHERE v.owner_id = owner_uid AND
        (owner_uid = @schema@.aegis_identity() OR EXISTS (
            SELECT 1 FROM @schema@.vaults shared WHERE shared.owner_id = owner_uid
              AND @schema@.aegis_member(shared.id)))
$$;
CREATE FUNCTION @schema@.aegis_leave(vid text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM @schema@.vault_members WHERE vault_id = vid
        AND user_id = @schema@.aegis_identity() AND role <> 'owner';
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE @schema@.vaults SET needs_rotation = true WHERE id = vid;
    RETURN true;
END $$;

-- A holder of an invite ID may see its public preview, never the stored secret or MAC.
CREATE FUNCTION @schema@.aegis_invite(iid text)
RETURNS TABLE(id varchar, vault_id varchar, created_by varchar, expires_at timestamptz,
              status varchar, accepted_user_id varchar, display_name varchar)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT i.id, i.vault_id, i.created_by, i.expires_at, i.status,
        CASE WHEN i.accepted_user_id = @schema@.aegis_identity() THEN i.accepted_user_id END, u.display_name
    FROM @schema@.vault_invites i JOIN @schema@.users u ON u.id = i.created_by
    WHERE i.id = iid AND @schema@.aegis_identity() IS NOT NULL
$$;
CREATE FUNCTION @schema@.aegis_accept_invite(iid text, proof text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE @schema@.vault_invites SET status = 'accepted', accepted_user_id = @schema@.aegis_identity(), mac = proof
    WHERE id = iid AND status = 'pending' AND expires_at > statement_timestamp()
        AND created_by <> @schema@.aegis_identity() AND NOT @schema@.aegis_member(vault_id)
        AND EXISTS (SELECT 1 FROM @schema@.vault_user_keys k WHERE k.user_id = @schema@.aegis_identity());
    RETURN FOUND;
END $$;

-- Contact projections never return enc_secret, and mask the wrapped key until
-- this specific grant is released (another grant cannot unlock this one).
CREATE FUNCTION @schema@.aegis_contact(gid text)
RETURNS TABLE(id varchar, owner_id varchar, contact_user_id varchar, status varchar, wait_hours integer,
              requested_at timestamptz, expires_at timestamptz, vault_id varchar, wrapped_vk json, display_name varchar)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT g.id, g.owner_id, CASE WHEN own THEN g.contact_user_id END, g.status, g.wait_hours,
        CASE WHEN own THEN g.requested_at END, g.expires_at,
        CASE WHEN released THEN g.vault_id END, CASE WHEN released THEN g.wrapped_vk END, u.display_name
    FROM @schema@.vault_emergency g JOIN @schema@.users u ON u.id = g.owner_id
    CROSS JOIN LATERAL (SELECT g.contact_user_id = @schema@.aegis_identity() AS own) a
    CROSS JOIN LATERAL (SELECT own AND g.status = 'requested' AND g.wait_hours BETWEEN 24 AND 168
        AND g.requested_at + g.wait_hours * interval '1 hour' <= now()
        AND @schema@.aegis_released(g.vault_id) AS released) b
    WHERE @schema@.aegis_identity() IS NOT NULL AND
        ((gid IS NULL AND own) OR (gid = g.id AND (own OR g.status = 'invited' OR g.owner_id = @schema@.aegis_identity())))
    UNION ALL
    -- Only an exact capability lookup can distinguish spent from missing.
    SELECT g.id, NULL, NULL, 'used'::varchar, NULL, NULL, NULL, NULL, NULL, NULL
    FROM @schema@.vault_emergency g
    WHERE g.id = gid AND g.status <> 'invited' AND @schema@.aegis_identity() IS NOT NULL
      AND g.owner_id <> @schema@.aegis_identity()
      AND g.contact_user_id IS DISTINCT FROM @schema@.aegis_identity()
$$;
CREATE FUNCTION @schema@.aegis_accept_contact(gid text, proof text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE @schema@.vault_emergency SET status = 'accepted', contact_user_id = @schema@.aegis_identity(), mac = proof
    WHERE id = gid AND status = 'invited' AND expires_at > statement_timestamp()
        AND owner_id <> @schema@.aegis_identity()
        AND EXISTS (SELECT 1 FROM @schema@.vault_user_keys k WHERE k.user_id = @schema@.aegis_identity());
    RETURN FOUND;
END $$;
CREATE FUNCTION @schema@.aegis_request_access(gid text) RETURNS timestamptz
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE @schema@.vault_emergency SET status = 'requested', requested_at = statement_timestamp()
    WHERE id = gid AND status = 'active' AND contact_user_id = @schema@.aegis_identity()
    RETURNING requested_at
$$;

GRANT SELECT, INSERT, DELETE, UPDATE(enc_name, key_epoch, needs_rotation) ON @schema@.vaults TO aegis_api;
GRANT SELECT, INSERT, DELETE, UPDATE(wrapped_vk, enc_pin) ON @schema@.vault_members TO aegis_api;
GRANT USAGE ON SEQUENCE @schema@.vault_members_id_seq TO aegis_api;
GRANT SELECT, INSERT, DELETE, UPDATE(version, data, enc_key, updated_at) ON @schema@.vault_items TO aegis_api;
GRANT SELECT, INSERT, DELETE, UPDATE(status, enc_key) ON @schema@.vault_files TO aegis_api;
GRANT SELECT, INSERT, DELETE ON @schema@.vault_invites TO aegis_api;
GRANT SELECT, INSERT, DELETE ON @schema@.vault_emergency TO aegis_api;

CREATE POLICY vault_read ON @schema@.vaults FOR SELECT TO aegis_api
    USING (owner_id = @schema@.aegis_identity() OR @schema@.aegis_member(id));
CREATE POLICY vault_create ON @schema@.vaults FOR INSERT TO aegis_api
    WITH CHECK (owner_id = @schema@.aegis_identity() AND kind IN ('personal','family'));
CREATE POLICY vault_edit ON @schema@.vaults FOR UPDATE TO aegis_api
    USING (@schema@.aegis_owns(id, 'family'));
CREATE POLICY vault_remove ON @schema@.vaults FOR DELETE TO aegis_api
    USING (@schema@.aegis_owns(id, 'family'));
CREATE POLICY membership_read ON @schema@.vault_members FOR SELECT TO aegis_api
    USING (user_id = @schema@.aegis_identity() OR @schema@.aegis_owns(vault_id, NULL));
CREATE POLICY membership_create ON @schema@.vault_members FOR INSERT TO aegis_api
    WITH CHECK (@schema@.aegis_owns(vault_id, NULL) AND role = 'owner' AND user_id = @schema@.aegis_identity());

GRANT SELECT(key_epoch) ON @schema@.vaults TO aegis_gate;
GRANT DELETE ON @schema@.vault_invites TO aegis_gate;
GRANT INSERT(vault_id,user_id,role,wrapped_vk,enc_pin,added_at) ON @schema@.vault_members TO aegis_gate;
GRANT USAGE ON SEQUENCE @schema@.vault_members_id_seq TO aegis_gate;
CREATE FUNCTION @schema@.aegis_confirm_member(vid text, iid text, recipient text, epoch_no integer,
    envelope json, pin json) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM 1 FROM @schema@.vaults WHERE id = vid AND kind = 'family'
      AND owner_id = @schema@.aegis_identity() AND key_epoch = epoch_no FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    DELETE FROM @schema@.vault_invites WHERE id = iid AND vault_id = vid
      AND created_by = @schema@.aegis_identity() AND status = 'accepted'
      AND accepted_user_id = recipient AND recipient <> @schema@.aegis_identity();
    IF NOT FOUND THEN RETURN false; END IF;
    INSERT INTO @schema@.vault_members(vault_id,user_id,role,wrapped_vk,enc_pin,added_at)
      VALUES (vid,recipient,'member',envelope,pin,statement_timestamp());
    RETURN true;
EXCEPTION WHEN unique_violation THEN RETURN false;
END $$;
CREATE POLICY membership_edit ON @schema@.vault_members FOR UPDATE TO aegis_api
    USING (@schema@.aegis_owns(vault_id, 'family'));
CREATE POLICY membership_remove ON @schema@.vault_members FOR DELETE TO aegis_api
    USING (@schema@.aegis_owns(vault_id, 'family') AND role <> 'owner');
CREATE POLICY invite_owner ON @schema@.vault_invites TO aegis_api
    USING (created_by = @schema@.aegis_identity() AND @schema@.aegis_owns(vault_id, 'family'))
    WITH CHECK (created_by = @schema@.aegis_identity() AND @schema@.aegis_owns(vault_id, 'family')
        AND status = 'pending' AND accepted_user_id IS NULL);
CREATE POLICY emergency_create ON @schema@.vault_emergency FOR INSERT TO aegis_api
    WITH CHECK (owner_id = @schema@.aegis_identity() AND @schema@.aegis_owns(vault_id, 'personal')
        AND wait_hours BETWEEN 24 AND 168 AND requested_at IS NULL AND status = 'invited'
        AND contact_user_id IS NULL AND wrapped_vk IS NULL);
CREATE POLICY emergency_read ON @schema@.vault_emergency FOR SELECT TO aegis_api
    USING (owner_id = @schema@.aegis_identity());
CREATE POLICY emergency_remove ON @schema@.vault_emergency FOR DELETE TO aegis_api
    USING (owner_id = @schema@.aegis_identity());

CREATE FUNCTION @schema@.aegis_confirm_contact(gid text, envelope json) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE @schema@.vault_emergency SET status = 'active', wrapped_vk = envelope
    WHERE id = gid AND owner_id = @schema@.aegis_identity() AND status = 'accepted'
      AND @schema@.aegis_owns(vault_id, 'personal') AND contact_user_id IS NOT NULL
      AND requested_at IS NULL AND json_typeof(envelope) = 'object'
    RETURNING true
$$;
CREATE FUNCTION @schema@.aegis_deny_contact(gid text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE @schema@.vault_emergency SET status = 'active', requested_at = NULL
    WHERE id = gid AND owner_id = @schema@.aegis_identity() AND status = 'requested'
      AND @schema@.aegis_owns(vault_id, 'personal')
    RETURNING true
$$;

CREATE POLICY item_member ON @schema@.vault_items TO aegis_api
    USING (@schema@.aegis_member(vault_id)) WITH CHECK (@schema@.aegis_member(vault_id));
CREATE POLICY item_contact ON @schema@.vault_items FOR SELECT TO aegis_api
    USING (@schema@.aegis_released(vault_id));
CREATE POLICY file_member ON @schema@.vault_files TO aegis_api
    USING (@schema@.aegis_member(vault_id))
    WITH CHECK (@schema@.aegis_member(vault_id) AND EXISTS (SELECT 1 FROM @schema@.vault_items i
        WHERE i.id = vault_files.item_id AND i.vault_id = vault_files.vault_id));
CREATE POLICY file_contact ON @schema@.vault_files FOR SELECT TO aegis_api
    USING (status = 'complete' AND @schema@.aegis_released(vault_id));

REVOKE ALL ON FUNCTION @schema@.aegis_member(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_member(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_member(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_owns(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_owns(text,text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_owns(text,text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_released(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_released(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_released(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_roster(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_roster(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_roster(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_usage(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_usage(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_usage(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_leave(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_leave(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_leave(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_invite(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_invite(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_invite(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_accept_invite(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_accept_invite(text,text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_accept_invite(text,text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_contact(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_contact(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_contact(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_accept_contact(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_accept_contact(text,text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_accept_contact(text,text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_request_access(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_request_access(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_request_access(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_confirm_contact(text,json) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_confirm_contact(text,json) TO aegis_api;
ALTER FUNCTION @schema@.aegis_confirm_contact(text,json) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_deny_contact(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_deny_contact(text) TO aegis_api;
ALTER FUNCTION @schema@.aegis_deny_contact(text) OWNER TO aegis_gate;
REVOKE ALL ON FUNCTION @schema@.aegis_confirm_member(text,text,text,integer,json,json) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @schema@.aegis_confirm_member(text,text,text,integer,json,json) TO aegis_api;
ALTER FUNCTION @schema@.aegis_confirm_member(text,text,text,integer,json,json) OWNER TO aegis_gate;
REVOKE CREATE ON SCHEMA @schema@ FROM aegis_gate;
