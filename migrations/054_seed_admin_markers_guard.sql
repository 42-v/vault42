-- ============================================================================
-- 054: vault_app cannot write the seeded-admin markers of auth.admin_config
-- ============================================================================
--
-- The admin gateway records every admin it creates from VAULT_SEED_FILE in a
-- row keyed seed_admin_created:<sha256 of the username>. An absent account with
-- a marker was revoked, and stays revoked at the next boot (V42C-6). That made
-- the row a control, and 050's guard did not know about it: vault_app, which
-- 001 lets INSERT and UPDATE the whole table, could blank a marker or rename it
-- away, and the revoked admin came back at the next gateway restart with its
-- original role, the seed file's password and no TOTP. Planting a marker is the
-- same write in the other direction: it keeps a seeded admin from being created.
--
-- Both are now refused outside the admin plane, by the rule 050 applies to
-- first_admin_bootstrapped_at. The gateway writes the markers as vault_admin,
-- so nothing the product does changes. Everything else about the function is
-- 050's, and its header explains it.
--
-- starts_with rather than LIKE: an underscore in a LIKE pattern matches any
-- character. No row changes and no lock beyond the catalog update.
-- ============================================================================

CREATE OR REPLACE FUNCTION auth.guard_admin_config_boot_keys() RETURNS TRIGGER AS $$
DECLARE
    admin_plane BOOLEAN;
    guarded     TEXT[] := ARRAY['hmac_secret_fingerprint', 'first_admin_bootstrapped_at'];
    seed_prefix TEXT := 'seed_admin_created:';
BEGIN
    IF TG_OP = 'INSERT' THEN
        -- The fingerprint's first claim is open to both planes by design.
        IF NEW.key <> 'first_admin_bootstrapped_at' AND NOT starts_with(NEW.key, seed_prefix) THEN
            RETURN NEW;
        END IF;
    ELSE
        IF NOT (OLD.key = ANY (guarded) OR NEW.key = ANY (guarded)
                OR starts_with(OLD.key, seed_prefix) OR starts_with(NEW.key, seed_prefix)) THEN
            RETURN NEW;
        END IF;
        -- ClaimIfAbsent's self-assignment, and any other write that changes
        -- nothing about the row's identity or content.
        IF NEW.key = OLD.key AND NEW.value IS NOT DISTINCT FROM OLD.value THEN
            RETURN NEW;
        END IF;
    END IF;

    SELECT pg_has_role(current_user, r.oid, 'USAGE') INTO admin_plane
      FROM pg_roles r
     WHERE r.rolname = 'vault_admin';

    IF COALESCE(admin_plane, FALSE) THEN
        RETURN NEW;
    END IF;

    RAISE WARNING 'admin_config:boot_key_blocked role=% op=% key=%',
        current_user, TG_OP, NEW.key;
    RAISE EXCEPTION 'boot key denied: % may not % auth.admin_config key % (admin plane only)',
        current_user, lower(TG_OP), NEW.key;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp;
