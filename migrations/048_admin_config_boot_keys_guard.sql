-- ============================================================================
-- 048: vault_app cannot rewrite the boot-critical rows of auth.admin_config
-- ============================================================================
--
-- auth.admin_config is one key/value table doing two jobs. It holds whatever an
-- operator files through PUT /admin/config/{key}, and it holds three rows the
-- product keeps for itself:
--
--   admin_token_hash             the CLI admin token (internal/cli)
--   hmac_secret_fingerprint      the cross-plane HMAC agreement record
--                                (internal/config/crossplane.go)
--   first_admin_bootstrapped_at  the once-only bootstrap marker
--                                (adminapi.EnsureFirstAdmin)
--
-- 001:348 grants vault_app SELECT, INSERT and UPDATE on the whole table, because
-- InitAdminToken writes the first of those at startup and the main binary claims
-- the second on its first boot. The grant cannot tell the rows apart, so a
-- statement reaching the database as vault_app -- an injection, or a compromised
-- vault pod -- could also do this:
--
--   UPDATE auth.admin_config SET value = '0000...' WHERE key = 'hmac_secret_fingerprint';
--
-- Both binaries compare their own fingerprint against that row before they
-- serve, and both treat a mismatch as fatal. Running pods are unaffected; every
-- restart and every scale-up of either plane then exits 1 with a message that
-- blames a re-keyed HMAC_SECRET, and stays that way until somebody repairs the
-- row by hand. The same grant let vault_app blank first_admin_bootstrapped_at,
-- which is half of the condition EnsureFirstAdmin's comment says vault_app
-- "can do neither" of.
--
-- A column- or row-level REVOKE cannot express this: the privilege is per
-- table, and vault_app genuinely needs INSERT and UPDATE here for
-- admin_token_hash and for the first claim of the fingerprint. So it is a
-- trigger, on 023's pattern, and it judges the row rather than the statement:
--
--   * hmac_secret_fingerprint may be INSERTed by anyone holding the grant (the
--     first plane to boot claims it, and that may be either plane), and may be
--     UPDATEd to the value it already holds. That second case is not a
--     loophole, it is ClaimIfAbsent: its ON CONFLICT (key) DO UPDATE SET value =
--     auth.admin_config.value is a self-assignment made only so RETURNING has a
--     row to return. Any other UPDATE of the row from outside the admin plane
--     is refused, as is renaming another row onto the key or the key away.
--   * first_admin_bootstrapped_at is written by the admin gateway only. Outside
--     the admin plane it may be neither INSERTed nor UPDATEd. The INSERT matters
--     too: pre-seeding the marker on a fresh database makes EnsureFirstAdmin
--     refuse to bootstrap at all.
--   * admin_token_hash is untouched by this migration. rotate-admin-token runs
--     as vault_app and has to keep working; the admin API refuses the key in Go
--     (adminapi.internalConfigKeys).
--
-- "The admin plane" is membership of vault_admin, tested exactly as 023 tests
-- it and for the same reasons: a deployment reaching the gateway through a role
-- granted vault_admin is judged like vault_admin, the migration owner (a
-- superuser in the bundled Postgres) passes and so can repair a row, and a
-- missing role fails closed. vault_admin is deliberately not constrained here.
-- It already holds DELETE on the table (012:102), so a trigger on INSERT and
-- UPDATE would not stop it, and the route through which it could be driven to
-- do this -- PUT/DELETE /admin/config/{key} -- now refuses the three keys
-- before the repository is reached.
--
-- The refusal is a RAISE WARNING followed by the exception, as in 019 and 023,
-- so the attempt reaches the server log even though the statement rolls back.
--
-- Not SECURITY DEFINER: the function has to see the caller in current_user.

CREATE OR REPLACE FUNCTION auth.guard_admin_config_boot_keys() RETURNS TRIGGER AS $$
DECLARE
    admin_plane BOOLEAN;
    guarded     TEXT[] := ARRAY['hmac_secret_fingerprint', 'first_admin_bootstrapped_at'];
BEGIN
    IF TG_OP = 'INSERT' THEN
        -- The fingerprint's first claim is open to both planes by design.
        IF NEW.key <> 'first_admin_bootstrapped_at' THEN
            RETURN NEW;
        END IF;
    ELSE
        IF NOT (OLD.key = ANY (guarded) OR NEW.key = ANY (guarded)) THEN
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

DROP TRIGGER IF EXISTS trg_guard_admin_config_boot_keys ON auth.admin_config;
CREATE TRIGGER trg_guard_admin_config_boot_keys
    BEFORE INSERT OR UPDATE ON auth.admin_config
    FOR EACH ROW EXECUTE FUNCTION auth.guard_admin_config_boot_keys();
