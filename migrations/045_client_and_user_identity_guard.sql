-- ============================================================================
-- 045: a client row cannot stand in for a user, and vault_app cannot write roles
-- ============================================================================
--
-- 023 closed "vault_app writes itself a capability scope". It looked at
-- auth.clients.scopes and at nothing else on the row, and two other columns
-- carried the same kind of authority.
--
-- id.   POST /client/token signs sub = auth.clients.id. Nothing related that
--       column to auth.users.id, so
--
--         INSERT INTO auth.clients (id, name, secret_hash, role, scopes, ...)
--         VALUES ('<a user's id>', 'x', '<hash of a secret I chose>',
--                 'super_admin', ARRAY['read','write'], ...);
--
--       followed by a client-credentials grant produced a vault-signed token
--       whose subject was that user. 023 let the row through because its scopes
--       were ordinary. The user routes accepted the token: no password, no
--       second factor, no fingerprint, and no regard for a ban, which is the one
--       state AR-18 says this role cannot undo.
--
-- role. The same handler signed auth.clients.role verbatim into the roles claim.
--       The column is VARCHAR(50) with no constraint, so the row above carried
--       super_admin to every relying party that authorizes on roles.
--
-- And on the other table: 044 grants UPDATE (roles) on auth.users to vault_admin
-- "not to vault_app", but 001 grants vault_app INSERT on the whole table, and
-- INSERT names the roles column like any other. The application role could not
-- change a user's roles and could create a user holding any.
--
-- The release that carries this migration also changes the token: a
-- client-credentials token is token_type "client", which the user routes
-- refuse, so the id collision no longer yields a session by itself. This is the
-- database half, for the same reason 023 exists beside the Go scope checks: the
-- writer here is the role the threat model treats as semi-hostile, and the Go
-- code is not in its path.
--
-- ----------------------------------------------------------------------------
-- What is refused
-- ----------------------------------------------------------------------------
--
-- On auth.clients (INSERT, and UPDATE when the column in question changes):
--
--   1. an id that is the id of a row in auth.users. Every writer.
--   2. a role that is an admin-tier name, 'admin' or 'super_admin', compared
--      as seed.IsReservedAdminRole compares it: surrounding whitespace ignored,
--      ASCII case folded. Every writer. No client has a use for the name, and
--      the admin plane is authorized from auth.admin_users, never from a token.
--   3. a role outside auth.client_roles(), when the writer is not the admin
--      plane. This is the shape of 023: the seed path keeps the ordinary case
--      and anything else goes through POST /admin/clients, which has an actor
--      and an audit row.
--
-- On auth.users (INSERT, and UPDATE of id):
--
--   4. an id that is the id of a row in auth.clients. Every writer.
--   5. roles other than none or exactly 'user', when the writer is not the admin
--      plane. Registration and the federated callback insert no roles at all, so
--      neither is affected. Roles are assigned by POST /admin/users/import and
--      PUT /admin/users/{id}/roles, both vault_admin.
--
-- Rule 5 changes one thing an operator can see. cmd/vault runs seed.Run under
-- vault_app, so a VAULT_SEED_FILE whose users[] entry lists roles beyond "user"
-- now fails at startup with the message below. Rule 3 does the same for a
-- clients[] entry whose role is not in the list. Both have the alternative 023
-- names for capability scopes: the admin gateway.
--
-- ----------------------------------------------------------------------------
-- What is not done
-- ----------------------------------------------------------------------------
--
-- No existing row is changed or removed. A deployment may already hold a client
-- whose role is outside the list, written when the column was free text, and
-- deleting or rewriting a credential in a migration is not a decision to make
-- silently. The UPDATE arm therefore checks a rule only when the value it
-- guards changes, so such a row can still be rotated and revoked. What happens
-- to it at issuance is decided in Go: a reserved admin-tier role is dropped from
-- the token (internal/handler/client.go). The DO block at the end reports what
-- it finds as a WARNING so an operator reads about it in the migration log.
--
-- The two id checks are lookups, not a constraint, and two transactions that
-- insert the same fresh id into both tables at once can both pass. That is not
-- the case this exists for. The attack needs the id of an EXISTING user, and
-- for an id that already exists the lookup is exact. A shared key space would
-- close the race as well and would mean rewriting the primary key of both
-- tables, which is not a patch-release change.
--
-- The limits 023 states apply unchanged: DISABLE TRIGGER, session_replication_
-- role = replica and TRUNCATE bypass row triggers, and the migration role holds
-- them. No audit row is written, for the reason 019 gives; the record of an
-- attempt is the RAISE WARNING in the PostgreSQL log.
-- ============================================================================

-- The roles the application role may give a client. Go holds the same list as
-- seed.ClientRoles, and tests/spec/client_role_parity_test.go fails the build
-- when they differ, for the reason capability_scope_parity_test.go gives.
CREATE OR REPLACE FUNCTION auth.client_roles() RETURNS TEXT[] AS $$
    SELECT ARRAY[
        'service',
        'frontend'
    ]::TEXT[];
$$ LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp;

-- Whether the statement is being issued by the admin plane. The body is the
-- membership test 023 wrote inline, and its comment there explains the form:
-- pg_has_role raises on a missing role, a missing role must read as a refusal,
-- so the lookup goes through pg_roles and a NULL becomes FALSE.
--
-- EXECUTE stays with PUBLIC here and on every function below, as in 023: the
-- triggers run with the privileges of whoever issues the statement.
CREATE OR REPLACE FUNCTION auth.writer_is_admin_plane() RETURNS BOOLEAN AS $$
    SELECT COALESCE(
        (SELECT pg_has_role(current_user, r.oid, 'USAGE')
           FROM pg_roles r
          WHERE r.rolname = 'vault_admin'),
        FALSE);
$$ LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION auth.guard_client_identity() RETURNS TRIGGER AS $$
DECLARE
    id_changed   BOOLEAN := TRUE;
    role_changed BOOLEAN := TRUE;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        id_changed   := NEW.id IS DISTINCT FROM OLD.id;
        role_changed := NEW.role IS DISTINCT FROM OLD.role;
    END IF;

    IF id_changed AND EXISTS (SELECT 1 FROM auth.users u WHERE u.id = NEW.id) THEN
        RAISE WARNING 'client:user_id_collision_blocked role=% client_id=% name=%',
            current_user, NEW.id, NEW.name;
        RAISE EXCEPTION 'client id denied: % is the id of a user, and a client may not share it',
            NEW.id;
    END IF;

    IF role_changed THEN
        IF lower(btrim(NEW.role, E' \t\n\r\f\v')) IN ('admin', 'super_admin') THEN
            RAISE WARNING 'client:reserved_role_blocked role=% client_id=% name=% client_role=%',
                current_user, NEW.id, NEW.name, NEW.role;
            RAISE EXCEPTION 'client role denied: % is an admin-tier name and no client may hold it',
                NEW.role;
        END IF;

        IF NOT (NEW.role = ANY (auth.client_roles())) AND NOT auth.writer_is_admin_plane() THEN
            RAISE WARNING 'client:role_blocked role=% client_id=% name=% client_role=%',
                current_user, NEW.id, NEW.name, NEW.role;
            RAISE EXCEPTION 'client role denied: % may not give client % the role % (admin plane only)',
                current_user, NEW.name, NEW.role;
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp;

-- No WHEN clause, unlike 023. The id rule needs a subquery, which a WHEN clause
-- may not contain, and it applies to every row, so there is no ordinary case to
-- keep out of plpgsql. The cost is one primary-key probe per client write, on a
-- table written at seeding and by an administrator.
--
-- The name sorts after clients_capability_scope_guard, so 023's refusal is the
-- one reported for a row that breaks both.
DROP TRIGGER IF EXISTS clients_identity_guard ON auth.clients;
CREATE TRIGGER clients_identity_guard
    BEFORE INSERT OR UPDATE ON auth.clients
    FOR EACH ROW
    EXECUTE FUNCTION auth.guard_client_identity();

CREATE OR REPLACE FUNCTION auth.guard_user_identity() RETURNS TRIGGER AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM auth.clients c WHERE c.id = NEW.id) THEN
        RAISE WARNING 'user:client_id_collision_blocked role=% user_id=%', current_user, NEW.id;
        RAISE EXCEPTION 'user id denied: % is the id of a client, and a user may not share it',
            NEW.id;
    END IF;

    -- INSERT only. UPDATE (roles) is a column privilege vault_app does not hold
    -- (015, 044), so PostgreSQL refuses that statement before any trigger runs.
    IF TG_OP = 'INSERT'
       AND NOT (COALESCE(NEW.roles, '{}'::TEXT[]) <@ ARRAY['user']::TEXT[])
       AND NOT auth.writer_is_admin_plane() THEN
        RAISE WARNING 'user:roles_blocked role=% user_id=% roles=%', current_user, NEW.id, NEW.roles;
        RAISE EXCEPTION 'user roles denied: % may not create a user holding % (admin plane only)',
            current_user, NEW.roles;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp;

-- UPDATE OF id, not UPDATE: this must not run on the login path, which updates
-- auth.users on every sign-in. Nothing in the tree updates a user's id.
DROP TRIGGER IF EXISTS users_identity_guard ON auth.users;
CREATE TRIGGER users_identity_guard
    BEFORE INSERT OR UPDATE OF id ON auth.users
    FOR EACH ROW
    EXECUTE FUNCTION auth.guard_user_identity();

-- Report, and change nothing. See "What is not done".
DO $$
DECLARE
    r RECORD;
BEGIN
    FOR r IN
        SELECT c.id, c.name FROM auth.clients c JOIN auth.users u ON u.id = c.id
    LOOP
        RAISE WARNING '045: client % (%) has the id of a user. Revoke it and review audit rows carrying that client_id.',
            r.id, r.name;
    END LOOP;

    FOR r IN
        SELECT c.id, c.name, c.role FROM auth.clients c
         WHERE NOT (c.role = ANY (auth.client_roles()))
    LOOP
        RAISE WARNING '045: client % (%) has role %, which is outside auth.client_roles(). It is left as it is.',
            r.id, r.name, r.role;
    END LOOP;
END $$;
