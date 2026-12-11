-- ============================================================================
-- 050: the app roles erase an account only against an escrow record (M-14)
-- ============================================================================
--
-- 015 took UPDATE (deleted, deleted_at) away from vault_app because "vault_app
-- could mark any account deleted", and put the tombstone behind
-- auth.erase_user_identity(). It then granted EXECUTE on that function to
-- vault_app and vault_admin, and the function checks nothing but the shape of
-- the tombstone address. So
--
--     SELECT auth.erase_user_identity(id, 'deleted-'||id||'@x.invalid')
--       FROM auth.users;
--
-- run as vault_app retires every account, and 031 made that worse: it also
-- NULLs the password hash and the roles. Nothing was escrowed, so there is no
-- recoverable copy, and the address is released for anyone to register. The
-- Go caller (ErasureService.DeleteAccount) escrows first and fails closed, but
-- that is a property of the caller, not of the database (DATA-1).
--
-- After this migration neither app role can execute erase_user_identity().
-- They erase through auth.erase_user_identity_escrowed(user, tombstone,
-- escrow_id), which refuses unless escrow_id names a row of
-- auth.account_recovery that
--
--   * was inserted in the last 15 minutes by the database clock (inserted_at is
--     set by a trigger, so the writer cannot back- or forward-date it), and
--   * has not already been spent on another erasure (auth.erasure_escrow_claims,
--     primary key on the escrow id; the row also records whose erasure spent it,
--     which is what cmd/recover checks a record's subject against, M-15).
--
-- and it refuses an account that is already tombstoned (returns FALSE, writes
-- nothing): the Go caller never re-scrubs one, so a second call can only be
-- somebody else's.
--
-- WHAT THIS DOES NOT PROVE. The database cannot read the escrow: it is sealed
-- to the offline recovery key, and its pseudonym is an HMAC the database does
-- not hold. A holder of vault_app can still insert a record of its own and
-- spend it. What it can no longer do is erase without leaving one escrow row per
-- erasure behind, dated by the database. cmd/recover cross-checks what such a
-- row claims against auth.users (M-15), which is where a forged one is caught.
--
-- DEPLOYMENTS WITHOUT A RECOVERY KEY. With VAULT_RECOVERY_PUBLIC_KEY_FILE unset
-- the vault writes no escrow, and erasure would now be refused. The operator
-- says so explicitly, as the migration role, once:
--
--     UPDATE auth.erasure_policy SET escrow_required = FALSE;
--
-- Neither app role can write that table. With escrow_required FALSE, a NULL
-- escrow id is accepted (a non-NULL one is still checked).
--
-- Statements are bare, not in pg_roles guards, as 041 explains: 001 creates both
-- roles and the integration fixture's applyRealGrants() skips a DO block.
-- A new function, two new tables, one new column with no default and one
-- trigger: no rewrite and no long lock on an existing table. Idempotent.
-- ============================================================================

ALTER TABLE auth.account_recovery ADD COLUMN IF NOT EXISTS inserted_at TIMESTAMPTZ;

CREATE OR REPLACE FUNCTION auth.account_recovery_stamp_inserted_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.inserted_at := clock_timestamp();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS account_recovery_stamp_inserted_at ON auth.account_recovery;
CREATE TRIGGER account_recovery_stamp_inserted_at
    BEFORE INSERT ON auth.account_recovery
    FOR EACH ROW EXECUTE FUNCTION auth.account_recovery_stamp_inserted_at();

CREATE TABLE IF NOT EXISTS auth.erasure_escrow_claims (
    escrow_id  UUID PRIMARY KEY,
    user_id    UUID NOT NULL,
    claimed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS auth.erasure_policy (
    singleton       BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    escrow_required BOOLEAN NOT NULL DEFAULT TRUE
);
INSERT INTO auth.erasure_policy (singleton, escrow_required) VALUES (TRUE, TRUE)
    ON CONFLICT (singleton) DO NOTHING;

CREATE OR REPLACE FUNCTION auth.erase_user_identity_escrowed(
    p_user_id UUID, p_tombstone_email TEXT, p_escrow_id UUID)
RETURNS BOOLEAN AS $$
DECLARE
    was_deleted BOOLEAN;
    stamped     TIMESTAMPTZ;
    required    BOOLEAN;
BEGIN
    IF p_user_id IS NULL THEN
        RAISE EXCEPTION 'erasure tombstone needs a user id'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT deleted INTO was_deleted FROM auth.users WHERE id = p_user_id FOR UPDATE;
    IF NOT FOUND OR was_deleted THEN
        RETURN FALSE;
    END IF;

    IF p_escrow_id IS NULL THEN
        SELECT escrow_required INTO required FROM auth.erasure_policy WHERE singleton;
        IF required IS DISTINCT FROM FALSE THEN
            RAISE EXCEPTION 'erasure of % refused: no escrow record (set auth.erasure_policy.escrow_required = FALSE as the migration role only if no recovery key is configured)',
                p_user_id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    ELSE
        SELECT inserted_at INTO stamped FROM auth.account_recovery WHERE id = p_escrow_id;
        IF stamped IS NULL OR stamped < clock_timestamp() - INTERVAL '15 minutes' THEN
            RAISE EXCEPTION 'erasure of % refused: escrow record % is missing or not fresh',
                p_user_id, p_escrow_id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        BEGIN
            INSERT INTO auth.erasure_escrow_claims (escrow_id, user_id) VALUES (p_escrow_id, p_user_id);
        EXCEPTION WHEN unique_violation THEN
            RAISE EXCEPTION 'erasure of % refused: escrow record % was already spent',
                p_user_id, p_escrow_id
                USING ERRCODE = 'insufficient_privilege';
        END;
    END IF;

    RETURN auth.erase_user_identity(p_user_id, p_tombstone_email);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

REVOKE ALL ON FUNCTION auth.erase_user_identity_escrowed(UUID, TEXT, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.erase_user_identity_escrowed(UUID, TEXT, UUID) TO vault_app;
GRANT EXECUTE ON FUNCTION auth.erase_user_identity_escrowed(UUID, TEXT, UUID) TO vault_admin;

REVOKE EXECUTE ON FUNCTION auth.erase_user_identity(UUID, TEXT) FROM vault_app;
REVOKE EXECUTE ON FUNCTION auth.erase_user_identity(UUID, TEXT) FROM vault_admin;

REVOKE ALL ON auth.erasure_escrow_claims FROM PUBLIC;
REVOKE ALL ON auth.erasure_policy FROM PUBLIC;
GRANT SELECT ON auth.erasure_policy TO vault_app;
GRANT SELECT ON auth.erasure_policy TO vault_admin;
