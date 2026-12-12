-- ============================================================================
-- 052: the app roles erase an account only with an escrow record (M-14)
-- ============================================================================
--
-- 046 made auth.erase_user_identity() write the escrow record, the
-- account_erased audit row and the tombstone in one statement, so no caller
-- holding EXECUTE can destroy an account without the audit row. It still
-- accepts a NULL escrow and records recovered=false: a holder of vault_app or
-- vault_admin can run
--
--     SELECT auth.erase_user_identity(id, 'deleted-'||id||'@x.invalid',
--                                     'self', '', NULL, NULL, NULL)
--       FROM auth.users;
--
-- and every account is gone with no recoverable copy, the audit row being the
-- only trace. The Go caller (ErasureService.DeleteAccount) seals an escrow
-- whenever a recovery key is configured, but that is a property of the caller,
-- not of the database (DATA-1).
--
-- WHAT CHANGES
--
-- The function (same seven arguments as 046, so its grants are unchanged)
-- refuses to tombstone without an escrow unless the operator has said that this
-- deployment has no recovery key:
--
--     UPDATE auth.erasure_policy SET escrow_required = FALSE;
--
-- run once, as the migration role. Neither app role can write that table.
--
-- Each escrow the function writes is also recorded in
-- auth.erasure_escrow_claims with the user it was written for. The function
-- is the only writer (neither app role holds a grant on the table), so a claim
-- row says "this escrow was written by the erasure of this user". cmd/recover
-- reports a record as verified only when its claim names the user inside the
-- payload and that account is a tombstone (M-15); a record a role holder
-- inserted into auth.account_recovery directly has no claim and is reported
-- unverified.
--
-- auth.account_recovery gains inserted_at, set by a trigger to the database
-- clock, so a writer cannot date a row it inserts.
--
-- WHAT THIS DOES NOT PROVE. The database cannot read the escrow: it is sealed
-- to the offline recovery key, and its pseudonym is an HMAC the database does
-- not hold. A holder of vault_app can still pass a payload nobody can decrypt.
-- What it can no longer do is erase without leaving an escrow row and a claim
-- dated by the database; cmd/recover cross-checks what the row claims against
-- auth.users, which is where a forged one is caught.
--
-- This migration never names the 2-argument erase_user_identity(UUID, TEXT):
-- 046 dropped it.
--
-- Statements are bare, not in pg_roles guards, as 041 explains: 001 creates
-- both roles and the integration fixture's applyRealGrants() skips a DO block.
-- One statement per line for GRANT and REVOKE, per 015. Two new tables, one new
-- column with no default and one trigger: no rewrite and no long lock on an
-- existing table. Idempotent.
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

CREATE OR REPLACE FUNCTION auth.erase_user_identity(
    p_user_id          UUID,
    p_tombstone_email  TEXT,
    p_deleted_by       TEXT,
    p_reason           TEXT,
    p_escrow_id        UUID,
    p_escrow_pseudonym TEXT,
    p_escrow_payload   BYTEA)
RETURNS BOOLEAN AS $$
DECLARE
    old_email  TEXT;
    is_deleted BOOLEAN;
    local_part TEXT;
    masked     TEXT;
    escrowed   BOOLEAN;
    required   BOOLEAN;
BEGIN
    IF p_user_id IS NULL THEN
        RAISE EXCEPTION 'erasure tombstone needs a user id'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF p_tombstone_email IS NULL OR lower(p_tombstone_email) !~
        ('^deleted-' || lower(p_user_id::text) || '@[a-z0-9.-]+\.invalid$') THEN
        RAISE EXCEPTION 'erasure tombstone for % must be deleted-%@<domain>.invalid, got %',
            p_user_id, lower(p_user_id::text), p_tombstone_email
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF p_deleted_by IS NULL OR btrim(p_deleted_by) = '' THEN
        RAISE EXCEPTION 'erasure of % needs an initiator', p_user_id
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    escrowed := p_escrow_payload IS NOT NULL;
    IF escrowed <> (p_escrow_id IS NOT NULL) OR escrowed <> (p_escrow_pseudonym IS NOT NULL) THEN
        RAISE EXCEPTION 'erasure escrow for % must supply id, pseudonym and payload together', p_user_id
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF escrowed AND (octet_length(p_escrow_payload) = 0 OR btrim(p_escrow_pseudonym) = '') THEN
        RAISE EXCEPTION 'erasure escrow for % is empty', p_user_id
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT email, deleted INTO old_email, is_deleted
      FROM auth.users WHERE id = p_user_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    IF is_deleted THEN
        RETURN TRUE;
    END IF;

    IF NOT escrowed THEN
        SELECT escrow_required INTO required FROM auth.erasure_policy WHERE singleton;
        IF required IS DISTINCT FROM FALSE THEN
            RAISE EXCEPTION 'erasure of % refused: no escrow record (set auth.erasure_policy.escrow_required = FALSE as the migration role only if no recovery key is configured)',
                p_user_id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;

    IF escrowed THEN
        INSERT INTO auth.account_recovery (id, pseudonym, payload, deleted_at, deleted_by, reason)
        VALUES (p_escrow_id, p_escrow_pseudonym, p_escrow_payload, NOW(),
                p_deleted_by, NULLIF(p_reason, ''));
        INSERT INTO auth.erasure_escrow_claims (escrow_id, user_id)
        VALUES (p_escrow_id, p_user_id);
    END IF;

    local_part := substring(old_email FROM '^(.*)@[^@]*$');
    IF local_part IS NULL OR local_part = '' THEN
        masked := '***';
    ELSE
        masked := left(local_part, 1) || '***' || substring(old_email FROM '(@[^@]*)$');
    END IF;

    INSERT INTO audit.audit_log (id, timestamp, event_type, user_id, metadata, risk_score)
    VALUES (gen_random_uuid(), NOW(), 'account_erased', p_user_id,
            jsonb_build_object(
                'deleted_by', p_deleted_by,
                'reason',     COALESCE(p_reason, ''),
                'recovered',  escrowed,
                'email',      masked),
            75);

    UPDATE auth.users
       SET email         = p_tombstone_email,
           display_name  = NULL,
           avatar_url    = NULL,
           password_hash = NULL,
           roles         = '{}',
           ban_reason    = NULL,
           last_login_at = NULL,
           imported_from = NULL,
           legacy_id     = NULL,
           deleted       = TRUE,
           deleted_at    = NOW(),
           updated_at    = NOW()
     WHERE id = p_user_id;

    RETURN TRUE;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

REVOKE ALL ON auth.erasure_escrow_claims FROM PUBLIC;
REVOKE ALL ON auth.erasure_policy FROM PUBLIC;
GRANT SELECT ON auth.erasure_policy TO vault_app;
GRANT SELECT ON auth.erasure_policy TO vault_admin;
