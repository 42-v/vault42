-- ============================================================================
-- 046: the erasure tombstone writes its own escrow and its own audit row
-- ============================================================================
--
-- 015 put the tombstone behind auth.erase_user_identity(UUID, TEXT), a SECURITY
-- DEFINER function, and granted EXECUTE to vault_app and vault_admin. 031
-- widened what it scrubs. Neither made it record anything. The escrow record
-- and the account_erased audit row were written by ErasureService in Go, as
-- separate statements on a pooled connection: the escrow before the call, the
-- audit row after the whole cascade, through a buffered logger that documents
-- itself as best-effort.
--
-- So the function was a standing destruction primitive. Any statement reaching
-- the database as either role could run
--
--     SELECT auth.erase_user_identity('<victim>', 'deleted-<victim>@x.invalid')
--
-- and the account was gone: password hash, roles and address cleared, the row
-- marked deleted so the account-state gate refuses it, with no recoverable copy
-- and nothing in audit.audit_log. That is the primitive 041 took away from
-- vault_app when it revoked DELETE on auth.users, and its header lists exactly
-- these losses (no escrow, no audit entry) as the reason. The function left the
-- same thing one call away, for both roles, and contradicted 041's conclusion
-- and AR-18's that this role cannot retire accounts no code path retires.
--
-- WHAT CHANGES
--
-- The function takes the initiator, the reason and the sealed escrow record, and
-- writes, in the one transaction its single statement runs in:
--
--   1. the escrow row in auth.account_recovery, when one is supplied;
--   2. an account_erased row in audit.audit_log naming the initiator, the
--      reason, whether an escrow was written, and the address in masked form
--      (the same first-character mask maskEmail applies in Go);
--   3. the tombstone, exactly as 031 wrote it.
--
-- A caller holding EXECUTE can no longer destroy an account without the audit
-- row, and cannot destroy one without the escrow unless that audit row says so.
-- The two writes and the scrub commit together or not at all.
--
-- The escrow stays sealed in Go. It is encrypted to the offline recovery public
-- key and bound to an HMAC pseudonym under a secret the database never sees, so
-- the function can check its shape (all three parts present or all absent, none
-- empty) but not its contents. A caller can pass a payload nobody can decrypt;
-- it cannot pass none without the audit row recording recovered=false.
--
-- The row is locked first. A second call on a row that is already a tombstone
-- writes nothing and returns TRUE: no personal data is left on it to destroy,
-- so there is nothing to record, and two erasures racing on one account no
-- longer leave two escrow records.
--
-- The 2-argument overload is dropped, not left beside the new one. Keeping it
-- would keep the unaudited path reachable by anyone with EXECUTE on it.
--
-- risk_score is 75, audit.SeveritySerious, which audit.Severity assigns to
-- account_erased; the Go logger derives the score from the class and this row
-- has to agree with it.
--
-- Callers changed in the same commit: UserRepo.SoftDeleteScrub passes the
-- record, and ErasureService seals the escrow without inserting it and no longer
-- logs account_erased for the call that tombstones. It still feeds the alert
-- detector, and still logs the retry row when a re-run finishes an interrupted
-- cascade, because that run does not call this function.
--
-- GRANTS
--
-- EXECUTE goes to the two roles that run an erasure, as before, and to nobody
-- else: vault_app for DELETE /user/account, vault_admin for the admin gateway's
-- DELETE /admin/users/{id}. One statement per line, per 015: the integration
-- fixture drops a line beginning GRANT or REVOKE, and a wrapped statement would
-- leave its tail behind as a syntax error. No table grant changes: the function
-- runs as its owner, the migration role.
-- ============================================================================

DROP FUNCTION IF EXISTS auth.erase_user_identity(UUID, TEXT);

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

    IF escrowed THEN
        INSERT INTO auth.account_recovery (id, pseudonym, payload, deleted_at, deleted_by, reason)
        VALUES (p_escrow_id, p_escrow_pseudonym, p_escrow_payload, NOW(),
                p_deleted_by, NULLIF(p_reason, ''));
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

REVOKE ALL ON FUNCTION auth.erase_user_identity(UUID, TEXT, TEXT, TEXT, UUID, TEXT, BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth.erase_user_identity(UUID, TEXT, TEXT, TEXT, UUID, TEXT, BYTEA) TO vault_app;
GRANT EXECUTE ON FUNCTION auth.erase_user_identity(UUID, TEXT, TEXT, TEXT, UUID, TEXT, BYTEA) TO vault_admin;
