-- ============================================================================
-- 051: one row says when every outstanding token stopped counting
-- ============================================================================
--
-- POST /admin/sessions/revoke-all ended the access tokens already issued by
-- stamping 048's sessions_valid_after on every row of auth.users in one
-- statement. That is a row lock and a new row version per account: about nine
-- seconds at half a million users, during which every login, logout and
-- password change waits behind it, and past the admin gateway's default
-- ten-second statement_timeout it is cancelled after the refresh tokens were
-- already revoked, answering 500 with every access token still valid
-- (R5-AUTH-5).
--
-- The fleet-wide instant lives in one row instead. The account lookups read
-- GREATEST(the account's own sessions_valid_after, this row), so a revoke-all
-- is one UPDATE of one row, takes no lock on auth.users, and reaches every
-- token through the same comparison and the same short-lived cache the
-- per-account stamp does. NULL means no revoke-all has happened, the state the
-- row is created in, so an upgrade signs nobody out.
--
-- The value is not the writer's to choose, for the reason 048 gives: the
-- trigger replaces whatever was written with the start of the next second of
-- the server's clock. Both planes may say "now": vault_admin for the admin
-- control, vault_app for the CLI's revoke-all-sessions, which already revokes
-- every refresh token.
--
-- A new table and one row: no lock on any existing table. Idempotent.
-- ============================================================================

CREATE TABLE IF NOT EXISTS auth.global_session_epoch (
    singleton    BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    valid_after  TIMESTAMPTZ
);

INSERT INTO auth.global_session_epoch (singleton, valid_after) VALUES (TRUE, NULL)
    ON CONFLICT (singleton) DO NOTHING;

CREATE OR REPLACE FUNCTION auth.stamp_global_session_epoch() RETURNS TRIGGER AS $$
BEGIN
    NEW.valid_after := date_trunc('second', clock_timestamp()) + interval '1 second';
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS global_session_epoch_stamp ON auth.global_session_epoch;
CREATE TRIGGER global_session_epoch_stamp
    BEFORE UPDATE ON auth.global_session_epoch
    FOR EACH ROW EXECUTE FUNCTION auth.stamp_global_session_epoch();

-- Bare, at column zero, so the integration fixture's applyRealGrants() sees
-- them (see 048). No INSERT or DELETE for either role: the row always exists.
GRANT SELECT, UPDATE (valid_after) ON auth.global_session_epoch TO vault_app;
GRANT SELECT, UPDATE (valid_after) ON auth.global_session_epoch TO vault_admin;
