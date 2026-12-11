-- ============================================================================
-- 048: an account can say when its outstanding tokens stopped counting
-- ============================================================================
--
-- Every containment action this schema knows -- logout, sign out everywhere, a
-- password change or reset, an operator's lock, ban or forced reset -- revokes
-- rows in auth.refresh_tokens and stops there. The access token and the
-- 2fa_challenge token are signed JWTs that no table holds, so each kept
-- verifying for the rest of its lifetime: fifteen minutes of reads and writes
-- for an access token, a five-minute step-up window that survived the sign-out
-- meant to end it, and a challenge minted with a password that had since been
-- changed still redeemable for a brand-new refresh family.
--
-- sessions_valid_after is the instant before which nothing issued to the
-- account is honoured. The web server compares it with a token's iat on every
-- authenticated request (internal/revocation, behind a short-lived cache
-- entry), so a revocation reaches tokens the database never saw. NULL means no
-- revocation has happened, which is the state every existing account is in, so
-- an upgrade signs nobody out.
--
-- ----------------------------------------------------------------------------
-- Why a timestamp on the row and not a denylist in the cache
-- ----------------------------------------------------------------------------
--
-- The admin gateway imports no cache, and its lock, ban and forced reset are
-- the actions an operator reaches for during a takeover; a control only the web
-- server could operate would miss exactly those. The cache is also the one
-- store here that is allowed to forget: the chart's Redis runs allkeys-lru with
-- no persistence, and a revocation that an eviction or a restart can undo is
-- not one. The row is the record; the cache only saves reading it.
--
-- ----------------------------------------------------------------------------
-- Why a trigger as well as the grants
-- ----------------------------------------------------------------------------
--
-- 024 took banned and disabled away from vault_app because the privilege had no
-- direction to it. This column has the same problem in both directions: a
-- writer that could choose the value could move it back, which un-revokes every
-- token the account has ever been issued, or far forward, which refuses the
-- account's logins until that day. Both planes have to write it, so a REVOKE is
-- not available, and the direction is not a property of the role the way 039's
-- is. So the value is not the caller's to choose at all: whenever the column
-- changes, the trigger replaces what was written with the server's clock. The
-- only thing either role can do with the grant is say "now".
--
-- clock_timestamp() rather than now(): now() is the transaction's start, and a
-- token issued between that start and the commit would be older than the
-- revocation by the wall clock and newer than it by the row.
--
-- ----------------------------------------------------------------------------
-- Why "now" is the start of the next second
-- ----------------------------------------------------------------------------
--
-- A JWT's iat is a whole number of seconds, so every token minted in second S
-- carries S, whether it was minted before a revocation at S.4 or after it. The
-- comparison has to put that whole second on one side, and it has to be the
-- refused side: a script that already holds a session can refresh it every
-- second or two, and if the tokens of the revocation's own second survived, one
-- of them would be the token that outlives the owner's sign-out. So the stamp
-- is the first instant of the following second, and a token is refused when its
-- iat is earlier than that.
--
-- The cost is that a token minted in what is left of that second, after the
-- revocation, is refused too. The web server pays it once, at the source: the
-- request that revokes does not answer until its own clock has passed the
-- stamp (revocation.EndSessions), at most a second later, so whoever signs
-- straight back in is issued a token on the right side of it.
--
-- ----------------------------------------------------------------------------
-- Live data and locks
-- ----------------------------------------------------------------------------
--
-- ADD COLUMN with no default is a catalog-only change: ACCESS EXCLUSIVE for the
-- length of a catalog update, no rewrite. Idempotent throughout.
-- ============================================================================

ALTER TABLE auth.users
    ADD COLUMN IF NOT EXISTS sessions_valid_after TIMESTAMPTZ;

CREATE OR REPLACE FUNCTION auth.stamp_sessions_valid_after() RETURNS TRIGGER AS $$
BEGIN
    NEW.sessions_valid_after := date_trunc('second', clock_timestamp()) + interval '1 second';
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp;

-- The WHEN clause keeps every other write to auth.users out of plpgsql. The name
-- sorts after 024's users_account_state_transitions and 039's
-- users_forced_password_reset_scope, the other BEFORE UPDATE row triggers on
-- this table; both of those only raise, so the order decides nothing.
--
-- DROP + CREATE rather than CREATE OR REPLACE TRIGGER, as 039 does, so the
-- migration re-runs on any server old enough to lack the replace form.
DROP TRIGGER IF EXISTS users_sessions_valid_after_stamp ON auth.users;
CREATE TRIGGER users_sessions_valid_after_stamp
    BEFORE UPDATE ON auth.users
    FOR EACH ROW WHEN (NEW.sessions_valid_after IS DISTINCT FROM OLD.sessions_valid_after)
    EXECUTE FUNCTION auth.stamp_sessions_valid_after();

-- Written bare, at column zero, for the reason 039, 043 and 044 give: the
-- integration fixture's applyRealGrants() keeps a statement only when it starts
-- with GRANT or REVOKE, so a grant inside a DO block never reaches the privilege
-- model the suite exercises. vault_app stamps it on logout, sign-out-everywhere
-- and a password change or reset; vault_admin on lock, ban, a forced reset and
-- the revoke-all control.
GRANT UPDATE (sessions_valid_after) ON auth.users TO vault_app;
GRANT UPDATE (sessions_valid_after) ON auth.users TO vault_admin;
