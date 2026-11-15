-- ============================================================================
-- 045: a rotation keeps the identity provider's auth_time
-- ============================================================================
--
-- auth_time states when the end user last actively authenticated, and a relying
-- party enforcing max_age reads it to decide whether a login is fresh enough.
-- A rotation cannot re-run the authentication, so IssueRotatedPair carries the
-- instant forward from the family: until now that instant was family_created_at,
-- because for a password, passkey or MFA login the family is born the moment the
-- user authenticated.
--
-- A federated login is the exception. The OAuth callback dates the login token
-- to the provider's auth_time, which is earlier than the callback whenever the
-- provider answered out of an established SSO session, while the family is born
-- at the callback. The first rotation then restated auth_time as the callback
-- instant: later than the real authentication, so a relying party's max_age
-- check accepted a login older than it allows, and the error grew with the age
-- of the provider's session.
--
-- family_auth_time is the authentication instant the family was opened with. It
-- is nullable and NULL is meaningful: the family's origin is its authentication
-- instant, which is every non-federated login and every family opened before
-- this migration. There is no backfill, because no row predating this migration
-- recorded the provider's assertion.
--
-- It is inherited exactly as 038 inherits dpop_jkt: written by a family's first
-- row and read back from the family on every other, never taken from a rotation's
-- caller (internal/repository/postgres/refresh_token.go, insertRefreshRowSQL). A
-- caller able to move it could make a session look freshly authenticated, which
-- is the defect this column exists to remove.
--
-- No grant changes. 001 grants INSERT and SELECT on auth.refresh_tokens to
-- vault_app at table level, which covers a new column, and 038 narrowed UPDATE to
-- (used, revoked), which keeps this column out of the web-facing role's reach
-- after the insert. This migration declares no function.
-- ============================================================================

ALTER TABLE auth.refresh_tokens ADD COLUMN family_auth_time TIMESTAMPTZ;

COMMENT ON COLUMN auth.refresh_tokens.family_auth_time IS
    'When the user authenticated to open this family, when that differs from family_created_at (a federated login dated by the identity provider''s auth_time); NULL means family_created_at is the authentication instant. Written by the family''s first token and inherited unchanged by every rotation, so a refresh states the real auth_time.';
