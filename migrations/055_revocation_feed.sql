-- ============================================================================
-- 055: a service client may read which subjects' tokens stopped counting
-- ============================================================================
--
-- GET /revocations (VAULT_REVOCATION_FEED, off by default) lists the subjects
-- whose access tokens were ended within the last access-token lifetime, so a
-- relying party can refuse them without asking vault42 about every request.
-- What it reads already exists: 048's sessions_valid_after, 051's fleet-wide
-- row, and deleted_at for an erased account. This migration adds the two
-- things the route needs.
--
-- The scope. revocations:read says who signed out, was locked or was erased in
-- the last quarter of an hour, so it is a vault42 capability: Go refuses to
-- mint it, and 023's trigger refuses it on a client row written by vault_app.
-- Redefining the function is the whole change, as in 039;
-- tests/spec/capability_scope_parity_test.go pins it to
-- service.mintDeniedScopes.
--
-- The indexes. The question is asked once a minute by every relying party, and
-- without them each one is a sequential scan of auth.users. Both are partial:
-- most accounts have neither value. Each CREATE INDEX reads the table once and
-- holds a SHARE lock while it does, which blocks writes to auth.users for
-- about a second per million accounts.
-- ============================================================================

CREATE OR REPLACE FUNCTION auth.capability_scopes() RETURNS TEXT[] AS $$
    SELECT ARRAY[
        'mint:token',
        'kms:unwrap',
        'svcdoc:read',
        'svcdoc:write',
        'login:status',
        'revocations:read',
        'admin',
        'admin:read',
        'admin:write'
    ]::TEXT[];
$$ LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp;

CREATE INDEX IF NOT EXISTS idx_users_sessions_valid_after
    ON auth.users (sessions_valid_after) WHERE sessions_valid_after IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_users_deleted_at
    ON auth.users (deleted_at) WHERE deleted_at IS NOT NULL;
