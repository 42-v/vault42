-- ============================================================================
-- 049: a durable count of consecutive failed second-factor attempts
-- ============================================================================
--
-- Every bound on second-factor guessing used to be a cache key with a TTL: five
-- failures per (account, source) and fifty per account in fifteen minutes, and
-- five verifies per subject in five minutes. Each of them lifts on its own, so a
-- caller who holds the password could keep guessing a six-digit code at 1,440
-- tries a day for as long as they liked, and nothing ever disabled the
-- authenticator or told the owner. NIST SP 800-63B-4 3.2.2 asks for a limit on
-- CONSECUTIVE failures, which a counter that forgets cannot be.
--
-- This table is that counter. One row per account, written only by a failed
-- TOTP, backup-code or email-code verification, which only a caller who already
-- passed the first factor can produce. A wrong password never touches it, so
-- the address-only attacker who can already lock password login for fifteen
-- minutes gains no lever over the second factor here.
--
--   failed_count   consecutive failures since the last success. The service
--                  derives the terminal lock from it (internal/service
--                  mfa_lockout.go); it is cleared by a successful second
--                  factor, never by time.
--   locked_until   the escalating temporary lock the service sets at each
--                  step on the way there.
--   reset_unlocks  how many times a mailed password-reset link has lifted the
--                  terminal lock since the last success. It is what stops a
--                  caller who holds the mailbox from buying a fresh budget
--                  with every reset: past the limit only the admin plane
--                  clears the row.
--
-- No personal data: a user id, two integers and two timestamps. The row goes
-- with the account (ON DELETE CASCADE), and a tombstoned account cannot fail a
-- second factor because it cannot pass a first one.
--
-- vault_admin may read and delete, not write: POST /admin/users/{id}/unlock and
-- POST /admin/users/{id}/reset-mfa clear the row, and nothing on that plane has
-- a reason to impose one.
--
-- The grants are written bare at column zero, following 043 and 044, so the
-- integration fixture strips them from the schema build and re-applies them as
-- the privilege model under test.

CREATE TABLE IF NOT EXISTS auth.mfa_lockouts (
    user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    reset_unlocks INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON auth.mfa_lockouts TO vault_app;
GRANT SELECT, DELETE ON auth.mfa_lockouts TO vault_admin;
