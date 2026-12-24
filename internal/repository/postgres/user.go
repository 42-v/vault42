package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
)

// UserRepo implements repository.UserRepository.
type UserRepo struct {
	db *DB
}

// NewUserRepo creates a new PostgreSQL-backed user repository.
func NewUserRepo(db *DB) *UserRepo {
	return &UserRepo{db: db}
}

// Create inserts a new user into the auth.users table.
func (r *UserRepo) Create(ctx context.Context, user *model.User) error {
	roles := user.Roles
	if roles == nil {
		roles = []string{}
	}
	_, err := r.db.Pool.Exec(ctx, `
		INSERT INTO auth.users (id, email, email_verified, password_hash, display_name, avatar_url, locale, mfa_required, created_at, updated_at, roles)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		user.ID, user.Email, user.EmailVerified, nullStr(user.PasswordHash),
		nullStr(user.DisplayName), nullStr(user.AvatarURL), user.Locale,
		user.MFARequired, user.CreatedAt, user.UpdatedAt, roles,
	)
	if err != nil {
		return fmt.Errorf("insert user: %w", err)
	}
	return nil
}

// CreateImported inserts an imported user with no password (import_pending=TRUE)
// and the source tag + legacy id. Email is pre-verified (the source verified it).
// Idempotent: ON CONFLICT (email) DO NOTHING.
func (r *UserRepo) CreateImported(ctx context.Context, user *model.User) error {
	roles := user.Roles
	if roles == nil {
		roles = []string{}
	}
	tag, err := r.db.Pool.Exec(ctx, `
		INSERT INTO auth.users
			(id, email, email_verified, password_hash, display_name, avatar_url, locale,
			 mfa_required, created_at, updated_at, roles,
			 disabled, banned, ban_reason,
			 import_pending, imported_from, legacy_id, must_reset_password)
		VALUES ($1, $2, TRUE, NULL, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, TRUE, $13, $14, $15)
		ON CONFLICT (email) DO NOTHING`,
		user.ID, user.Email, nullStr(user.DisplayName), nullStr(user.AvatarURL), user.Locale,
		user.MFARequired, user.CreatedAt, user.UpdatedAt, roles,
		user.Disabled, user.Banned, nullStr(user.BanReason),
		nullStr(user.ImportedFrom), nullStr(user.LegacyID), user.MustResetPassword,
	)
	if err != nil {
		return fmt.Errorf("create imported user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return repository.ErrEmailAlreadyExists
	}
	return nil
}

// ClearImportPending marks an imported account as claimed (called after the user
// sets a password via the magic reset link).
func (r *UserRepo) ClearImportPending(ctx context.Context, id string) error {
	_, err := r.db.Pool.Exec(ctx, `UPDATE auth.users SET import_pending=FALSE, updated_at=NOW() WHERE id=$1`, id)
	if err != nil {
		return fmt.Errorf("clear import_pending: %w", err)
	}
	return nil
}

// ClearMustResetPassword lifts a forced password reset (called once the user has
// set a new password through the reset link).
//
// It is the only direction vault_app may move the column: migration 039 grants
// the privilege for this statement and refuses the reverse from this role, so a
// forced reset can be completed by the web server and imposed only by the admin
// plane.
func (r *UserRepo) ClearMustResetPassword(ctx context.Context, id string) error {
	_, err := r.db.Pool.Exec(ctx, `UPDATE auth.users SET must_reset_password=FALSE, updated_at=NOW() WHERE id=$1`, id)
	if err != nil {
		return fmt.Errorf("clear must_reset_password: %w", err)
	}
	return nil
}

// SetMustResetPassword moves a forced password reset in either direction on an
// existing account. It is the admin plane's writer, and the operator routes
// POST /admin/users/{id}/require-password-reset and .../clear-password-reset are
// its only callers.
//
// The statement names must_reset_password and nothing else, which is what makes
// it usable at all. vault_admin holds exactly three columns on auth.users --
// locked_until and failed_login_count from 001, must_reset_password from 039 --
// because 015 revoked in full the six that 009 had lent it, updated_at among
// them. PostgreSQL checks the column privilege against every target an UPDATE
// names, whether or not the value differs, so stamping updated_at here (the way
// ClearMustResetPassword does, correctly, under vault_app's wider grant) fails
// the whole statement with 42501 and the operator's forced reset never lands.
// LockUntil and Unlock, the other two admin-plane writes on this table, are
// written the same way and for the same reason.
//
// Which direction the caller may take is not this method's business: migration
// 039's users_forced_password_reset_scope trigger refuses the FALSE->TRUE
// transition from any role outside the admin plane, so a web-server call site
// compiles, runs, and is refused by the database naming the role.
func (r *UserRepo) SetMustResetPassword(ctx context.Context, id string, required bool) error {
	_, err := r.db.Pool.Exec(ctx, `UPDATE auth.users SET must_reset_password=$2 WHERE id=$1`, id, required)
	if err != nil {
		return fmt.Errorf("set must_reset_password: %w", err)
	}
	return nil
}

// SetBanned moves the operator ban in either direction on an existing account.
// The admin routes POST /admin/users/{id}/ban and .../unban are its only
// callers; migration 043 is the grant that lets them run it.
//
// The statement names banned and ban_reason and nothing else, for the reason
// SetMustResetPassword gives above: PostgreSQL checks the column privilege
// against every target an UPDATE names, whether or not the value differs, so
// stamping updated_at here would fail the whole statement with 42501 under
// vault_admin and the operator's ban would never land. The three admin-plane
// writes on this table -- LockUntil, Unlock, SetMustResetPassword -- are all
// written this way and all for this reason.
//
// Lifting a ban clears the reason rather than leaving it: the column is the
// explanation for a sanction in force, and a row reading banned=false with a
// reason still attached says an account is sanctioned when it is not. It goes to
// NULL rather than the empty string because 004 made it nullable precisely so
// that "no ban" and "a ban nobody explained" stay distinguishable, and
// GetByID's COALESCE renders either as "" in Go.
func (r *UserRepo) SetBanned(ctx context.Context, id string, banned bool, reason string) error {
	if !banned {
		reason = ""
	}
	_, err := r.db.Pool.Exec(ctx,
		`UPDATE auth.users SET banned=$2, ban_reason=$3 WHERE id=$1`, id, banned, nullStr(reason))
	if err != nil {
		return fmt.Errorf("set banned: %w", err)
	}
	return nil
}

// GetByID retrieves a user by primary key. Returns nil, nil if not found.
func (r *UserRepo) GetByID(ctx context.Context, id string) (*model.User, error) {
	return r.scanUser(r.db.Pool.QueryRow(ctx, `
		SELECT id, email, email_verified, COALESCE(password_hash, ''), display_name, avatar_url,
		       locale, mfa_required, locked_until, failed_login_count, created_at, updated_at, roles,
		       disabled, banned, COALESCE(ban_reason, ''), last_login_at, deleted, deleted_at,
		       import_pending, COALESCE(imported_from, ''), COALESCE(legacy_id::text, ''),
		       must_reset_password, `+effectiveSessionsValidAfter+`
		FROM auth.users WHERE id = $1`, id))
}

// GetByEmail retrieves a user by email address. Returns nil, nil if not found.
func (r *UserRepo) GetByEmail(ctx context.Context, email string) (*model.User, error) {
	return r.scanUser(r.db.Pool.QueryRow(ctx, `
		SELECT id, email, email_verified, COALESCE(password_hash, ''), display_name, avatar_url,
		       locale, mfa_required, locked_until, failed_login_count, created_at, updated_at, roles,
		       disabled, banned, COALESCE(ban_reason, ''), last_login_at, deleted, deleted_at,
		       import_pending, COALESCE(imported_from, ''), COALESCE(legacy_id::text, ''),
		       must_reset_password, `+effectiveSessionsValidAfter+`
		FROM auth.users WHERE email = $1`, email))
}

// Update persists changes to a user's profile fields and sets updated_at to now.
//
// email is deliberately absent from the SET clause. It never carried a change:
// PUT /user/profile merges display_name, avatar_url and locale and writes back
// the address it just read. But PostgreSQL checks the column privilege on every
// target of an UPDATE whether or not the value differs, so naming it here forced
// a standing UPDATE(email) grant on vault_app, and with it the ability to point
// any account at any address. The address is immutable to this role by design;
// migration 015 is what makes the database agree.
//
// The WHERE also refuses a tombstoned row. The handler checks Deleted too, and
// that check is the one that produces a 401 rather than a 500 -- but a handler
// check is a decision made from a row read a moment earlier, and this is the
// statement that actually writes. auth.refresh_tokens states the same invariant
// in the same place, in insertRefreshRowSQL, under a comment headed "SECURITY
// INVARIANT (erasure completeness)"; auth.users is the other table the erasure
// scrubs, and it did not.
func (r *UserRepo) Update(ctx context.Context, user *model.User) error {
	tag, err := r.db.Pool.Exec(ctx, `
		UPDATE auth.users SET display_name=$2, avatar_url=$3, locale=$4,
		       mfa_required=$5, updated_at=$6
		WHERE id = $1 AND deleted = FALSE`,
		user.ID, nullStr(user.DisplayName), nullStr(user.AvatarURL),
		user.Locale, user.MFARequired, time.Now(),
	)
	if err != nil {
		return fmt.Errorf("update user: %w", err)
	}
	// No row means the id is gone or the account is erased. Returning nil here
	// would report a write that did not happen, and the caller answers 200 on
	// the strength of it.
	if tag.RowsAffected() == 0 {
		return repository.ErrUserNotUpdatable
	}
	return nil
}

// SetRoles replaces a user's role set, and names roles and nothing else.
//
// Same constraint as SetMustResetPassword above: vault_admin holds column-scoped
// UPDATE on auth.users -- locked_until and failed_login_count from 001,
// must_reset_password from 039, roles from 044 -- because 015 revoked the six
// that 009 had lent it, updated_at among them. PostgreSQL checks the column
// privilege against every target an UPDATE names, so stamping updated_at here
// would fail the whole statement with 42501 under the real role while passing in
// any test that drives the owner pool.
//
// A nil slice is normalized to an empty one, matching Create and CreateImported:
// the column is NOT NULL DEFAULT '{}' (003), and pgx binds a nil []string as
// NULL rather than as an empty array.
func (r *UserRepo) SetRoles(ctx context.Context, id string, roles []string) error {
	if roles == nil {
		roles = []string{}
	}
	_, err := r.db.Pool.Exec(ctx, `UPDATE auth.users SET roles=$2 WHERE id=$1`, id, roles)
	if err != nil {
		return fmt.Errorf("set roles: %w", err)
	}
	return nil
}

// SoftDeleteScrub erases a user's PII in place: it overwrites the email with a
// tombstone, clears every other personal column on the row — display_name,
// avatar_url, password_hash, roles, ban_reason, last_login_at, imported_from,
// legacy_id — and marks the row deleted. The real email survives only in the
// encrypted account-recovery log. The row is kept (not removed) so foreign keys
// stay valid; the account-state gate rejects deleted=true users at login and
// refresh.
//
// The column list is migration 031's, not 015's. 015 scrubbed the six columns
// that were the whole of the personal data on auth.users when it was written;
// migrations 003, 004 and 006 had already added six more, and the password hash
// among them outlived every erasure until 031 widened the function.
//
// The write goes through auth.erase_user_identity() rather than an UPDATE of its
// own. Running it inline needed column-level UPDATE on email, display_name and
// avatar_url, and a column grant is standing: it also authorizes
// `UPDATE auth.users SET email=... WHERE id=<anyone>`, which is an account
// takeover because password reset follows the address. The function is SECURITY
// DEFINER, owned by the migration role, and writes only a tombstone, so the roles
// keep erasure and lose arbitrary identity writes (migration 015); since 046 it
// also writes rec's escrow and audit row with it (erasureArgs). tombstoneEmail
// must be deleted-<id>@<domain>.invalid; the function refuses anything else.
func (r *UserRepo) SoftDeleteScrub(ctx context.Context, id, tombstoneEmail string, rec repository.ErasureRecord) error {
	_, err := r.db.Pool.Exec(ctx, eraseUserIdentitySQL, erasureArgs(id, tombstoneEmail, rec)...)
	if err != nil {
		return fmt.Errorf("soft-delete scrub user: %w", err)
	}
	return nil
}

// UpdatePassword replaces the user's password hash and updates the timestamp.
//
// The WHERE refuses a tombstoned row, for the reason Update gives twelve lines
// above: a handler check is a decision made from a row read a moment earlier,
// and this is the statement that actually writes. Update carried that clause
// and this one did not, which is how a password-reset link minted before an
// erasure could write a fresh Argon2id hash onto a tombstone -- undoing the one
// thing migration 031 calls "the worst item here" and NULLs on purpose.
//
// ErrUserNotUpdatable rather than a silent success, on the same grounds: a
// caller told the write landed will not look for the row it did not touch.
func (r *UserRepo) UpdatePassword(ctx context.Context, id, passwordHash string) error {
	tag, err := r.db.Pool.Exec(ctx,
		`UPDATE auth.users SET password_hash=$2, updated_at=NOW() WHERE id=$1 AND deleted = FALSE`,
		id, passwordHash)
	if err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return repository.ErrUserNotUpdatable
	}
	return nil
}

// IncrementFailedLogin increments the failed login attempt counter by one.
func (r *UserRepo) IncrementFailedLogin(ctx context.Context, id string) error {
	_, err := r.db.Pool.Exec(ctx, `UPDATE auth.users SET failed_login_count = failed_login_count + 1 WHERE id=$1`, id)
	if err != nil {
		return fmt.Errorf("increment failed login: %w", err)
	}
	return nil
}

// ResetFailedLogin resets the failed login counter to zero.
func (r *UserRepo) ResetFailedLogin(ctx context.Context, id string) error {
	_, err := r.db.Pool.Exec(ctx, `UPDATE auth.users SET failed_login_count = 0 WHERE id=$1`, id)
	if err != nil {
		return fmt.Errorf("reset failed login: %w", err)
	}
	return nil
}

// LockUntil locks the user account until the specified time.
func (r *UserRepo) LockUntil(ctx context.Context, id string, until time.Time) error {
	tag, err := r.db.Pool.Exec(ctx, `UPDATE auth.users SET locked_until=$2 WHERE id=$1`, id, until)
	if err != nil {
		return fmt.Errorf("lock user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return repository.ErrUserNotUpdatable
	}
	return nil
}

// Unlock clears the account lock and resets the failed login counter.
func (r *UserRepo) Unlock(ctx context.Context, id string) error {
	tag, err := r.db.Pool.Exec(ctx, `UPDATE auth.users SET locked_until=NULL, failed_login_count=0 WHERE id=$1`, id)
	if err != nil {
		return fmt.Errorf("unlock user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return repository.ErrUserNotUpdatable
	}
	return nil
}

// SetLastLogin stamps the user's last successful login time to now.
func (r *UserRepo) SetLastLogin(ctx context.Context, id string) error {
	_, err := r.db.Pool.Exec(ctx, `UPDATE auth.users SET last_login_at=NOW() WHERE id=$1`, id)
	if err != nil {
		return fmt.Errorf("set last login: %w", err)
	}
	return nil
}

// VerifyEmail marks the user's email as verified.
func (r *UserRepo) VerifyEmail(ctx context.Context, id string) error {
	_, err := r.db.Pool.Exec(ctx, `UPDATE auth.users SET email_verified=TRUE, updated_at=NOW() WHERE id=$1`, id)
	if err != nil {
		return fmt.Errorf("verify email: %w", err)
	}
	return nil
}

// UpdatePasswordRemovingSocialLinks is UpdatePassword and
// SocialAccountRepo.DeleteAllForUser in one transaction, for a completed
// password reset: either the new hash is stored and every federated link is
// gone, or neither happened (R6 V2-3). A failed delete is
// repository.ErrSocialUnlinkFailed; a tombstoned row is ErrUserNotUpdatable,
// and the links are left alone then too.
func (r *UserRepo) UpdatePasswordRemovingSocialLinks(ctx context.Context, id, passwordHash string) error {
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("update password: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after commit

	if _, err := tx.Exec(ctx, `DELETE FROM auth.social_accounts WHERE user_id=$1`, id); err != nil {
		return fmt.Errorf("%w: %w", repository.ErrSocialUnlinkFailed, err)
	}
	tag, err := tx.Exec(ctx,
		`UPDATE auth.users SET password_hash=$2, updated_at=NOW() WHERE id=$1 AND deleted = FALSE`,
		id, passwordHash)
	if err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return repository.ErrUserNotUpdatable
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("update password: commit: %w", err)
	}
	return nil
}

// ReplacePendingPassword is UpdatePassword for a signup nobody has completed.
// The pending test is part of the UPDATE, so it and a concurrent
// VerifyEmailForPassword are serialized by the row lock: whichever commits
// first wins and the other changes nothing. Reading "pending" first and
// writing unconditionally later let a verification click land in between, and
// the account ended up verified with the second registrant's password
// (R5-AUTH-4).
func (r *UserRepo) ReplacePendingPassword(ctx context.Context, id, passwordHash string) (bool, error) {
	tag, err := r.db.Pool.Exec(ctx,
		`UPDATE auth.users SET password_hash=$2, updated_at=NOW()
		  WHERE id=$1 AND deleted = FALSE AND email_verified = FALSE AND last_login_at IS NULL
		    AND banned = FALSE AND disabled = FALSE AND import_pending = FALSE AND must_reset_password = FALSE`,
		id, passwordHash)
	if err != nil {
		return false, fmt.Errorf("replace pending password: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// SupersedePendingRegistration hands a signup nobody has completed to the
// owner of the address, proven by a provider that verified it (V42C-19). In one
// statement, and only while the row is still pending (ReplacePendingPassword's
// predicate): the password becomes the "!oauth" sentinel, the address is marked
// verified, the profile becomes the provider's, and the earlier registrant's
// password history is deleted. Their verification link dies with the password
// (the link is checked against the stored hash). vault_app may not DELETE from
// auth.users (migration 041), so the row is taken over rather than removed;
// a pending row has never signed in, so nothing else hangs off it. It reports
// false when the row was verified, signed in to or otherwise claimed meanwhile.
func (r *UserRepo) SupersedePendingRegistration(ctx context.Context, id, displayName, avatarURL string) (bool, error) {
	var n int
	err := r.db.Pool.QueryRow(ctx,
		`WITH taken AS (
		    UPDATE auth.users
		       SET password_hash = '!oauth', email_verified = TRUE,
		           display_name = $2, avatar_url = $3, locale = '', updated_at = NOW()
		     WHERE id = $1 AND deleted = FALSE AND email_verified = FALSE AND last_login_at IS NULL
		       AND banned = FALSE AND disabled = FALSE AND import_pending = FALSE AND must_reset_password = FALSE
		 RETURNING id
		 ), history AS (
		    DELETE FROM auth.password_history WHERE user_id IN (SELECT id FROM taken)
		 )
		 SELECT count(*) FROM taken`,
		id, displayName, avatarURL).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("supersede pending registration: %w", err)
	}
	return n == 1, nil
}

// VerifyEmailForPassword marks the address verified if the password hash is
// still passwordHash, the one the caller checked the link's digest against.
// See ReplacePendingPassword.
//
// The link's digest is keyed with the server's HMAC secret, which the database
// does not hold, so the digest is checked by the caller and this statement is
// conditional on the exact hash that check read. A NULL hash (an account with
// no password) compares as the empty string, which is what GetByID returns for
// it.
func (r *UserRepo) VerifyEmailForPassword(ctx context.Context, id, passwordHash string) (bool, error) {
	tag, err := r.db.Pool.Exec(ctx,
		`UPDATE auth.users SET email_verified=TRUE, updated_at=NOW()
		  WHERE id=$1 AND COALESCE(password_hash, '') = $2`,
		id, passwordHash)
	if err != nil {
		return false, fmt.Errorf("verify email: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// effectiveSessionsValidAfter is the instant before which no token issued to
// the account is honored: its own stamp or the fleet-wide one (migration 051),
// whichever is later. GREATEST ignores a NULL.
const effectiveSessionsValidAfter = `GREATEST(sessions_valid_after, (SELECT valid_after FROM auth.global_session_epoch WHERE singleton))`

// InvalidateSessions stamps sessions_valid_after, the instant before which no
// access or 2fa_challenge token issued to the account is honored (migration
// 048). Logout, sign-out-everywhere, a password change or reset and the
// operator's lock, ban and forced reset all call it, next to the refresh-token
// revocation each of them already performed: that revocation ends the rows the
// database holds, this ends the signed tokens it never saw.
//
// The statement names sessions_valid_after and nothing else, for the reason
// SetMustResetPassword gives: vault_admin holds a handful of columns on this
// table and PostgreSQL checks the privilege against every target an UPDATE
// names, so stamping updated_at here would fail the operator's ban with 42501.
//
// The value written is not what is stored. 048's trigger replaces it with the
// start of the database clock's next second, so the instant comes from one
// clock whichever plane and whichever replica asked, and no caller of this role
// can move it backwards. What was stored is returned: every token whose iat is
// earlier is now refused, and revocation.EndSessions waits that instant out so
// that a login following the revocation is not issued one of them.
//
// An id that matches nothing is not an error: the account is gone, and there is
// nothing left for a token to be honored against. The zero time is returned.
func (r *UserRepo) InvalidateSessions(ctx context.Context, id string) (time.Time, error) {
	var validAfter time.Time
	err := r.db.Pool.QueryRow(ctx,
		`UPDATE auth.users SET sessions_valid_after = clock_timestamp() WHERE id=$1 RETURNING sessions_valid_after`, id).Scan(&validAfter)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("invalidate sessions: %w", err)
	}
	return validAfter, nil
}

// InvalidateAllSessions is InvalidateSessions for every account at once. Its
// one caller is POST /admin/sessions/revoke-all, the fleet-wide containment
// control, which revoked every refresh token and left every access token
// working for the rest of its lifetime.
//
// It writes one row, auth.global_session_epoch (migration 051), which the
// account lookups fold into sessions_valid_after. It used to stamp every row
// of auth.users in one statement, which at half a million accounts held a lock
// on all of them for longer than the gateway's statement timeout and was then
// canceled (R5-AUTH-5).
func (r *UserRepo) InvalidateAllSessions(ctx context.Context) error {
	tag, err := r.db.Pool.Exec(ctx, `UPDATE auth.global_session_epoch SET valid_after = clock_timestamp() WHERE singleton`)
	if err != nil {
		return fmt.Errorf("invalidate all sessions: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("invalidate all sessions: auth.global_session_epoch has no row (migration 051 not applied?)")
	}
	return nil
}

func (r *UserRepo) scanUser(row pgx.Row) (*model.User, error) {
	var u model.User
	var displayName, avatarURL *string
	err := row.Scan(
		&u.ID, &u.Email, &u.EmailVerified, &u.PasswordHash,
		&displayName, &avatarURL, &u.Locale, &u.MFARequired,
		&u.LockedUntil, &u.FailedLoginCount, &u.CreatedAt, &u.UpdatedAt,
		&u.Roles,
		&u.Disabled, &u.Banned, &u.BanReason, &u.LastLoginAt, &u.Deleted, &u.DeletedAt,
		&u.ImportPending, &u.ImportedFrom, &u.LegacyID,
		&u.MustResetPassword, &u.SessionsValidAfter,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan user: %w", err)
	}
	if displayName != nil {
		u.DisplayName = *displayName
	}
	if avatarURL != nil {
		u.AvatarURL = *avatarURL
	}
	return &u, nil
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// userAgentColumn is the width of every user_agent column in the schema:
// audit.audit_log (001:159), auth.devices (001:84) and auth.admin_sessions
// (001:260) are each VARCHAR(1024).
const userAgentColumn = 1024

// clampUserAgent cuts a User-Agent to what the column can hold.
//
// Nothing did, anywhere. The header arrived verbatim from the request and went
// straight into the statement, so a caller sending more than 1024 characters got
// 22001 -- value too long -- and, on the audit path, that is the end of the row:
// the insert is synchronous by default, every call site discards the error as
// best-effort, and no metric counts it. An unauthenticated caller could delete
// their own audit trail by setting a long header, which is a strange thing to
// have to say about an append-only log.
//
// The loss is forensic rather than detective: audit.Logger runs its observers on
// the entry before the insert, so alerting and the anomaly detector still fire.
// What disappears is the record afterwards -- a credential-stuffing run leaves
// no login_failure rows behind it.
//
// Truncated by runes, not bytes. PostgreSQL counts VARCHAR(n) in characters, so
// a byte slice would both cut in the wrong place and, worse, split a multi-byte
// rune and hand the driver invalid UTF-8 -- turning a value-too-long into an
// encoding error, which is the same lost row with a more confusing reason.
//
// The encoding is repaired first, by pgText, for the reason this function
// exists at all: a User-Agent that is not valid UTF-8, or that carries a NUL,
// is refused by the same three columns and loses the same row. Repair comes
// before the cut because a repaired value can be longer in bytes than the one
// that arrived, never in characters.
func clampUserAgent(ua string) string {
	ua = pgText(ua)
	if len(ua) <= userAgentColumn {
		// Fast path: a byte length within the limit means the rune count is too.
		return ua
	}
	runes := []rune(ua)
	if len(runes) <= userAgentColumn {
		return ua
	}
	return string(runes[:userAgentColumn])
}

// eraseUserIdentitySQL is the one statement that tombstones an account.
const eraseUserIdentitySQL = `SELECT auth.erase_user_identity($1, $2, $3, $4, $5, $6, $7)`

// erasureArgs lays out SoftDeleteScrub's arguments for auth.erase_user_identity.
//
// The function writes rec.Escrow into auth.account_recovery and the
// account_erased audit row in the same transaction as the scrub (migration
// 046). Before that it only scrubbed, so EXECUTE on it destroyed an account
// with no recoverable copy and no audit entry. A nil Escrow goes as three NULLs,
// which the function records as recovered=false; it refuses a partial one.
//
// Kept at the end of the file because migration prose cites lines above it.
func erasureArgs(id, tombstoneEmail string, rec repository.ErasureRecord) []any {
	var escrowID, escrowPseudonym *string
	var escrowPayload []byte
	if rec.Escrow != nil {
		escrowID, escrowPseudonym = &rec.Escrow.ID, &rec.Escrow.Pseudonym
		escrowPayload = rec.Escrow.Payload
	}
	return []any{id, tombstoneEmail, rec.DeletedBy, rec.Reason, escrowID, escrowPseudonym, escrowPayload}
}
