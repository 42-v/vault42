package handler

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/deferwork"
	"github.com/42-v/vault42/internal/email"
	"github.com/42-v/vault42/internal/middleware"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/revocation"
	"github.com/42-v/vault42/internal/service"
)

var (
	errPasswordRecentlyUsed = errors.New("password recently used")
	errPasswordBreached     = errors.New("password found in breach database")
)

// PasswordHandler handles password reset endpoints.
type PasswordHandler struct {
	users       repository.UserRepository
	pwHistory   repository.PasswordHistoryRepository
	tokens      repository.RefreshTokenRepository
	sender      email.Sender
	mailer      *email.Mailer
	auditLog    *audit.Logger
	cache       cache.Cache
	origin      string
	appName     string
	pepper      string
	minLength   int
	hibp        *service.HIBPClient
	hibpEnabled bool
	// authSvc reaches the second-factor state a password reset or change has
	// to touch: the durable second-factor lock and a pending TOTP setup. Nil
	// leaves both alone; see SetAuthService.
	authSvc *service.AuthService
	// social is optional. When wired, completing a password reset disconnects
	// every external identity from the account (see ResetConfirm).
	social repository.SocialAccountRepository
}

// PasswordResetRequestInput represents the reset request payload.
type PasswordResetRequestInput struct {
	// Email is the account to send a reset link to. Required. The response
	// is identical whether the address exists or not, so this field cannot
	// be used as an enumeration oracle.
	Email string `json:"email"`
}

// PasswordResetConfirmInput represents the reset confirmation payload.
type PasswordResetConfirmInput struct {
	// Token is the single-use value from the reset email. Required.
	// Unknown, expired or already-used values all return
	// invalid_or_expired_token.
	Token string `json:"token"`
	// Password is the new password. Required. Shorter than the
	// configured minimum (VAULT_PASSWORD_MIN_LENGTH / h.minLength,
	// default 15 runes) is 400 password_too_short. A match against
	// the last 5 hashes is 400 password_recently_used. A HIBP hit is
	// 400 password_breached. Completing the reset revokes every
	// refresh family for the account.
	Password string `json:"password"` // #nosec G117 -- password field in request DTO, not stored
}

// NewPasswordHandler creates a new password handler.
func NewPasswordHandler(
	users repository.UserRepository,
	pwHistory repository.PasswordHistoryRepository,
	tokens repository.RefreshTokenRepository,
	sender email.Sender,
	auditLog *audit.Logger,
	c cache.Cache,
	origin, appName, pepper string,
	minLength int,
	hibp *service.HIBPClient,
	hibpEnabled bool,
) *PasswordHandler {
	if hibpEnabled && hibp == nil {
		log.Println("WARNING: HIBP breach check enabled but client is nil — breach checks will be skipped")
		hibpEnabled = false
	}
	return &PasswordHandler{
		users:       users,
		pwHistory:   pwHistory,
		tokens:      tokens,
		sender:      sender,
		mailer:      email.NewMailer(nil, sender, nil, email.Branding{AppName: appName}, nil),
		auditLog:    auditLog,
		cache:       c,
		origin:      origin,
		appName:     appName,
		pepper:      pepper,
		minLength:   minLength,
		hibp:        hibp,
		hibpEnabled: hibpEnabled,
	}
}

// SetSocialAccounts wires the federated-identity links, so that a completed
// password reset removes them. A nil repository is ignored.
func (h *PasswordHandler) SetSocialAccounts(s repository.SocialAccountRepository) {
	if s != nil {
		h.social = s
	}
}

// SetMailer upgrades the handler's mailer to enable per-app white-label branding
// and template overrides. Called once at wiring time; a nil mailer is ignored.
func (h *PasswordHandler) SetMailer(m *email.Mailer) {
	if m != nil {
		h.mailer = m
	}
}

// SetAuthService attaches the auth service, so a completed reset can lift the
// second-factor lock and a password change can discard a TOTP setup that was
// never confirmed. Called once at wiring time; a nil service is ignored.
func (h *PasswordHandler) SetAuthService(a *service.AuthService) {
	if a != nil {
		h.authSvc = a
	}
}

// resetLinksSpent is written to the account's reverse key when its password
// changes. It is not the hash of any token, so no outstanding link matches it.
const resetLinksSpent = "spent"

// currentResetToken reports whether tokenHash is the reset link currently
// valid for the account.
//
// SECURITY INVARIANT: one live reset link per account, and none outlives a
// password change. Issuing a link is several cache calls (retire the old hash,
// store the token, store the reverse key), so two requests in flight together
// each stored a token and only the last was tracked. The other stayed
// redeemable for its hour and was out of reach of the invalidation in
// updatePassword: it could reset the password again after the account holder
// had already reset it.
//
// Making the issuing sequence atomic would need a primitive the cache does not
// have. Making redemption depend on the reverse key needs none. Only the token
// that key names is honored, so the last write to it wins whatever the
// interleaving was; and updatePassword overwrites it with resetLinksSpent for
// as long as any link issued before it could still be alive, so every other
// link is dead from that moment whether or not anything tracked it.
//
// A missing reverse key is accepted, as CurrentVerificationToken accepts one.
// Every issuer writes the key after the token with the same lifetime, so it
// outlives the token it names and any token it superseded; absent means no
// write of it was ever made, which is a cache fault at issue time and not a
// state a racing request can produce.
func (h *PasswordHandler) currentResetToken(ctx context.Context, userID, tokenHash string) bool {
	current, err := h.cache.Get(ctx, "pwreset_user:"+userID)
	if errors.Is(err, cache.ErrNotFound) || (err == nil && current == "") {
		return true
	}
	return err == nil && vaultcrypto.SecureCompare(current, tokenHash)
}

// resetTokenUser looks the reset token stored at tokenKey up without consuming
// it and returns the account it was issued for. The token must also be the one
// link the account currently has (currentResetToken): a superseded link that
// lost a race at issue time gets the same false as one that never existed.
func (h *PasswordHandler) resetTokenUser(ctx context.Context, tokenKey, tokenHash string) (string, bool) {
	userID, err := h.cache.Get(ctx, tokenKey)
	if err != nil || userID == "" {
		return "", false
	}
	if !h.currentResetToken(ctx, userID, tokenHash) {
		return "", false
	}
	return userID, true
}

// refusedByAccountState reports whether the password-reset flow must decline to
// act on this account at all.
//
// One definition, because the two halves of the flow have to agree and they did
// not. ResetRequest declined to mail a link to a deleted, banned or disabled
// account; ResetConfirm, which is the half that writes a password, checked only
// that a row came back. Two copies of a predicate are two chances to update one
// of them, and the copy that was missing was the one guarding the write.
//
// A nil user is included so the callers cannot forget it separately.
func refusedByAccountState(u *model.User) bool {
	return u == nil || u.Deleted || u.Banned || u.Disabled
}

// ResetRequest handles POST /auth/password/reset.
func (h *PasswordHandler) ResetRequest(w http.ResponseWriter, r *http.Request) {
	var input PasswordResetRequestInput
	decodeErr := decodeJSON(r, &input)
	if refusedMediaType(w, decodeErr) {
		return
	}
	if decodeErr != nil || input.Email == "" {
		WriteError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	// Capture request context values before the goroutine (request ctx
	// is canceled after response). Audit fields are read synchronously.
	ip := middleware.ClientIP(r)
	ua := r.Header.Get("User-Agent")

	// Always return the same response so the body is not an enumeration signal.
	defer func() {
		WriteJSON(w, http.StatusOK, StatusResponse{
			Status: "If that email exists, a reset link has been sent.",
		})
	}()

	// Spend the same dominant work on every request so response TIMING is not an
	// enumeration signal either: one Argon2 verification (the ~50ms cost that a
	// login would pay, and the only large, reliable timing component here) and one
	// token generation, whether or not the address maps to an eligible account.
	// Only an existing, non-deleted, non-banned, non-disabled account then has the
	// token stored and mailed. A locked-out account is still eligible: resetting
	// the password is a legitimate way out of a failed-login lockout. The residual
	// difference from the store/audit writes on the eligible path is sub-millisecond
	// and dominated by the shared Argon2 cost. ErrArgon2Overloaded is discarded: the
	// deferred 200 is returned regardless, so no path reveals more than another.
	_, _ = vaultcrypto.VerifyPassword("dummy", vaultcrypto.DummyHash, h.pepper)
	token, tokenErr := vaultcrypto.RandomHex(32)

	// Folded, because the column only ever holds a folded address and the query
	// is an exact match.
	//
	// This was the one email lookup that passed its input through raw. Register
	// folds at auth.go:447, Login at :780, the OAuth callback and admin import
	// do the same, so auth.users.email cannot contain a capital -- and
	// "Alice@example.com" from a phone keyboard, or a pasted address with a
	// trailing space, simply missed the row.
	//
	// Nothing said so. The deferred response above answers "if that email
	// exists, a reset link has been sent" either way, which is the right
	// anti-enumeration behavior and is exactly what hid this: no mail was
	// queued, no audit row was written, and the user saw success. The person it
	// happens to is the one locked out by the failed-login counter, for whom
	// this route is the documented way back in.
	//
	// Named addr, not email: this file imports a package called email.
	addr := strings.ToLower(strings.TrimSpace(input.Email))

	user, err := h.users.GetByEmail(r.Context(), addr)
	if err != nil || refusedByAccountState(user) || tokenErr != nil {
		return
	}

	// Store token hash → user ID in cache (1 hour TTL) and reverse mapping for invalidation on password change.
	//
	// The reverse mapping holds one hash, so the link it pointed at is retired
	// before it is overwritten. Without this a second request orphaned the first
	// link: still valid for its hour, and out of reach of the invalidation in
	// updatePassword, so neither a newer reset nor a password change killed a
	// superseded mail. sendResetLink in the service does the same.
	tokenHash := vaultcrypto.SHA256Hex(token)
	if h.cache != nil {
		// At most one link per account per window, taken before anything is retired.
		// The caller is unauthenticated and the per-IP limiter does not bound this,
		// so without it anyone who knows the address could mail the holder at will
		// and kill the link they were in the middle of using. sendResetLink holds
		// the same invariant. Fail closed: an unthrottled send is worse than a link
		// the user asks for again, and the token needs this same cache anyway.
		reserved, err := h.cache.SetIfNotExists(r.Context(), resetWindowKey(user.ID), "1", resetRequestWindow)
		if err != nil || !reserved {
			return
		}
		if oldHash, err := h.cache.GetAndDelete(r.Context(), "pwreset_user:"+user.ID); err == nil && oldHash != "" {
			h.cache.Delete(r.Context(), "reset:"+oldHash) // #nosec G104 -- best-effort invalidation
		}
		h.cache.Set(r.Context(), "reset:"+tokenHash, user.ID, time.Hour)        // #nosec G104 -- cache failure is non-fatal; reset just won't work
		h.cache.Set(r.Context(), "pwreset_user:"+user.ID, tokenHash, time.Hour) // #nosec G104 -- reverse mapping for invalidation
	}

	// Send email asynchronously to prevent timing leaks from SMTP latency.
	// Use Background ctx since the request ctx is canceled after response.
	if h.sender != nil {
		resetURL := h.origin + "/reset-password?token=" + token
		app := email.AppFromContext(r.Context())
		deferwork.Go(func(ctx context.Context) {
			// Email send is best-effort; failure logged inside Send.
			_ = h.mailer.Send(ctx, app, email.TemplatePasswordReset, user.Email, email.TemplateData{
				URL: resetURL,
			})
		})
	}

	// Audit log
	if h.auditLog != nil {
		h.auditLog.Log(r.Context(), audit.PasswordReset, user.ID, "", ip, // #nosec G104 -- audit is best-effort, never blocks auth flow
			ua, "", "", map[string]any{"action": "requested"})
	}
}

// resetRequestWindow is how often one account can be sent a reset link. Short
// enough that a mail lost to a spam filter can be asked for again in the same
// sitting, long enough that a stranger cannot make a mailbox of it.
const resetRequestWindow = 5 * time.Minute

func resetWindowKey(userID string) string { return "pwreset_sent:" + userID }

// readResetConfirm decodes and checks the body of a reset confirmation, and
// answers the refusal itself: 415 for a body not labeled JSON, 400 for one
// that is incomplete or whose password is too short.
func (h *PasswordHandler) readResetConfirm(w http.ResponseWriter, r *http.Request) (PasswordResetConfirmInput, bool) {
	var input PasswordResetConfirmInput
	decodeErr := decodeJSON(r, &input)
	if refusedMediaType(w, decodeErr) {
		return input, false
	}
	if decodeErr != nil || input.Token == "" || input.Password == "" {
		WriteError(w, http.StatusBadRequest, "invalid_request")
		return input, false
	}
	if utf8.RuneCountInString(input.Password) < h.minLength {
		WriteError(w, http.StatusBadRequest, "password_too_short")
		return input, false
	}
	return input, true
}

// ResetConfirm handles POST /auth/password/reset/confirm.
func (h *PasswordHandler) ResetConfirm(w http.ResponseWriter, r *http.Request) {
	input, ok := h.readResetConfirm(w, r)
	if !ok {
		return
	}

	// Look the token up without consuming it. The link is spent only once the
	// new password has passed every check that can refuse it: consuming first
	// meant a password refused as breached or recently used (or a hash refused
	// for capacity) cost the user the link, and the only way on was to request
	// another mail. Single use comes from the GetAndDelete further down.
	tokenHash := vaultcrypto.SHA256Hex(input.Token)
	tokenKey := "reset:" + tokenHash
	userID, ok := h.resetTokenUser(r.Context(), tokenKey, tokenHash)
	if !ok {
		WriteError(w, http.StatusBadRequest, "invalid_or_expired_token")
		return
	}

	// Redeeming a link proved the caller holds the inbox, and the checks below can
	// still refuse with the link already spent. The window must not stand between
	// them and the next one.
	h.cache.Delete(r.Context(), resetWindowKey(userID)) // #nosec G104 -- best-effort; the window expires on its own

	// Fetch user, and refuse the same states ResetRequest refuses.
	//
	// This half had no gate. ResetRequest declines to mail a link to a deleted,
	// banned or disabled account (the predicate above), and this route -- the
	// one that actually writes a password -- accepted any token that resolved.
	// The token lives in the cache for an hour and erasure never deletes it, so
	// the window is real rather than theoretical: request a reset, erase the
	// account, and the mailed link still worked for the rest of the hour.
	//
	// What it wrote is the part that matters. updatePassword stores a fresh
	// Argon2id hash and inserts a password_history row for a user id whose
	// history the erasure cascade had just deleted -- onto a tombstone, after
	// the account_erased audit row was written. Migration 031 NULLs that hash
	// while writing the tombstone and calls it "the worst item here ... still
	// crackable offline and still tells an attacker what to try elsewhere".
	// This route put a live one back.
	//
	// A banned or disabled account fared no better: the same request clears
	// must_reset_password and import_pending and retires every lockout counter
	// for an account the platform has refused.
	//
	// The response is the invalid_or_expired_token the missing-token path
	// gives, deliberately. A distinct code here would make this route an oracle
	// for which addresses have been erased or banned.
	user, err := h.users.GetByID(r.Context(), userID)
	if err != nil || refusedByAccountState(user) {
		WriteError(w, http.StatusBadRequest, "invalid_or_expired_token")
		return
	}

	// Every check that can refuse the new password runs first, and the hash is
	// computed, before anything is changed (R6 V2-3): an ordinary 400 or 503
	// must leave the password and every federated link as they were.
	hash, err := h.checkAndHashPassword(r.Context(), user.ID, user.PasswordHash, input.Password)
	if err != nil {
		writeSetPasswordError(w, err)
		return
	}

	// Now spend the link. GetAndDelete is atomic, so of two confirms racing on
	// one token exactly one gets the user id back; the other gets nothing and is
	// refused here, after its checks and hash but before any write. A token
	// retired in between (a newer reset request, a password change) is gone and
	// refused the same way. The id must also be the one the lookup saw, so the
	// account the password was checked against is the account written to.
	consumed, err := h.cache.GetAndDelete(r.Context(), tokenKey)
	if err != nil || consumed == "" || consumed != userID {
		WriteError(w, http.StatusBadRequest, "invalid_or_expired_token")
		return
	}

	// Disconnect every external sign-in method, with the password write.
	//
	// A reset is what the owner of an account does when they believe somebody
	// else can get into it, and it used to leave one way in untouched: a row in
	// auth.social_accounts is a standing passwordless login, matched on
	// (provider, subject) alone, and neither the new password nor the refresh
	// revocation updatePassword just performed reaches it. Whoever had attached
	// a provider identity to the account kept signing in as its owner through
	// every reset the owner performed.
	//
	// All of them, not the suspicious ones: nothing here can tell which link the
	// owner still trusts, and reconnecting one is a sign-in followed by a
	// confirmation mail. Fail closed like the claim steps below, for the same
	// reason: answering "reset complete" while the link stands tells the owner
	// they are safe when they are not.
	//
	// The links and the password change together (R5-PLAT-8, R6 V2-3). Written
	// after the password, a failed delete answered 500 with the new password
	// already set; written before it, a refusal left the account with its old
	// password and no links. The PostgreSQL user repository does both in one
	// transaction. Any other repository (tests, a wrapper) deletes the links
	// immediately before the single password UPDATE, once every refusal above
	// has passed, so only a database error on that UPDATE can separate them.
	// The token is spent either way: it was consumed above, as for any refusal.
	unlinkErr, err := h.storeResetPassword(r, user.ID, hash)
	if unlinkErr != nil {
		log.Printf("CRITICAL: failed to remove federated links during password reset for user %s: %v", user.ID, unlinkErr)
		WriteError(w, http.StatusInternalServerError, "social_unlink_failed")
		return
	}
	if err != nil {
		writeSetPasswordError(w, err)
		return
	}

	h.verifyAddressByReset(r, user)

	// Lift a lock on the account's second factors (service/mfa_lockout.go).
	// The reset is the account holder's way out of it, within the limit that
	// function documents; past the limit the lock stays for an operator, and
	// the reset itself has still succeeded.
	if h.authSvc != nil {
		h.authSvc.LiftSecondFactorLockAfterReset(r.Context(), user.ID)
	}

	// Clear every lockout standing against this account, so the reset is a way
	// out rather than a step that appears to do nothing.
	//
	// Three pieces of state, not one, and this used to reach one of them. The
	// account-wide cache counter, the durable failed_login_count, and the
	// per-(account, source address) counters — one key per address, with nothing
	// to enumerate them, so ClearAccountLockout retires them by generation rather
	// than by deletion. Clearing only the first two left the user refused from the
	// machine they were locked out on, behind the error a wrong password gets, so
	// the reasonable conclusion was that the reset had failed and the reasonable
	// next step was to reset again, which cleared nothing.
	//
	// It must reach every address, not the one this request came from: the reset
	// link is usually opened on a different device from the one that got locked
	// out.
	if h.cache != nil {
		if err := service.ClearAccountLockout(r.Context(), h.cache, user.ID); err != nil {
			log.Printf("password: failed to clear the lockout for user %s after password reset: %v", user.ID, err)
		}
	}
	if err := h.users.ResetFailedLogin(r.Context(), user.ID); err != nil {
		log.Printf("password: failed to reset the stored failed-login count for user %s after password reset: %v", user.ID, err)
	}

	// Claim an imported account: setting a password via the magic link clears
	// import_pending so future logins verify the new Argon2 password normally.
	// Idempotent no-op for native accounts.
	if user.ImportPending {
		if err := h.users.ClearImportPending(r.Context(), user.ID); err != nil {
			// Fail closed: don't report success while the account is still
			// import_pending (the next login would re-trigger the magic-link flow
			// despite the password now being set). import_pending stays true, so
			// re-logging-in re-issues a fresh claim link — recoverable.
			log.Printf("password: failed to clear import_pending for user %s: %v", user.ID, err)
			WriteError(w, http.StatusInternalServerError, "import_claim_failed")
			return
		}
	}

	// Lift a forced password reset (migration 039): setting a new password through
	// the reset link is the event the flag was waiting for, and it is the only way
	// out of the state. Idempotent no-op for an account that never carried it --
	// the column is a privileged write, so an unconditional UPDATE would put every
	// ordinary reset through the guard for nothing.
	//
	// Fail closed, exactly as the import claim above does and for the same reason:
	// reporting success while the flag stands tells the user they are finished
	// when the next login will refuse them, mail them another link, and say
	// nothing about why. The flag stays set, so the next login re-issues a link
	// and the account is recoverable.
	if user.MustResetPassword {
		if err := h.users.ClearMustResetPassword(r.Context(), user.ID); err != nil {
			log.Printf("password: failed to clear must_reset_password for user %s: %v", user.ID, err)
			WriteError(w, http.StatusInternalServerError, "forced_reset_clear_failed")
			return
		}
		// Its own audit row rather than a field on the one below. That row
		// describes the reset; this one describes the account-state change the
		// reset caused, which is what an operator reading the lifecycle of the
		// flag is looking for -- set at import, lifted here.
		if h.auditLog != nil {
			h.auditLog.Log(r.Context(), audit.PasswordReset, user.ID, "", middleware.ClientIP(r), // #nosec G104 -- audit is best-effort, never blocks auth flow
				r.Header.Get("User-Agent"), "", "", map[string]interface{}{
					"action": "forced_reset_completed",
					"reason": "password_reset_confirmed",
				})
		}
	}

	// Audit log
	if h.auditLog != nil {
		action := "confirmed"
		if user.ImportPending {
			action = "import_claimed"
		}
		h.auditLog.Log(r.Context(), audit.PasswordReset, user.ID, "", middleware.ClientIP(r), // #nosec G104 -- audit is best-effort, never blocks auth flow
			r.Header.Get("User-Agent"), "", "", map[string]interface{}{"action": action})
	}

	WriteJSON(w, http.StatusOK, StatusResponse{Status: "password_reset_complete"})
}

// ChangePassword handles POST /user/password (change password when logged in).
func (h *PasswordHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var input struct {
		// CurrentPassword is the password currently stored on the
		// account. Required. A mismatch is 401 invalid_current_password.
		CurrentPassword string `json:"current_password"`
		// NewPassword is the replacement. Required. Shorter than the
		// configured minimum (default 15 runes) is 400
		// password_too_short. A match against the last 5 hashes is 400
		// password_recently_used. A HIBP hit is 400 password_breached.
		// Success revokes every refresh family for the account.
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, &input); err != nil {
		if refusedMediaType(w, err) {
			return
		}
		WriteError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	if utf8.RuneCountInString(input.NewPassword) < h.minLength {
		WriteError(w, http.StatusBadRequest, "password_too_short")
		return
	}

	user, err := h.users.GetByID(r.Context(), claims.Subject)
	if err != nil || user == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Verify current password
	valid, verifyErr := vaultcrypto.VerifyPassword(input.CurrentPassword, user.PasswordHash, h.pepper)
	if errors.Is(verifyErr, vaultcrypto.ErrArgon2Overloaded) {
		WriteError(w, http.StatusServiceUnavailable, "server_busy")
		return
	}
	if !valid {
		WriteError(w, http.StatusUnauthorized, "invalid_current_password")
		return
	}

	if err := h.updatePassword(r.Context(), user.ID, user.PasswordHash, input.NewPassword); err != nil {
		writeSetPasswordError(w, err)
		return
	}

	// Audit log
	if h.auditLog != nil {
		h.auditLog.Log(r.Context(), audit.PasswordChange, user.ID, "", middleware.ClientIP(r), // #nosec G104 -- audit is best-effort, never blocks auth flow
			r.Header.Get("User-Agent"), "", "", nil)
	}

	WriteJSON(w, http.StatusOK, StatusResponse{Status: "password_changed"})
}

// writeSetPasswordError answers a refusal from checkAndHashPassword or
// storePasswordHash with the same codes on every route that sets a password.
func writeSetPasswordError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errPasswordBreached):
		WriteError(w, http.StatusBadRequest, "password_breached")
	case errors.Is(err, errPasswordRecentlyUsed):
		WriteError(w, http.StatusBadRequest, "password_recently_used")
	case errors.Is(err, vaultcrypto.ErrArgon2Overloaded):
		WriteError(w, http.StatusServiceUnavailable, "server_busy")
	default:
		WriteError(w, http.StatusInternalServerError, "internal_error")
	}
}

// passwordAndLinksWriter is a user repository that can replace the password
// hash and delete every federated link in one transaction. The PostgreSQL
// repository is one; ResetConfirm uses it when the links are wired.
type passwordAndLinksWriter interface {
	UpdatePasswordRemovingSocialLinks(ctx context.Context, id, passwordHash string) error
}

// storeResetPassword writes the hash a password reset chose and, when the
// federated links are wired, removes every one of them with it (ResetConfirm
// says why), then does what follows a stored hash (finishPasswordChange).
// unlinkErr is set when the links could not be removed, and the caller answers
// social_unlink_failed; nothing after the write has run then. err is the
// password write's or finishPasswordChange's own result. The social_unlink
// audit entry is written only when the links and the password both were.
func (h *PasswordHandler) storeResetPassword(r *http.Request, userID, hash string) (unlinkErr, err error) {
	if h.social != nil {
		if tx, ok := h.users.(passwordAndLinksWriter); ok {
			err = tx.UpdatePasswordRemovingSocialLinks(r.Context(), userID, hash)
			if errors.Is(err, repository.ErrSocialUnlinkFailed) {
				unlinkErr = err
			}
		} else if unlinkErr = h.social.DeleteAllForUser(r.Context(), userID); unlinkErr == nil {
			err = h.users.UpdatePassword(r.Context(), userID, hash)
		}
		if unlinkErr != nil {
			return unlinkErr, err
		}
		if err == nil && h.auditLog != nil {
			h.auditLog.Log(r.Context(), "social_unlink", userID, "", middleware.ClientIP(r), // #nosec G104 -- audit is best-effort
				r.Header.Get("User-Agent"), "", "", map[string]interface{}{"reason": "password_reset", "all": true})
		}
	} else {
		err = h.users.UpdatePassword(r.Context(), userID, hash)
	}
	if err == nil {
		err = h.finishPasswordChange(r.Context(), userID, hash)
	}
	return nil, err
}

// verifyAddressByReset marks the address of an account that has just completed
// a password reset verified, and retires its pending verification link. It
// does nothing for an address already verified.
//
// A completed reset verifies the address. The link was mailed to it and the
// caller has just presented the token from that mail, which is the proof a
// verification link is, and it arrived with a password this caller chose.
//
// Without this an unverified account was a trap. Reset mailed it a link and
// accepted the new password, and login then refused that password with the
// error a wrong one gets, because the address was still unverified and no
// route would ever mail another verification link. Anyone could put an
// address in that state with one POST /auth/register.
//
// The pending verification link is retired with it: it belongs to a
// registration this reset has just overwritten.
func (h *PasswordHandler) verifyAddressByReset(r *http.Request, user *model.User) {
	if !user.EmailVerified {
		if err := h.users.VerifyEmail(r.Context(), user.ID); err != nil {
			log.Printf("password: failed to mark the address verified for user %s after password reset: %v", user.ID, err)
		} else if h.auditLog != nil {
			h.auditLog.Log(r.Context(), audit.Registration, user.ID, "", middleware.ClientIP(r), // #nosec G104 -- audit is best-effort, never blocks auth flow
				r.Header.Get("User-Agent"), "", "",
				map[string]interface{}{"action": "email_verified", "via": "password_reset"})
		}
		service.RetireVerificationToken(r.Context(), h.cache, user.ID)
	}
}

// updatePassword checks, hashes and stores a new password in one step. The
// reset confirm calls the parts itself, because it must spend its token between
// the hash and the store and write the federated links with the password.
//
// currentHash is the hash being replaced, as the caller read it.
func (h *PasswordHandler) updatePassword(ctx context.Context, userID, currentHash, newPassword string) error {
	hash, err := h.checkAndHashPassword(ctx, userID, currentHash, newPassword)
	if err != nil {
		return err
	}
	return h.storePasswordHash(ctx, userID, hash)
}

// checkAndHashPassword runs every check that can refuse newPassword
// (checkNewPassword) and hashes it. It changes nothing, so a refusal here
// leaves the account as it was.
func (h *PasswordHandler) checkAndHashPassword(ctx context.Context, userID, currentHash, newPassword string) (string, error) {
	if err := h.checkNewPassword(ctx, userID, currentHash, newPassword); err != nil {
		return "", err
	}
	return vaultcrypto.HashPassword(newPassword, h.pepper)
}

// checkNewPassword runs the refusals that depend on the chosen password: the
// HIBP breach check, the password in use and the last five hashes. It writes
// nothing.
func (h *PasswordHandler) checkNewPassword(ctx context.Context, userID, currentHash, newPassword string) error {
	if h.hibpEnabled && h.hibp.IsBreached(newPassword) {
		return errPasswordBreached
	}

	// The password in use is the first one a reuse rule has to refuse, and the
	// history could not be relied on to contain it. The history insert is
	// best-effort at every writer, and a seeded, imported or admin-created
	// account has no row at all, so such an account could "change" its password
	// to the same password and be told it had changed. A sentinel or foreign
	// hash does not parse and matches nothing. A capacity rejection refuses, as
	// it does for the history below.
	if currentHash != "" {
		match, err := vaultcrypto.VerifyPassword(newPassword, currentHash, h.pepper)
		if errors.Is(err, vaultcrypto.ErrArgon2Overloaded) {
			return err
		}
		if match {
			return errPasswordRecentlyUsed
		}
	}

	if h.pwHistory != nil {
		// A failed read used to be discarded, which made it an empty history and
		// passed every password. A check that could not run refuses, as 500.
		history, err := h.pwHistory.GetRecentByUser(ctx, userID, 5)
		if err != nil {
			return fmt.Errorf("read password history: %w", err)
		}
		for _, entry := range history {
			// A capacity rejection arrives as (false, ErrArgon2Overloaded). Reading
			// only the bool turned every comparison into "no match" under load, so a
			// recently used password passed whenever a slot freed up before the hash
			// that follows. Any other error (an unparseable stored hash) is still no
			// match.
			match, err := vaultcrypto.VerifyPassword(newPassword, entry.PasswordHash, h.pepper)
			if errors.Is(err, vaultcrypto.ErrArgon2Overloaded) {
				return err
			}
			if match {
				return errPasswordRecentlyUsed
			}
		}
	}
	return nil
}

// storePasswordHash stores an already computed hash and then does what
// follows it (finishPasswordChange).
func (h *PasswordHandler) storePasswordHash(ctx context.Context, userID, hash string) error {
	if err := h.users.UpdatePassword(ctx, userID, hash); err != nil {
		return err
	}
	return h.finishPasswordChange(ctx, userID, hash)
}

// finishPasswordChange does what follows a stored password hash: the history
// row, the refresh and access revocation, and the cache and TOTP cleanup.
func (h *PasswordHandler) finishPasswordChange(ctx context.Context, userID, hash string) error {
	if histID, err := vaultcrypto.RandomUUID(); err == nil {
		h.pwHistory.Create(ctx, &model.PasswordHistory{ // #nosec G104 -- password history is best-effort; failure doesn't compromise security
			ID: histID, UserID: userID, PasswordHash: hash, CreatedAt: time.Now(),
		})
	}

	if h.tokens != nil {
		if err := h.tokens.RevokeAllForUser(ctx, userID); err != nil {
			log.Printf("CRITICAL: failed to revoke sessions after password change for user %s: %v", userID, err)
			return fmt.Errorf("revoke sessions: %w", err)
		}
	}

	// The refresh families are gone; the tokens signed before this moment are
	// not rows and need saying separately. Without it an access token kept
	// working for the rest of its lifetime under a password that no longer
	// exists, and a 2fa_challenge minted with the OLD password still completed
	// into a new session after the change that was meant to shut its holder out.
	if err := revocation.EndSessions(ctx, h.users, h.cache, userID); err != nil {
		log.Printf("CRITICAL: failed to end sessions after password change for user %s: %v", userID, err)
		return fmt.Errorf("end sessions: %w", err)
	}

	// Invalidate any pending password reset token for this user
	if h.cache != nil {
		if tokenHash, err := h.cache.GetAndDelete(ctx, "pwreset_user:"+userID); err == nil && tokenHash != "" {
			h.cache.Delete(ctx, "reset:"+tokenHash) // #nosec G104 -- best-effort invalidation
		}
		// That retires the one link the reverse key named. A link that lost a
		// race at issue time was never named by it, so the key is left saying
		// that every link issued so far is spent, for the lifetime of the
		// longest-lived of them. See currentResetToken.
		h.cache.Set(ctx, "pwreset_user:"+userID, resetLinksSpent, time.Hour) // #nosec G104 -- best-effort invalidation
		// A-8: drop the confirm-state cache so any pending elevated window
		// dies with the password change. Per-user key (post-A-8 layout) lets
		// us do this with a single Delete.
		h.cache.Delete(ctx, "confirm:"+userID) // #nosec G104 -- best-effort invalidation
	}

	// A TOTP setup that was started and never confirmed goes with the old
	// password: whoever started it did so under a credential that has just
	// been replaced.
	if h.authSvc != nil {
		h.authSvc.DiscardPendingTOTP(ctx, userID)
	}

	return nil
}
