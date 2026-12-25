package adminapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/42-v/vault42/internal/audit"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/firstboot"
	"github.com/42-v/vault42/internal/httputil"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/rbac"
	"github.com/42-v/vault42/internal/repository"
)

// AuthHandler handles admin authentication (login, logout, TOTP setup).
type AuthHandler struct {
	admins     repository.AdminUserRepository
	sessions   repository.AdminSessionRepository
	auditLog   *audit.Logger
	masterKey  []byte
	pepper     string
	sessionTTL time.Duration
	maxFailed  int
	lockoutDur time.Duration
}

// NewAuthHandler creates a new admin authentication handler.
// pepper is the optional HMAC-pepper applied to admin passwords; it must match
// the user-side service's pepper so hash formats stay compatible. Empty = no pepper.
func NewAuthHandler(
	admins repository.AdminUserRepository,
	sessions repository.AdminSessionRepository,
	auditLog *audit.Logger,
	masterKey []byte,
	pepper string,
	sessionTTL time.Duration,
	maxFailed int,
	lockoutDur time.Duration,
) *AuthHandler {
	return &AuthHandler{
		admins:     admins,
		sessions:   sessions,
		auditLog:   auditLog,
		masterKey:  masterKey,
		pepper:     pepper,
		sessionTTL: sessionTTL,
		maxFailed:  maxFailed,
		lockoutDur: lockoutDur,
	}
}

// loginRequest is the request body for POST /admin/auth/login.
type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code,omitempty"`
}

// loginResponse is the response body for a successful login.
type loginResponse struct {
	Token       string    `json:"token"`
	ExpiresAt   string    `json:"expires_at"`
	Admin       adminInfo `json:"admin"`
	Requires2FA bool      `json:"requires_2fa,omitempty"`
}

type adminInfo struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	TOTP     bool   `json:"totp_configured"`
}

// Login handles POST /admin/auth/login.
// Authenticates with username + password + optional TOTP code.
// Anti-enumeration: always runs Argon2id even for non-existent users.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	if req.Username == "" || req.Password == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_credentials")
		return
	}

	ctx := r.Context()
	clientIP := r.RemoteAddr

	admin, err := h.admins.GetByUsername(ctx, req.Username)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	// Anti-enumeration: run dummy hash for non-existent users
	if admin == nil {
		_, _ = vaultcrypto.VerifyPassword(req.Password, vaultcrypto.DummyHash, h.pepper)
		_ = h.auditLog.Log(ctx, audit.AdminLoginFailure, "", "", clientIP, r.UserAgent(), "", "", map[string]interface{}{
			"reason":   "user_not_found",
			"username": auditClamp(req.Username),
		})
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}

	// Check account lockout. The dummy hash runs here as well: refused before
	// Argon2, a locked account answered in microseconds where an unknown
	// username takes a full hash, and five wrong passwords put any existing
	// username in that state, so the gap told a caller which usernames exist.
	if admin.LockedUntil != nil && time.Now().Before(*admin.LockedUntil) {
		_, _ = vaultcrypto.VerifyPassword(req.Password, vaultcrypto.DummyHash, h.pepper)
		_ = h.auditLog.Log(ctx, audit.AdminLoginFailure, admin.ID, "", clientIP, r.UserAgent(), "", "", map[string]interface{}{
			"reason": "account_locked",
		})
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}

	// Reserve the attempt before Argon2 runs (V42C-20). The lockout check above
	// reads a row fetched before the hash, so a burst of parallel logins all
	// passed it and each got a full password check: up to twice the budget
	// before any of them had written a failure. The counter is now charged
	// first, in one UPDATE ... RETURNING, and an attempt whose reservation is
	// past the budget is refused without checking anything. A right credential
	// is refunded below; a wrong one keeps its charge.
	reserved, ok := h.reserveLoginAttempt(ctx, w, admin, req.Password, clientIP, r.UserAgent())
	if !ok {
		return
	}

	// Verify password.
	//
	// Argon2 backpressure is not a wrong password. Folding it into the failure
	// branch counted a server-side rejection against the admin's lockout budget
	// and wrote an audit record saying "wrong_password" about a password the
	// server never checked, so a busy process could lock out an operator and then
	// misattribute why. Every user-plane call site already separates the two
	// (internal/handler/auth.go and account.go); the admin plane did not.
	valid, err := vaultcrypto.VerifyPassword(req.Password, admin.PasswordHash, h.pepper)
	if errors.Is(err, vaultcrypto.ErrArgon2Overloaded) {
		h.refundAttempt(ctx, admin)
		httputil.WriteError(w, http.StatusServiceUnavailable, "server_busy")
		return
	}
	if err != nil || !valid {
		h.handleFailedLogin(ctx, admin, reserved, clientIP, r.UserAgent())
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}

	// Verify TOTP if configured — always require code, never reveal password-correctness
	if !h.loginSecondFactorHolds(ctx, w, admin, req.TOTPCode, reserved, clientIP, r.UserAgent()) {
		return
	}

	// Both factors held: the reservation is given back. UpdateLastLogin below
	// clears the counter as well, once the session exists.
	h.refundAttempt(ctx, admin)

	// Create session
	tokenBytes, err := vaultcrypto.RandomBytes(64)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	token := hex.EncodeToString(tokenBytes)
	tokenHash := hashSessionToken(token)

	sessionID, err := vaultcrypto.RandomUUID()
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	now := time.Now()
	expiresAt := now.Add(h.sessionTTL)

	session := &model.AdminSession{
		ID:        sessionID,
		AdminID:   admin.ID,
		TokenHash: tokenHash,
		IP:        clientIP,
		UserAgent: r.UserAgent(),
		CreatedAt: now,
		ExpiresAt: expiresAt,
		Revoked:   false,
	}

	if err := h.sessions.Create(ctx, session); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	// R5-PLAT-6. The second-factor branch above was skipped on a row read
	// before Argon2. If the owner's TOTP enrolment committed in between, its
	// sweep of earlier sessions may already have listed them, and this one,
	// inserted after the listing, would survive with full authority because
	// SessionAuth reads totp_verified off the account. Re-read now that the
	// session exists: either this read sees the enrolment and the session is
	// withdrawn, or the enrolment had not committed yet, so its sweep lists
	// sessions after this insert and revokes it.
	if !h.loginSessionStands(ctx, w, admin, session.ID) {
		return
	}

	// Update last login
	_ = h.admins.UpdateLastLogin(ctx, admin.ID)

	// Fail closed. The session exists but its token has not left the process,
	// and a login the trail cannot hold is not handed one: the session is
	// revoked and the caller is told to retry. Required makes the write
	// synchronous in either logger mode.
	if err := h.auditLog.Log(audit.Required(ctx), audit.AdminLogin, admin.ID, "", clientIP, r.UserAgent(), "", "", map[string]interface{}{
		"username": admin.Username,
		"role":     admin.Role,
	}); err != nil {
		if revokeErr := h.sessions.Revoke(context.WithoutCancel(ctx), session.ID); revokeErr != nil {
			log.Printf("admin-gateway: could not revoke the session of an unaudited login: %v", revokeErr)
		}
		httputil.WriteError(w, http.StatusServiceUnavailable, "audit_unavailable")
		return
	}

	httputil.WriteJSON(w, http.StatusOK, loginResponse{
		Token:     token,
		ExpiresAt: expiresAt.Format(time.RFC3339),
		Admin: adminInfo{
			ID:       admin.ID,
			Username: admin.Username,
			Role:     admin.Role,
			TOTP:     admin.TOTPVerified,
		},
		Requires2FA: !admin.TOTPVerified,
	})
}

// Logout handles POST /admin/auth/logout.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	session := GetSession(r.Context())
	if session == nil {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if err := h.sessions.Revoke(r.Context(), session.ID); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	admin := GetAdmin(r.Context())
	adminID := ""
	if admin != nil {
		adminID = admin.ID
	}
	_ = h.auditLog.Log(r.Context(), audit.AdminLogout, adminID, "", r.RemoteAddr, r.UserAgent(), "", "", nil)

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

// Status handles GET /admin/status.
func (h *AuthHandler) Status(w http.ResponseWriter, r *http.Request) {
	admin := GetAdmin(r.Context())
	if admin == nil {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"admin": adminInfo{
			ID:       admin.ID,
			Username: admin.Username,
			Role:     admin.Role,
			TOTP:     admin.TOTPVerified,
		},
		"requires_2fa": !admin.TOTPVerified,
	})
}

// TOTPSetup handles POST /admin/admins/me/totp/setup.
func (h *AuthHandler) TOTPSetup(w http.ResponseWriter, r *http.Request) {
	admin := GetAdmin(r.Context())
	if admin == nil {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if admin.TOTPVerified {
		httputil.WriteError(w, http.StatusConflict, "totp_already_configured")
		return
	}

	secret, err := vaultcrypto.GenerateTOTPSecret()
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	// Encrypt and store, AAD-bound to admin.ID (A-4)
	encSecret, err := encryptTOTPSecret(secret, h.masterKey, admin.ID)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	// Only while the account is still unenrolled, decided by the statement: the
	// check above read the row SessionAuth loaded, and an enrolment that
	// committed since then must not be undone (see SetPendingTOTPSecret).
	if err := h.admins.SetPendingTOTPSecret(r.Context(), admin.ID, encSecret); err != nil {
		if errors.Is(err, repository.ErrTOTPAlreadyVerified) {
			httputil.WriteError(w, http.StatusConflict, "totp_already_configured")
			return
		}
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	admin.TOTPSecretEnc = encSecret

	// Build otpauth URI
	// The label is escaped: a username created before names were validated
	// (V42C-20) may still carry characters that would rewrite the URI.
	otpauthURI := fmt.Sprintf("otpauth://totp/Vault%%20Admin:%s?secret=%s&issuer=Vault%%20Admin&algorithm=SHA1&digits=6&period=30",
		url.PathEscape(admin.Username), secret)

	httputil.WriteJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_uri": otpauthURI,
	})
}

// TOTPVerify handles POST /admin/admins/me/totp/verify.
func (h *AuthHandler) TOTPVerify(w http.ResponseWriter, r *http.Request) {
	admin := GetAdmin(r.Context())
	if admin == nil {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if admin.TOTPVerified {
		httputil.WriteError(w, http.StatusConflict, "totp_already_verified")
		return
	}

	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Code == "" {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	if admin.TOTPSecretEnc == "" {
		httputil.WriteError(w, http.StatusBadRequest, "totp_not_setup")
		return
	}

	secret, err := decryptTOTPSecret(admin.TOTPSecretEnc, h.masterKey, admin.ID)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	counter, err := vaultcrypto.ValidateTOTPCode(secret, req.Code, time.Now())
	if err != nil || counter < 0 {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_code")
		return
	}

	// TOTP replay prevention: reject codes that have already been used
	if counter <= admin.LastTOTPCounter {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_code")
		return
	}
	if err := h.admins.UpdateLastTOTPCounter(r.Context(), admin.ID, counter); err != nil {
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_code")
		return
	}

	// Only for the secret this code was checked against, and only while the
	// account is still unenrolled, decided by the statement for the reason
	// TOTPSetup gives: this row was read before the body, and the caller
	// chooses when the body arrives.
	if err := h.admins.EnrollTOTP(r.Context(), admin.ID, admin.TOTPSecretEnc); err != nil {
		if errors.Is(err, repository.ErrTOTPAlreadyVerified) {
			httputil.WriteError(w, http.StatusConflict, "totp_already_verified")
			return
		}
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	admin.TOTPVerified = true

	// Every other session of this account predates the second factor: it was
	// opened with the password alone. SessionAuth reads totp_verified off the
	// account, not off the session, so the update above would have promoted
	// each of them from "may reach TOTP setup only" to full authority. Somebody
	// who learned the password before enrolment and logged in once was holding
	// exactly such a session, and the owner's own enrolment armed it. Only the
	// session that just proved possession of the authenticator survives.
	//
	// A failure here refuses nothing that has not already happened, so it is
	// reported rather than swallowed: the enrolment stands, and the operator
	// has to know the sweep did not.
	if err := h.revokeOtherSessions(r.Context(), admin.ID, GetSession(r.Context())); err != nil {
		log.Printf("admin-gateway: TOTP enrolled for %s but its earlier sessions could not be revoked: %v", admin.Username, err)
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	// admin_2fa_setup, not 2fa_setup with "admin": true. The class carries what
	// the flag used to, and it carries it in the one field a query can select on
	// without reading the row; audit.AdminTwoFASetup says why that matters.
	_ = h.auditLog.Log(r.Context(), audit.AdminTwoFASetup, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"method": "totp",
	})

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "totp_verified"})
}

// firstAdminMarkerKey records, in auth.admin_config, that this deployment has
// been through bootstrap. It is the durable half of the once-only guard: an
// empty auth.admin_users is not evidence of a first boot, because the table can
// return to empty, and this row cannot.
const firstAdminMarkerKey = "first_admin_bootstrapped_at"

// EnsureFirstAdmin creates a super_admin account on first boot if no admins exist.
// The password is generated randomly and handed to the operator through
// firstboot.Deliver, which is never the process log.
// pepper is applied to the password hash (must match the value the gateway
// runtime uses; empty for no pepper).
//
// Delivery happens before the row is written, and a failed delivery abandons the
// bootstrap. The other order is unrecoverable: auth.admin_users is non-empty from
// the moment Create succeeds, so no later boot mints another, and the deployment
// owns a super_admin whose password nobody holds and which no admin plane can
// reset.
//
// Bootstrap happens once per deployment, not once per empty table (F-16). The
// old gate was admins.Count(ctx) == 0, and auth.admin_users can return to empty:
// AdminUserRepo.Revoke is a hard DELETE rather than a disable, and RevokeAdmin
// refuses only self-revocation, so two concurrent super_admin sessions revoking
// each other empty it — as does anything reaching the database as vault_admin.
// The next restart then minted a second bootstrap super_admin, with migration
// 016's created_by-NULL carve-out reopening alongside it, which is precisely the
// window migration 023 argues can never reopen.
//
// marker is auth.admin_config, which vault_admin may write and which survives the
// admin table being emptied. The residual risk is honest and smaller than what it
// replaces: reopening the window now requires both emptying auth.admin_users and
// blanking this row, and vault_app can do neither on its own. Closing it outright
// wants an INSERT ... WHERE NOT EXISTS in the repository and a refusal to revoke
// the last super_admin in the handler.
func EnsureFirstAdmin(
	ctx context.Context,
	admins repository.AdminUserRepository,
	marker repository.AdminConfigRepository,
	pepper string,
) error {
	bootstrapped, err := marker.Get(ctx, firstAdminMarkerKey)
	if err != nil {
		// Fails closed: unable to tell a genuine first boot from a re-entry,
		// minting a super_admin is a guess, and it is the guess this guard exists
		// to prevent.
		return fmt.Errorf("read first-admin marker: %w", err)
	}
	if bootstrapped != "" {
		if count, cerr := admins.Count(ctx); cerr == nil && count > 0 {
			return nil
		}
		return fmt.Errorf("refusing to create a bootstrap super_admin: this deployment was already bootstrapped at %s "+
			"and auth.admin_users is now empty; restore an admin rather than minting a second first admin", bootstrapped)
	}

	count, err := admins.Count(ctx)
	if err != nil {
		return fmt.Errorf("count admins: %w", err)
	}
	if count > 0 {
		// An upgrade into this code: admins exist, the marker does not. Record it
		// now, so the window closes for deployments that predate the guard rather
		// than staying one revocation away from re-entry.
		if err := marker.Set(ctx, firstAdminMarkerKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return fmt.Errorf("record first-admin marker: %w", err)
		}
		return nil
	}

	id, err := vaultcrypto.RandomUUID()
	if err != nil {
		return fmt.Errorf("generate UUID: %w", err)
	}

	passwordBytes, err := vaultcrypto.RandomBytes(32)
	if err != nil {
		return fmt.Errorf("generate password: %w", err)
	}
	password := hex.EncodeToString(passwordBytes)

	hash, err := vaultcrypto.HashPassword(password, pepper)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	now := time.Now()
	admin := &model.AdminUser{
		ID:           id,
		Username:     "admin",
		PasswordHash: hash,
		Role:         string(rbac.RoleSuperAdmin),
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	// MustDeliver, not Deliver: cmd/admin-gateway logs this function's error and
	// serves anyway, so an unwritable sink left a gateway running with no
	// super_admin at all and nothing but one log line to say so.
	dest, err := firstboot.MustDeliver("VAULT_FIRST_BOOT_SUPER_ADMIN_PASSWORD", password)
	if err != nil {
		return fmt.Errorf("deliver first admin password: %w", err)
	}

	if err := admins.Create(ctx, admin); err != nil {
		return fmt.Errorf("create first admin: %w", err)
	}

	log.Printf("FIRST BOOT: super_admin %q created; its password was written to %s and is not in this log. "+
		"Log in, enroll TOTP (required before anything else), then change it with POST /admin/admins/me/password "+
		"or the dashboard's Change password form.", admin.Username, dest)

	// Written after the admin exists, so a failure here leaves a usable admin and
	// a loud error rather than a marker for a bootstrap that did not happen. The
	// next boot sees a non-empty table and records it on the upgrade path above.
	if err := marker.Set(ctx, firstAdminMarkerKey, now.UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("record first-admin marker: %w", err)
	}

	return nil
}

// minAdminPasswordLen is the admin-plane password floor, in bytes. CreateAdmin
// and ChangePassword share it, so a change cannot set what creation refuses.
const minAdminPasswordLen = 20

// passwordChangeRequest is the body of POST /admin/admins/me/password.
type passwordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
	TOTPCode        string `json:"totp_code"`
}

// ChangePassword handles POST /admin/admins/me/password (V42C-7).
//
// The admin plane had no way to change an admin's password, while the
// first-boot log line and docs/admin-gateway.md told the operator to rotate the
// bootstrap one. A session alone is not enough to do it: the current password
// and a current, unused TOTP code are both required, so a stolen session token
// cannot turn itself into a credential. A wrong password or code counts against
// the account's lockout budget like a failed login, and a locked account cannot
// change its password until the lock runs out.
//
// Refusals answer 403, not 401: the session is valid, and the dashboard treats
// 401 as "session ended" and drops the token.
//
// On success every other session of the account is revoked (the caller's own
// stays), and an admin_password_change row is written.
func (h *AuthHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	admin := GetAdmin(r.Context())
	session := GetSession(r.Context())
	if admin == nil || session == nil {
		httputil.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req passwordChangeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if req.CurrentPassword == "" || req.NewPassword == "" || req.TOTPCode == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_fields")
		return
	}
	if len(req.NewPassword) < minAdminPasswordLen {
		httputil.WriteError(w, http.StatusBadRequest, "password_too_short")
		return
	}
	if req.NewPassword == req.CurrentPassword {
		httputil.WriteError(w, http.StatusBadRequest, "password_unchanged")
		return
	}

	ctx := r.Context()
	ip, ua := r.RemoteAddr, r.UserAgent()

	if admin.LockedUntil != nil && time.Now().Before(*admin.LockedUntil) {
		h.refusePasswordChange(ctx, w, admin, ip, ua, "account_locked", 0)
		return
	}

	// Reserved before Argon2, as Login does (V42C-20).
	reserved, err := h.admins.IncrementFailedLogin(ctx, admin.ID)
	if err != nil {
		log.Printf("admin-gateway: password change for %s not checked: the attempt counter could not be written: %v", admin.Username, err)
		httputil.WriteError(w, http.StatusServiceUnavailable, "server_busy")
		return
	}
	if reserved > h.maxFailed {
		_, _ = vaultcrypto.VerifyPassword(req.CurrentPassword, vaultcrypto.DummyHash, h.pepper)
		h.refusePasswordChange(ctx, w, admin, ip, ua, "attempt_budget_spent", reserved)
		return
	}

	valid, err := vaultcrypto.VerifyPassword(req.CurrentPassword, admin.PasswordHash, h.pepper)
	if errors.Is(err, vaultcrypto.ErrArgon2Overloaded) {
		h.refundAttempt(ctx, admin)
		httputil.WriteError(w, http.StatusServiceUnavailable, "server_busy")
		return
	}
	if err != nil || !valid {
		h.refusePasswordChange(ctx, w, admin, ip, ua, "wrong_password", reserved)
		return
	}

	accepted, err := h.spendCurrentTOTP(ctx, admin, req.TOTPCode)
	if err != nil {
		log.Printf("admin-gateway: password change for %s: TOTP secret unreadable: %v", admin.Username, err)
		h.refundAttempt(ctx, admin)
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if !accepted {
		h.refusePasswordChange(ctx, w, admin, ip, ua, "wrong_totp", reserved)
		return
	}
	h.refundAttempt(ctx, admin)

	// HashPassword's one error is a full Argon2 semaphore (ErrArgon2Overloaded,
	// internal/crypto/argon2.go:294-295): the salt read cannot fail.
	newHash, err := vaultcrypto.HashPassword(req.NewPassword, h.pepper)
	if err != nil {
		httputil.WriteError(w, http.StatusServiceUnavailable, "server_busy")
		return
	}

	// Conditional on the hash the current password was checked against: a
	// second change that verified the same old password finds it gone.
	if err := h.admins.UpdatePassword(ctx, admin.ID, admin.PasswordHash, newHash); err != nil {
		if errors.Is(err, repository.ErrAdminPasswordStale) {
			h.refusePasswordChange(ctx, w, admin, ip, ua, "password_changed_concurrently", 0)
			return
		}
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	// Whoever else held a session of this account held it on the old
	// password. A login that verified the old hash and has not created its
	// session yet is caught by loginSessionStands, which re-reads the hash.
	//
	// The change has committed by now, so a sweep that fails is tried once
	// more and then reported rather than answered with a 500: the caller must
	// learn that the password did change, and that the other sessions still
	// stand (POST /admin/admins/{id}/sessions/revoke ends them).
	revoked := h.revokeOtherSessions(ctx, admin.ID, session) == nil
	if !revoked {
		if err := h.revokeOtherSessions(ctx, admin.ID, session); err != nil {
			log.Printf("admin-gateway: password changed for %s but its other sessions could not be revoked: %v", admin.Username, err)
		} else {
			revoked = true
		}
	}

	if err := h.auditLog.Log(audit.Required(ctx), audit.AdminPasswordChange, admin.ID, "", ip, ua, "", "", map[string]interface{}{
		"outcome":                "changed",
		"username":               admin.Username,
		"other_sessions_revoked": revoked,
	}); err != nil {
		// The change has committed and cannot be taken back here; the
		// admin_request row RecordMutation wrote before the handler ran still
		// records the attempt.
		log.Printf("admin-gateway: password changed for %s but the audit row was not written: %v", admin.Username, err)
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{"status": "password_changed", "other_sessions_revoked": revoked})
}

// refusePasswordChange writes the refused admin_password_change row and
// answers 403 invalid_credentials. reserved is the attempt this refusal keeps
// charged (0 for a refusal that checked no credential); at the budget it locks
// the account, as a failed login does.
func (h *AuthHandler) refusePasswordChange(ctx context.Context, w http.ResponseWriter, admin *model.AdminUser, ip, ua, reason string, reserved int) {
	if reserved > 0 {
		h.lockWhenSpent(ctx, admin, reserved, ip, ua)
	}
	_ = h.auditLog.Log(ctx, audit.AdminPasswordChange, admin.ID, "", ip, ua, "", "", map[string]interface{}{
		"outcome":  "refused",
		"reason":   reason,
		"username": admin.Username,
	})
	httputil.WriteError(w, http.StatusForbidden, "invalid_credentials")
}

// spendCurrentTOTP reports whether code is a current code of the admin's
// enrolled authenticator that has not been used, and records it as used. The
// error is a secret that cannot be decrypted; a wrong, replayed or raced code
// is (false, nil).
func (h *AuthHandler) spendCurrentTOTP(ctx context.Context, admin *model.AdminUser, code string) (bool, error) {
	if !admin.TOTPVerified || admin.TOTPSecretEnc == "" {
		return false, nil
	}
	secret, err := decryptTOTPSecret(admin.TOTPSecretEnc, h.masterKey, admin.ID)
	if err != nil {
		return false, err
	}
	// A code that does not validate, or a counter another request has
	// already advanced past, is a refusal and not an error.
	counter, verr := vaultcrypto.ValidateTOTPCode(secret, code, time.Now())
	if fresh := verr == nil && counter >= 0 && counter > admin.LastTOTPCounter; !fresh {
		return false, nil
	}
	return h.admins.UpdateLastTOTPCounter(ctx, admin.ID, counter) == nil, nil
}

// loginSecondFactorHolds is Login's TOTP step for an enrolled account; an
// unenrolled one passes. It answers the refusal itself: a missing, wrong,
// replayed or raced code is charged as a failed login (reserved) and is the
// same 401 as a wrong password, and an unreadable secret is a 500 with the
// reservation refunded.
func (h *AuthHandler) loginSecondFactorHolds(ctx context.Context, w http.ResponseWriter, admin *model.AdminUser, code string, reserved int, ip, ua string) bool {
	if !admin.TOTPVerified || admin.TOTPSecretEnc == "" {
		return true
	}
	if code == "" {
		// Return same error as invalid password — never reveal "password OK but TOTP missing"
		h.handleFailedLogin(ctx, admin, reserved, ip, ua)
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials")
		return false
	}

	secret, err := decryptTOTPSecret(admin.TOTPSecretEnc, h.masterKey, admin.ID)
	if err != nil {
		log.Printf("admin-gateway: failed to decrypt TOTP secret for %s: %v", admin.Username, err)
		h.refundAttempt(ctx, admin)
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return false
	}

	counter, err := vaultcrypto.ValidateTOTPCode(secret, code, time.Now())
	if err != nil || counter < 0 {
		h.handleFailedLogin(ctx, admin, reserved, ip, ua)
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials")
		return false
	}

	// TOTP replay prevention: reject codes that have already been used
	if counter <= admin.LastTOTPCounter {
		h.handleFailedLogin(ctx, admin, reserved, ip, ua)
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials")
		return false
	}

	// Record the accepted counter to prevent replay. The check above read a
	// snapshot; this write is the one that decides, because only one of two
	// concurrent requests presenting the same code can advance it. Any error
	// refuses, since an unrecorded code is a replayable one.
	if err := h.admins.UpdateLastTOTPCounter(ctx, admin.ID, counter); err != nil {
		h.handleFailedLogin(ctx, admin, reserved, ip, ua)
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials")
		return false
	}

	return true
}

// reserveLoginAttempt charges one attempt to the account before its password
// is checked, and answers the refusal itself when the attempt may not run: 503
// when the counter cannot be written (no reservation, no check, so a broken
// counter cannot buy unlimited guesses), and 401 when the reservation is past
// the budget. The over-budget refusal runs the dummy hash so it takes as long
// as a check, and locks the account in case the attempt that reached the
// budget did not get to.
func (h *AuthHandler) reserveLoginAttempt(ctx context.Context, w http.ResponseWriter, admin *model.AdminUser, presented, ip, ua string) (int, bool) {
	reserved, err := h.admins.IncrementFailedLogin(ctx, admin.ID)
	if err != nil {
		log.Printf("admin-gateway: login for %s not checked: the attempt counter could not be written: %v", admin.Username, err)
		httputil.WriteError(w, http.StatusServiceUnavailable, "server_busy")
		return 0, false
	}
	if reserved > h.maxFailed {
		_, _ = vaultcrypto.VerifyPassword(presented, vaultcrypto.DummyHash, h.pepper)
		h.lockWhenSpent(ctx, admin, reserved, ip, ua)
		_ = h.auditLog.Log(ctx, audit.AdminLoginFailure, admin.ID, "", ip, ua, "", "", map[string]interface{}{
			"username": admin.Username,
			"reason":   "attempt_budget_spent",
		})
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials")
		return reserved, false
	}
	return reserved, true
}

// refundAttempt gives back the attempt reserved for a credential that was
// right or was never checked. A failed refund leaves one attempt charged,
// which errs toward the lock.
func (h *AuthHandler) refundAttempt(ctx context.Context, admin *model.AdminUser) {
	if err := h.admins.RefundLoginAttempt(ctx, admin.ID); err != nil {
		log.Printf("admin-gateway: could not refund a login attempt for %s: %v", admin.Username, err)
	}
}

// handleFailedLogin records a wrong credential whose attempt was reserved as
// the reserved-th, and locks the account when that spends the budget.
func (h *AuthHandler) handleFailedLogin(ctx context.Context, admin *model.AdminUser, reserved int, ip, ua string) {
	h.lockWhenSpent(ctx, admin, reserved, ip, ua)
	_ = h.auditLog.Log(ctx, audit.AdminLoginFailure, admin.ID, "", ip, ua, "", "", map[string]interface{}{
		"username": admin.Username,
		"reason":   "wrong_password",
	})
}

// lockWhenSpent locks the account once reserved reaches the budget. The
// admin_lockout row is written by the attempt that reached it exactly.
func (h *AuthHandler) lockWhenSpent(ctx context.Context, admin *model.AdminUser, reserved int, ip, ua string) {
	if reserved < h.maxFailed {
		return
	}
	lockUntil := time.Now().Add(h.lockoutDur)
	_ = h.admins.LockUntil(ctx, admin.ID, lockUntil)
	if reserved == h.maxFailed {
		_ = h.auditLog.Log(ctx, audit.AdminLockout, admin.ID, "", ip, ua, "", "", map[string]interface{}{
			"username":     admin.Username,
			"failed_count": reserved,
			"locked_until": lockUntil.Format(time.RFC3339),
		})
	}
}

// revokeOtherSessions revokes every live session of adminID except keep.
func (h *AuthHandler) revokeOtherSessions(ctx context.Context, adminID string, keep *model.AdminSession) error {
	return revokeAdminSessionsExcept(ctx, h.sessions, adminID, keep)
}

// revokeAdminSessionsExcept revokes every live session of adminID except keep.
func revokeAdminSessionsExcept(ctx context.Context, sessions repository.AdminSessionRepository, adminID string, keep *model.AdminSession) error {
	live, err := sessions.ListByAdmin(ctx, adminID)
	if err != nil {
		return err
	}
	for _, s := range live {
		if keep != nil && s.ID == keep.ID {
			continue
		}
		if err := sessions.Revoke(ctx, s.ID); err != nil {
			return err
		}
	}
	return nil
}

// loginSessionStands is Login's check on the session it has just created,
// against the account as it is now rather than as it was read before Argon2.
// The session is withdrawn when the account was password-only and has since
// enrolled TOTP (R5-PLAT-6), when its password hash is no longer the one this
// login verified (V42C-7: a password change's sweep of other sessions may
// already have run), or when the account cannot be read. The refusal is
// written and the answer is false.
func (h *AuthHandler) loginSessionStands(ctx context.Context, w http.ResponseWriter, admin *model.AdminUser, sessionID string) bool {
	fresh, err := h.admins.GetByID(ctx, admin.ID)
	if err != nil || fresh == nil || (!admin.TOTPVerified && fresh.TOTPVerified) || fresh.PasswordHash != admin.PasswordHash {
		if revokeErr := h.sessions.Revoke(context.WithoutCancel(ctx), sessionID); revokeErr != nil {
			log.Printf("admin-gateway: could not withdraw a password-only session raced by TOTP enrolment: %v", revokeErr)
		}
		if err != nil || fresh == nil {
			httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
			return false
		}
		httputil.WriteError(w, http.StatusUnauthorized, "invalid_credentials")
		return false
	}
	return true
}

func hashSessionToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// encryptTOTPSecret AEAD-encrypts the TOTP secret with adminID as AAD so
// the ciphertext is bound to a specific admin record. A DB-level swap of one
// admin's TOTP ciphertext into another's row will fail decryption (A-4).
func encryptTOTPSecret(secret string, masterKey []byte, adminID string) (string, error) {
	enc, err := vaultcrypto.Encrypt([]byte(secret), masterKey, []byte(adminID))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(enc), nil
}

// decryptTOTPSecret reverses encryptTOTPSecret. AAD must match — a row-swap
// attack (one admin's ciphertext moved to another admin's row) fails here.
func decryptTOTPSecret(encHex string, masterKey []byte, adminID string) (string, error) {
	enc, err := hex.DecodeString(encHex)
	if err != nil {
		return "", err
	}
	dec, err := vaultcrypto.Decrypt(enc, masterKey, []byte(adminID))
	if err != nil {
		return "", err
	}
	return string(dec), nil
}
