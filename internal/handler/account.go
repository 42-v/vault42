package handler

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/middleware"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/revocation"
	"github.com/42-v/vault42/internal/service"
)

// AccountHandler handles self-service account deletion (GDPR erasure).
type AccountHandler struct {
	erasure  *service.ErasureService
	users    repository.UserRepository
	auditLog *audit.Logger
	pepper   string
	cache    cache.Cache
}

// NewAccountHandler creates a new account handler.
//
// The cache is a constructor argument rather than a setter because it carries
// the wrong-password lockout: a handler built without one would verify
// passwords with no per-account bound at all, which is the defect the argument
// was added to fix, and a setter is a thing a call site can forget.
func NewAccountHandler(erasure *service.ErasureService, users repository.UserRepository, auditLog *audit.Logger, pepper string, c cache.Cache) *AccountHandler {
	return &AccountHandler{erasure: erasure, users: users, auditLog: auditLog, pepper: pepper, cache: c}
}

// Delete handles DELETE /user/account. The caller must be authenticated, must
// hold an open step-up window (the route is wired behind middleware.Confirmed,
// like every other destructive route), and must re-confirm their password in
// the request body (defense in depth — a stolen access token alone cannot erase
// the account). On success the account is erased and an encrypted recovery
// record is escrowed (when configured).
//
// The password check here shares POST /auth/confirm's per-account lockout, key
// and threshold both. It is the same secret being guessed, so it is one budget:
// a counter of its own would hand whoever holds the token five more guesses per
// window, and no counter at all -- which is what this route had, behind a
// per-IP limit of three an hour -- handed them three per source address, for as
// many addresses as they could send from.
func (h *AccountHandler) Delete(w http.ResponseWriter, r *http.Request) {
	claims := middleware.GetClaims(r.Context())
	if claims == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req struct {
		// Password is the account password, required so a stolen access
		// token alone cannot erase the account. Empty or a missing body
		// is 401 password_required (treated as a failed confirmation, not
		// a 400). A wrong value is 401 invalid_password.
		Password string `json:"password"`
	}
	decodeErr := decodeJSON(r, &req)
	if refusedMediaType(w, decodeErr) {
		return
	}
	if decodeErr != nil || req.Password == "" {
		WriteError(w, http.StatusUnauthorized, "password_required")
		return
	}

	user, err := h.users.GetByID(r.Context(), claims.Subject)
	if err != nil || user == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// Same counter, same threshold and same answer as ConfirmPassword.
	confirmLockoutKey := "confirm_lockout:" + claims.Subject

	// A tombstone has no password left to check: the scrub runs first, so re-issuing
	// this request, which is how an interrupted erasure is finished, could never
	// pass. Skipping the check gives nothing away. The account is already dead, and
	// what remains to be done can only remove the rest of its data.
	if !user.Deleted {
		if h.cache != nil {
			if val, _ := h.cache.Get(r.Context(), confirmLockoutKey); val != "" {
				var n int
				fmt.Sscanf(val, "%d", &n) // #nosec G104 -- parse failure returns 0, which means not locked
				if n >= 5 {
					WriteError(w, http.StatusTooManyRequests, "too_many_attempts")
					return
				}
			}
		}

		valid, verifyErr := vaultcrypto.VerifyPassword(req.Password, user.PasswordHash, h.pepper)
		if errors.Is(verifyErr, vaultcrypto.ErrArgon2Overloaded) {
			WriteError(w, http.StatusServiceUnavailable, "server_busy")
			return
		}
		if verifyErr != nil || !valid {
			if h.cache != nil {
				h.cache.Increment(r.Context(), confirmLockoutKey, 15*time.Minute) // #nosec G104 -- best-effort lockout counter; the fail-closed per-account limiter in front of this route is the bound that does not depend on it
			}
			if h.auditLog != nil {
				h.auditLog.Log(r.Context(), audit.LoginFailure, claims.Subject, "", middleware.ClientIP(r), // #nosec G104 -- audit is best-effort
					r.Header.Get("User-Agent"), "", "", map[string]interface{}{"reason": "account_delete_wrong_password"})
			}
			WriteError(w, http.StatusUnauthorized, "invalid_password")
			return
		}
	}

	if err := h.erasure.DeleteAccount(r.Context(), claims.Subject, "self", "user_request"); err != nil {
		if errors.Is(err, service.ErrUserNotFound) {
			WriteError(w, http.StatusNotFound, "not_found")
			return
		}
		WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	// The row is a tombstone now. Drop the cached account state so the token
	// that made this request stops being admitted on the next one rather than
	// when the entry expires, and the step-up window and the lockout counter
	// with it: neither has an account left to be about.
	revocation.Forget(r.Context(), h.cache, claims.Subject)
	if h.cache != nil {
		h.cache.Delete(r.Context(), confirmLockoutKey) // #nosec G104 -- best-effort cleanup
	}

	WriteJSON(w, http.StatusOK, StatusResponse{Status: "deleted"})
}
