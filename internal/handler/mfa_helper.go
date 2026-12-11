package handler

import (
	"errors"
	"net/http"
	"strconv"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/middleware"
	"github.com/42-v/vault42/internal/service"
)

// refuseIfSecondFactorLocked answers for a TOTP, backup-code or email-code
// verify when the durable second-factor lock stands against the account, and
// reports whether it wrote the response.
//
// It runs before the code is looked at, like the MFAVerifyLocked gate beside
// it, so a locked account's guesses are not evaluated at all and cannot be
// distinguished from one another.
//
// Two answers, because the caller can do two different things about them. A
// temporary lock is 429 with Retry-After: wait. The terminal one is 403: no
// amount of waiting lifts it, and the account holder's way out is the password
// reset link, which is what a client should offer on this code. Neither is an
// enumeration signal. Reaching this gate takes a challenge or access token, so
// the caller has already proven the first factor of the account being
// described.
func refuseIfSecondFactorLocked(w http.ResponseWriter, r *http.Request, authSvc *service.AuthService, userID string) bool {
	if authSvc == nil {
		return false
	}
	state := authSvc.SecondFactorLock(r.Context(), userID)
	if !state.Locked {
		return false
	}
	if state.Terminal {
		WriteError(w, http.StatusForbidden, "second_factor_locked")
		return true
	}
	if secs := int(state.RetryAfter.Seconds()); secs > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(secs))
	}
	WriteError(w, http.StatusTooManyRequests, "second_factor_locked")
	return true
}

// completeMFAIfChallenge checks whether the current token is a 2FA challenge
// token and, if so, completes the MFA login flow by issuing real tokens. It
// returns true if the response was written (caller should return), false if the
// caller should continue with its own response.
//
// completion names the second factor that was just verified. The factors that
// preceded it travel on the challenge token, so a federated login is not
// reported as having presented a password.
func completeMFAIfChallenge(w http.ResponseWriter, r *http.Request, claims *vaultcrypto.VaultClaims, authSvc *service.AuthService, secureCookies bool, completion service.MFACompletion) bool {
	if claims.TokenType != "2fa_challenge" || authSvc == nil {
		return false
	}

	ip := middleware.ClientIP(r)
	ua := r.Header.Get("User-Agent")
	fp := vaultcrypto.ComputeFingerprint(vaultcrypto.FingerprintInput{
		IP:             ip,
		UserAgent:      ua,
		AcceptLanguage: r.Header.Get("Accept-Language"),
		TLSFingerprint: middleware.TLSFingerprint(r),
	})
	// Enforce the device/network binding the challenge token carries (audit M1):
	// a challenge minted for one device must not be redeemed from another.
	if !authSvc.ChallengeFingerprintMatches(r.Context(), claims.Subject, claims.Fingerprint, fp, ip, ua) {
		WriteError(w, http.StatusUnauthorized, "invalid_token")
		return true
	}
	completion.Prior = claims.Factors
	result, err := authSvc.CompleteMFALogin(r.Context(), claims.Subject, fp, ip, ua, claims.ID, completion)
	if err != nil {
		// CompleteMFALogin re-reads account state and deliberately refuses a
		// banned, disabled, locked or deleted account, because the challenge TTL
		// is exactly the window in which an operator's ban has to take effect.
		// Login, Refresh and the OAuth callback all map those refusals to a 403
		// naming the policy. This transport mapped two errors and sent
		// everything else to 500.
		//
		// So the gate worked and then reported itself as a server fault. A bulk
		// ban spiked the 5xx rate, and a caller could not tell a refusal by
		// policy from a vault42 that was broken. The order below matches
		// internal/handler/auth.go so the four transports cannot drift apart
		// again.
		switch {
		case errors.Is(err, service.ErrChallengeConsumed):
			WriteError(w, http.StatusUnauthorized, "challenge_consumed")
		case errors.Is(err, service.ErrTokenInvalid):
			WriteError(w, http.StatusUnauthorized, "invalid_token")
		case errors.Is(err, service.ErrAccountLocked):
			WriteError(w, http.StatusForbidden, "account_locked")
		case errors.Is(err, service.ErrAccountBanned):
			WriteError(w, http.StatusForbidden, "account_banned")
		case errors.Is(err, service.ErrAccountDisabled):
			WriteError(w, http.StatusForbidden, "account_disabled")
		case errors.Is(err, service.ErrTooManySessions):
			WriteError(w, http.StatusTooManyRequests, "too_many_sessions")
		default:
			WriteError(w, http.StatusInternalServerError, "internal_error")
		}
		return true
	}
	setRefreshCookie(w, result.RefreshToken, secureCookies, result.CookieMaxAge)
	WriteJSON(w, http.StatusOK, result)
	return true
}
