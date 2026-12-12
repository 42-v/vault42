package adminapi

import (
	"net/http"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/httputil"
	"github.com/42-v/vault42/internal/repository"
)

// The operator's way out of a second factor that is no longer the account
// holder's.
//
// An account can end up gated by a factor its owner does not hold. A session
// taken for five minutes inside a password confirmation is enough to enroll an
// authenticator and print backup codes; a phone lost with the only TOTP seed
// does it without an attacker. Once any enrolled factor exists the mailed code
// is refused (service.emailOTPAllowed), and a password reset changes the
// password and leaves the factors where they are, so every self-service path
// ends at a prompt the owner cannot answer. Nothing on this plane touched a
// user's factors either: the remedies were SQL or erasing the account.
//
// This route removes them all. Afterwards the account is in the state of one
// that never enrolled, so its next login is completed with the mailed code
// where the deployment requires a second factor, and the owner enrolls again.

// defaultMFAResetReason is recorded when the caller supplies none, for the
// reason ban.go gives: a filter on reason must not silently skip a reset made
// from a bare curl.
const defaultMFAResetReason = "admin_mfa_reset"

// SetMFARepos wires the second-factor stores, enabling POST
// /admin/users/{id}/reset-mfa and letting POST /admin/users/{id}/unlock clear
// the durable second-factor lock. Optional: with the stores absent the reset
// route answers 503 and unlock leaves the lock alone.
func (h *Handler) SetMFARepos(totp repository.TOTPRepository, webauthn repository.WebAuthnRepository, backupCodes repository.BackupCodeRepository, lockouts repository.MFALockoutRepository) {
	h.totp = totp
	h.webauthn = webauthn
	h.backupCodes = backupCodes
	h.mfaLockouts = lockouts
}

// ResetUserMFA handles POST /admin/users/{id}/reset-mfa. It deletes every
// second factor the account holds, clears its second-factor lock and
// terminates its live sessions.
//
// All of them, not a chosen one. The operator cannot tell which factor is the
// owner's and which was planted, and neither can this route: a reset that kept
// "the passkey" would keep the attacker's passkey as readily as the owner's.
// An unconfirmed TOTP setup goes too, for the same reason.
//
// The sessions are revoked because the reset is a response to a factor in the
// wrong hands, and the hands that enrolled it may still hold a refresh family.
// Best-effort and after the factors are gone, as on BanUser: the reset has
// happened, and failing the request would tell the operator it had not. The
// response and the audit row both say whether it landed.
//
// A store that fails stops the request with the factors removed so far left
// removed. There is no order in which a partial reset is worse than none: each
// deletion only ever takes away a way to sign in that the operator had already
// decided to take away, and the route is safe to repeat.
//
// What the trail records is which kinds of factor were present, never the
// material: a TOTP seed or a backup-code hash in an audit row would outlive the
// account's erasure.
func (h *Handler) ResetUserMFA(w http.ResponseWriter, r *http.Request) {
	if h.totp == nil || h.webauthn == nil || h.backupCodes == nil {
		httputil.WriteError(w, http.StatusServiceUnavailable, "mfa_reset_unavailable")
		return
	}
	user, ok := h.liveUser(w, r)
	if !ok {
		return
	}
	reason := adminReason(r, defaultMFAResetReason)

	removed := []string{}
	if err := h.totp.DeleteByUserID(r.Context(), user.ID); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	removed = append(removed, "totp")
	if err := h.webauthn.DeleteAllForUser(r.Context(), user.ID); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	removed = append(removed, "webauthn")
	if err := h.backupCodes.PurgeAllForUser(r.Context(), user.ID); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	removed = append(removed, "backup_code")
	if h.mfaLockouts != nil {
		if err := h.mfaLockouts.Clear(r.Context(), user.ID); err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
			return
		}
	}

	revoked := true
	if h.tokens == nil {
		revoked = false
	} else if err := h.tokens.RevokeAllForUser(r.Context(), user.ID); err != nil {
		revoked = false
	}
	// The access token that planted the factor is not a refresh row. Left
	// alive it planted the factor again seconds after this answered
	// sessions_revoked: true, for the rest of its lifetime (R5-AUTH-1). The
	// stamp is what reaches it, as for a ban, lock or forced reset, and a stamp
	// that failed is reported as a failed revocation.
	if _, err := h.users.InvalidateSessions(r.Context(), user.ID); err != nil {
		revoked = false
	}

	admin := GetAdmin(r.Context())
	_ = h.auditLog.Log(r.Context(), audit.AdminUserMFAReset, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"target_user":      user.ID,
		"reason":           reason,
		"factors_cleared":  removed,
		"sessions_revoked": revoked,
	})

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"status":           "mfa_reset",
		"sessions_revoked": revoked,
	})
}
