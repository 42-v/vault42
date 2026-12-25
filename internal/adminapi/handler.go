package adminapi

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/config"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/httputil"
	"github.com/42-v/vault42/internal/keystore"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/rbac"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/seed"
	"github.com/42-v/vault42/internal/service"
)

// Handler handles admin API endpoints.
type Handler struct {
	users       repository.UserRepository
	clients     repository.ClientRepository
	tokens      repository.RefreshTokenRepository
	auditRepo   repository.AuditRepository
	admins      repository.AdminUserRepository
	sessions    repository.AdminSessionRepository
	adminConfig repository.AdminConfigRepository
	appRoles    repository.AppRoleRepository
	erasure     *service.ErasureService
	identity    *service.IdentityService
	keyStore    *keystore.KeyStore
	auditLog    *audit.Logger
	masterKey   []byte
	pepper      string

	emailBranding   repository.EmailBrandingRepository
	emailTemplates  repository.EmailTemplateRepository
	maxTemplateSize int

	// The second-factor stores behind POST /admin/users/{id}/reset-mfa, and
	// the lockout row POST /admin/users/{id}/unlock also clears. See
	// SetMFARepos.
	totp        repository.TOTPRepository
	webauthn    repository.WebAuthnRepository
	backupCodes repository.BackupCodeRepository
	mfaLockouts repository.MFALockoutRepository
	// configKeys is the operator-settable allowlist for PUT/DELETE
	// /admin/config/{key}. nil means defaultConfigKeyAllowlist.
	configKeys []string
}

// uuidPattern is the 8-4-4-4-12 hex shape of a user id. Compiled once at
// package init rather than on every admin user search: regexp.MustCompile
// builds an automaton, and building it per request puts that work on the
// request path for nothing.
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// SetEmailRepos wires the per-app email branding + template repositories,
// enabling the /admin/email-branding and /admin/email-templates endpoints.
// Optional (nil → those handlers return 503). maxTemplateSize caps custom
// template body size in bytes; <= 0 disables the size check.
func (h *Handler) SetEmailRepos(branding repository.EmailBrandingRepository, templates repository.EmailTemplateRepository, maxTemplateSize int) {
	h.emailBranding = branding
	h.emailTemplates = templates
	h.maxTemplateSize = maxTemplateSize
}

// SetConfigKeyAllowlist replaces the set of auth.admin_config keys the config
// write routes accept (ADMIN_GW_CONFIG_KEY_ALLOWLIST). Each entry is an exact
// key or a prefix ending in "*". An empty list keeps defaultConfigKeyAllowlist.
// Nothing here can make an internal key writable: see internalConfigKeys.
func (h *Handler) SetConfigKeyAllowlist(entries []string) {
	if len(entries) == 0 {
		h.configKeys = nil
		return
	}
	h.configKeys = append([]string(nil), entries...)
}

// SetAppRoleRepo wires the custom-roles catalog repository, enabling the
// /admin/roles endpoints. Optional (nil → those handlers return 503).
func (h *Handler) SetAppRoleRepo(r repository.AppRoleRepository) {
	h.appRoles = r
}

// SetErasureService wires the account-erasure service, enabling the
// DELETE /admin/users/{id} endpoint. Optional (nil → that handler returns 503).
func (h *Handler) SetErasureService(s *service.ErasureService) {
	h.erasure = s
}

// SetIdentityService wires the identity service so account import can persist a
// migrated marketing-consent record. Optional: without it, import still creates
// accounts but drops any marketing preference in the payload rather than storing
// a preference it cannot attach provenance to.
func (h *Handler) SetIdentityService(s *service.IdentityService) {
	h.identity = s
}

// NewHandler creates a new admin API handler.
// pepper is the optional HMAC-pepper applied to admin password hashes
// (must match the user-side service for hash-format parity; empty = none).
func NewHandler(
	users repository.UserRepository,
	clients repository.ClientRepository,
	tokens repository.RefreshTokenRepository,
	auditRepo repository.AuditRepository,
	admins repository.AdminUserRepository,
	sessions repository.AdminSessionRepository,
	adminConfig repository.AdminConfigRepository,
	ks *keystore.KeyStore,
	auditLog *audit.Logger,
	masterKey []byte,
	pepper string,
) *Handler {
	return &Handler{
		users:       users,
		clients:     clients,
		tokens:      tokens,
		auditRepo:   auditRepo,
		admins:      admins,
		sessions:    sessions,
		adminConfig: adminConfig,
		keyStore:    ks,
		auditLog:    auditLog,
		masterKey:   masterKey,
		pepper:      pepper,
	}
}

// ========== Key Management ==========

// ListKeys handles GET /admin/keys.
func (h *Handler) ListKeys(w http.ResponseWriter, r *http.Request) {
	if h.keyStore == nil {
		httputil.WriteError(w, http.StatusServiceUnavailable, "keystore_not_configured")
		return
	}
	keys, err := h.keyStore.ListKeys(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if keys == nil {
		keys = []keystore.KeyInfo{}
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"keys":  keys,
		"total": len(keys),
	})
}

// RotateKey handles POST /admin/keys/rotate.
func (h *Handler) RotateKey(w http.ResponseWriter, r *http.Request) {
	if h.keyStore == nil {
		httputil.WriteError(w, http.StatusServiceUnavailable, "keystore_not_configured")
		return
	}
	kid, err := h.keyStore.Rotate(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "key_rotation_failed")
		return
	}

	admin := GetAdmin(r.Context())
	_ = h.auditLog.Log(r.Context(), audit.AdminKeyRotate, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"kid": kid,
	})

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "rotated", "kid": kid})
}

// RevokeKey handles DELETE /admin/keys/{kid}.
func (h *Handler) RevokeKey(w http.ResponseWriter, r *http.Request) {
	if h.keyStore == nil {
		httputil.WriteError(w, http.StatusServiceUnavailable, "keystore_not_configured")
		return
	}
	kid := r.PathValue("kid")
	if kid == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_kid")
		return
	}
	admin := GetAdmin(r.Context())
	if err := h.keyStore.Revoke(r.Context(), kid); err != nil {
		if errors.Is(err, keystore.ErrKeyNotFound) {
			httputil.WriteError(w, http.StatusNotFound, "key_not_found")
			return
		}
		// A database failure is not a missing key. Answering 404 told someone trying
		// to withdraw a compromised signing key that there was nothing to do.
		_ = h.auditLog.Log(r.Context(), audit.AdminKeyRevoke, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
			"kid":     kid,
			"outcome": "failed",
		})
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	_ = h.auditLog.Log(r.Context(), audit.AdminKeyRevoke, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"kid": kid,
	})

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// ========== User Management ==========

// listUsersResponse wraps paginated user list.
//
// Every admin list endpoint answers with the same four keys: the collection,
// total, limit and offset. total is always present, including on an empty
// result, so a client never has to distinguish "no matches" from "this
// endpoint does not report a total".
type listUsersResponse struct {
	Users  []userSummary `json:"users"`
	Total  int           `json:"total"`
	Limit  int           `json:"limit"`
	Offset int           `json:"offset"`
}

type userSummary struct {
	ID            string     `json:"id"`
	Email         string     `json:"email"`
	EmailVerified bool       `json:"email_verified"`
	DisplayName   string     `json:"display_name,omitempty"`
	MFARequired   bool       `json:"mfa_required"`
	LockedUntil   *time.Time `json:"locked_until,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	// MustResetPassword is the state POST /admin/users/{id}/require-password-reset
	// imposes and .../clear-password-reset withdraws. It is on the record because
	// an operator must not be able to impose a state they cannot read back: both
	// routes are audited, so it was recoverable from the trail, but recovering an
	// account's current state by replaying an audit log is not reading a record.
	//
	// No omitempty, deliberately, and for the same reason as mfa_required: on a
	// bool it would erase the cleared state, leaving "not required" and "this
	// build does not report it" indistinguishable -- which is the gap this closes,
	// not a smaller version of it.
	MustResetPassword bool `json:"must_reset_password"`
	// Banned is the state POST /admin/users/{id}/ban imposes and .../unban
	// withdraws, and BanReason is the operator's explanation for it. They are on
	// the record for the reason must_reset_password is: an operator must not be
	// able to impose a state they cannot read back. Until the ban routes existed
	// the columns had no writer, so there was nothing to read; now there is.
	//
	// No omitempty on Banned, for the reason mfa_required and
	// must_reset_password carry none: on a bool it would erase the false state
	// and leave "not banned" and "this build does not report it"
	// indistinguishable.
	//
	// BanReason keeps omitempty, because it is a string whose empty value means
	// exactly one thing -- there is no ban, or nobody explained it -- and the
	// repository clears it when a ban is lifted, so it cannot linger past the
	// sanction it describes.
	Banned    bool   `json:"banned"`
	BanReason string `json:"ban_reason,omitempty"`
}

// ListUsers handles GET /admin/users.
// Accepts ?q= query param: UUID format → lookup by ID, contains @ → lookup by email.
func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	limit, offset := parsePagination(r)

	q := r.URL.Query().Get("q")
	if q == "" {
		httputil.WriteJSON(w, http.StatusOK, listUsersResponse{
			Users:  []userSummary{},
			Limit:  limit,
			Offset: offset,
		})
		return
	}

	var users []userSummary

	if uuidPattern.MatchString(q) {
		user, err := h.users.GetByID(r.Context(), q)
		if err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		if user != nil {
			users = append(users, userSummary{
				ID:                user.ID,
				Email:             user.Email,
				EmailVerified:     user.EmailVerified,
				DisplayName:       user.DisplayName,
				MFARequired:       user.MFARequired,
				LockedUntil:       user.LockedUntil,
				CreatedAt:         user.CreatedAt,
				MustResetPassword: user.MustResetPassword,
				Banned:            user.Banned,
				BanReason:         user.BanReason,
			})
		}
	} else if strings.Contains(q, "@") {
		// Folded the way login folds it: the column only ever holds a folded address
		// and the query is exact, so an address pasted from a support ticket found
		// nothing and looked like there was no such user.
		user, err := h.users.GetByEmail(r.Context(), strings.ToLower(strings.TrimSpace(q)))
		if err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		if user != nil {
			users = append(users, userSummary{
				ID:                user.ID,
				Email:             user.Email,
				EmailVerified:     user.EmailVerified,
				DisplayName:       user.DisplayName,
				MFARequired:       user.MFARequired,
				LockedUntil:       user.LockedUntil,
				CreatedAt:         user.CreatedAt,
				MustResetPassword: user.MustResetPassword,
				Banned:            user.Banned,
				BanReason:         user.BanReason,
			})
		}
	}

	if users == nil {
		users = []userSummary{}
	}

	total := len(users)
	httputil.WriteJSON(w, http.StatusOK, listUsersResponse{
		Users:  paginate(users, limit, offset),
		Total:  total,
		Limit:  limit,
		Offset: offset,
	})
}

// GetUser handles GET /admin/users/{id}.
func (h *Handler) GetUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_id")
		return
	}

	user, err := h.users.GetByID(r.Context(), id)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if user == nil {
		httputil.WriteError(w, http.StatusNotFound, "user_not_found")
		return
	}

	httputil.WriteJSON(w, http.StatusOK, userSummary{
		ID:                user.ID,
		Email:             user.Email,
		EmailVerified:     user.EmailVerified,
		DisplayName:       user.DisplayName,
		MFARequired:       user.MFARequired,
		LockedUntil:       user.LockedUntil,
		CreatedAt:         user.CreatedAt,
		MustResetPassword: user.MustResetPassword,
		Banned:            user.Banned,
		BanReason:         user.BanReason,
	})
}

// maxLockDuration bounds an admin-imposed account lock (L7): a caller with the
// UsersLock grant must not be able to set an effectively permanent lock.
const maxLockDuration = 30 * 24 * time.Hour

// clampLockDuration parses an admin lock duration, defaulting to 24h for an
// unparseable, non-positive, or absurdly long (>30d) value.
func clampLockDuration(s string) time.Duration {
	dur, err := time.ParseDuration(s)
	if err != nil || dur <= 0 || dur > maxLockDuration {
		return 24 * time.Hour
	}
	return dur
}

// LockUser handles POST /admin/users/{id}/lock.
func (h *Handler) LockUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_id")
		return
	}

	var req struct {
		Duration string `json:"duration"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		req.Duration = "24h"
	}
	until := time.Now().Add(clampLockDuration(req.Duration))
	if err := h.users.LockUntil(r.Context(), id, until); err != nil {
		writeUserMutationError(w, err)
		return
	}

	// A lock that leaves live sessions running is not containment. This is the
	// documented first response to a suspected account takeover, and setting
	// locked_until alone only stopped logins that had not happened yet: an
	// attacker holding a refresh token kept rotating it. Refresh now rejects a
	// locked account too, so this revocation is defense in depth rather than the
	// only barrier, but it is what makes containment immediate instead of
	// dependent on when the attacker next rotates.
	//
	// Best-effort by design: the lock itself has already been written, and
	// failing the request here would tell the operator the account is not locked
	// when it is. The audit event records whether the revocation succeeded.
	// The nil check is not defensive noise. This repository arrives as a
	// positional argument, cmd/admin-gateway passed nil for it, and the panic
	// landed here: after the lock had committed, on the one route an operator
	// reaches for during a takeover. Recovery turned it into a 500 that reads as
	// "the lock failed", which invites an unlock. A missing repository now
	// reports revoked=false in the audit row, which is the honest answer and the
	// one this function already knows how to give.
	revoked := true
	if h.tokens == nil {
		revoked = false
	} else if err := h.tokens.RevokeAllForUser(r.Context(), id); err != nil {
		revoked = false
	}
	// And the access tokens those families already produced; see BanUser.
	if _, err := h.users.InvalidateSessions(r.Context(), id); err != nil {
		revoked = false
	}

	admin := GetAdmin(r.Context())
	_ = h.auditLog.Log(r.Context(), audit.AdminUserLock, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"target_user":      id,
		"until":            until.Format(time.RFC3339),
		"sessions_revoked": revoked,
	})

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "locked", "until": until.Format(time.RFC3339)})
}

// writeUserMutationError separates a row that is not there from a failure, because
// UPDATE matching nothing is not an error at all and used to be reported as success.
func writeUserMutationError(w http.ResponseWriter, err error) {
	if errors.Is(err, repository.ErrUserNotUpdatable) {
		httputil.WriteError(w, http.StatusNotFound, "user_not_found")
		return
	}
	httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
}

// UnlockUser handles POST /admin/users/{id}/unlock.
func (h *Handler) UnlockUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_id")
		return
	}

	if err := h.users.Unlock(r.Context(), id); err != nil {
		writeUserMutationError(w, err)
		return
	}

	// The durable second-factor lock is a lock too, and this is the operator
	// action that clears it once the account holder has used up what a reset
	// link may lift (service/mfa_lockout.go). The factors themselves are left
	// alone: removing those is POST .../reset-mfa and a tier higher.
	//
	// A failure is reported, not swallowed: the operator asked for the account
	// to be unlocked and would otherwise be told it was while its owner still
	// could not pass a second factor.
	mfaLockCleared := h.mfaLockouts != nil
	if h.mfaLockouts != nil {
		if err := h.mfaLockouts.Clear(r.Context(), id); err != nil {
			httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
			return
		}
	}

	admin := GetAdmin(r.Context())
	_ = h.auditLog.Log(r.Context(), audit.AdminUserUnlock, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"target_user":      id,
		"mfa_lock_cleared": mfaLockCleared,
	})

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "unlocked"})
}

// DeleteUser handles DELETE /admin/users/{id}. It erases the user account (GDPR)
// with key-recoverable escrow: when a recovery public key is configured the
// user's email is written to the encrypted, append-only recovery log before the
// PII is cascade-deleted and the user row is scrubbed and soft-deleted.
func (h *Handler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_id")
		return
	}
	if h.erasure == nil {
		httputil.WriteError(w, http.StatusServiceUnavailable, "erasure_unavailable")
		return
	}

	admin := GetAdmin(r.Context())
	if err := h.erasure.DeleteAccount(r.Context(), id, adminActorPrefix+admin.ID, "admin_request"); err != nil {
		if errors.Is(err, service.ErrUserNotFound) {
			httputil.WriteError(w, http.StatusNotFound, "user_not_found")
			return
		}
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	_ = h.auditLog.Log(r.Context(), audit.AdminUserDelete, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"target_user": id,
	})

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// Pagination bounds for admin list endpoints that can return unbounded result
// sets (admin users, active sessions). Enforcing a cap mitigates resource
// exhaustion and oversized responses (OWASP API Security Top 10 — API4/M06).
const (
	defaultListLimit = 50
	maxListLimit     = 100
)

// parsePagination extracts enforced limit/offset query params. An absent or
// invalid limit falls back to defaultListLimit; any limit above maxListLimit is
// clamped down to the cap. An absent or invalid offset is treated as 0.
func parsePagination(r *http.Request) (limit, offset int) {
	q := r.URL.Query()
	limit = defaultListLimit
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	if v := q.Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	return limit, offset
}

// paginate returns the [offset, offset+limit) window of items, guarding against
// out-of-range offsets. Callers must pass a limit already clamped to maxListLimit
// (parsePagination guarantees this).
func paginate[T any](items []T, limit, offset int) []T {
	if offset >= len(items) {
		return items[:0]
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}

// ========== Session Management ==========

// ListSessions handles GET /admin/sessions.
//
// It lists ADMIN sessions, not user sessions: the live roster of every
// currently logged-in admin, with each one's source IP and user agent. That is
// reconnaissance for an attacker holding a lower-tier admin session, which is
// the stated reason internal/rbac/rbac.go keeps admins:manage at super_admin,
// so the route is gated on admins:manage rather than the viewer-tier
// sessions:list it used to take.
//
// Results are paginated via enforced limit/offset query params (default 50,
// max 100) to bound the response size of an unbounded active-session set.
func (h *Handler) ListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := h.sessions.ListActive(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if sessions == nil {
		sessions = []*model.AdminSession{}
	}

	limit, offset := parsePagination(r)
	total := len(sessions)
	sessions = paginate(sessions, limit, offset)

	type sessionView struct {
		ID        string    `json:"id"`
		AdminID   string    `json:"admin_id"`
		IP        string    `json:"ip"`
		UserAgent string    `json:"user_agent,omitempty"`
		CreatedAt time.Time `json:"created_at"`
		ExpiresAt time.Time `json:"expires_at"`
	}

	views := make([]sessionView, 0, len(sessions))
	for _, s := range sessions {
		views = append(views, sessionView{
			ID:        s.ID,
			AdminID:   s.AdminID,
			IP:        s.IP,
			UserAgent: s.UserAgent,
			CreatedAt: s.CreatedAt,
			ExpiresAt: s.ExpiresAt,
		})
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"sessions": views,
		"total":    total,
		"limit":    limit,
		"offset":   offset,
	})
}

// RevokeAllSessions handles POST /admin/sessions/revoke-all.
//
// It revokes every USER's refresh tokens service-wide. That is the break-glass
// containment for bulk refresh-token theft, and it is what docs/security.md,
// docs/api.md, the SessionsRevoke permission's own definition in
// internal/rbac/rbac.go and the mitigation named in
// tests/attack/atk_authtok_lock_refresh_test.go all describe.
//
// It used to run UPDATE auth.admin_sessions instead. It touched zero rows in
// auth.refresh_tokens, so the control four documents lean on did not exist: an
// operator responding to mass token theft pressed it, was told
// all_sessions_revoked, and nothing was contained. It also handed an
// operator-tier admin an availability lever over every super_admin, because
// revoking admin sessions logs the whole admin plane out and SessionsRevoke sits
// one tier below the destructive permissions precisely because it was believed
// to revoke user tokens.
//
// Admin sessions are deliberately left alone. Revoking them is a different
// action with a different blast radius and belongs behind its own permission at
// super_admin tier, not smuggled into the user-containment control.
func (h *Handler) RevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	// The nil check is not defensive noise. This repository arrives as a
	// positional argument and cmd/admin-gateway has passed nil for it before, on
	// this same handler. A containment control that answers 200 while holding
	// nothing to revoke through is the defect this function was just fixed for,
	// so an unwired one says so instead of repeating it.
	if h.tokens == nil {
		httputil.WriteError(w, http.StatusServiceUnavailable, "token_repository_not_configured")
		return
	}
	// "All sessions" has to include the access tokens already issued, or the
	// control ends every session's future and none of its present: each token
	// kept working for the rest of its lifetime. That is one row now (migration
	// 051), so it goes first: it cannot time out, and once it is written every
	// access token is refused whatever happens to the refresh revocation.
	// Each half's outcome is reported as it is, never as success it did not
	// deliver, for the reason the nil check above gives (R5-AUTH-5).
	//
	// The refresh revocation runs whatever happened to the stamp. It does not
	// depend on it, and it alone ends every session within one access-token
	// lifetime. v2 skipped it when the stamp failed, so anything that broke
	// only the new table (051 not yet applied, a missing grant, one failed
	// statement) turned the kill switch into a no-op (R6 V2-5).
	admin := GetAdmin(r.Context())
	accessErr := h.users.InvalidateAllSessions(r.Context())
	if accessErr != nil {
		log.Printf("admin-gateway: revoke-all: access tokens NOT ended (global session epoch): %v", accessErr)
	}
	refreshErr := h.tokens.RevokeAll(r.Context())
	if refreshErr != nil {
		log.Printf("admin-gateway: revoke-all: refresh tokens NOT revoked: %v", refreshErr)
	}
	accessEnded, refreshRevoked := accessErr == nil, refreshErr == nil
	_ = h.auditLog.Log(r.Context(), audit.AdminSessionRevoke, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"scope":                "all",
		"target":               "user_refresh_tokens",
		"access_tokens_ended":  accessEnded,
		"refresh_tokens_ended": refreshRevoked,
	})
	if !accessEnded || !refreshRevoked {
		httputil.WriteJSON(w, http.StatusInternalServerError, map[string]any{
			"error":                "revoke_all_incomplete",
			"access_tokens_ended":  accessEnded,
			"refresh_tokens_ended": refreshRevoked,
		})
		return
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"status":               "all_sessions_revoked",
		"access_tokens_ended":  true,
		"refresh_tokens_ended": true,
	})
}

// ========== Audit Log ==========

// auditEntryView is the response projection of an audit row.
//
// FingerprintHash is deliberately absent. It is an HMAC of a device
// fingerprint, so it correlates events across accounts and across users; an
// operator investigating an event needs DeviceID, which identifies the same
// device without being a cross-account correlator.
//
// RiskScore is a hardcoded per-event-type severity tag, not a computed score.
// Treat it as an opaque label: values are not comparable between event types
// and may change as the event catalog grows.
type auditEntryView struct {
	ID        string                 `json:"id"`
	Timestamp time.Time              `json:"timestamp"`
	EventType string                 `json:"event_type"`
	UserID    string                 `json:"user_id,omitempty"`
	ClientID  string                 `json:"client_id,omitempty"`
	IP        string                 `json:"ip,omitempty"`
	UserAgent string                 `json:"user_agent,omitempty"`
	DeviceID  string                 `json:"device_id,omitempty"`
	Metadata  map[string]interface{} `json:"metadata,omitempty"`
	RiskScore int                    `json:"risk_score"`
}

// callerMayReadTheAdminRoster reports whether the request's admin holds the
// permission that governs the admin plane.
//
// No admin on the context means no, not yes. A handler reached without the
// session middleware has no caller to check, and the only two ways that
// happens are a wiring mistake and a test driving the handler directly;
// neither is an argument for handing over the roster.
func callerMayReadTheAdminRoster(r *http.Request) bool {
	admin := GetAdmin(r.Context())
	if admin == nil {
		return false
	}
	return rbac.HasPermission(rbac.Role(admin.Role), rbac.AdminsManage)
}

// QueryAudit handles GET /admin/audit.
//
// Pagination shares parsePagination with the other admin list endpoints, so one
// default (50) and one cap (maxListLimit) apply across the whole gateway.
//
// A caller without admins:manage is served the user-plane trail only; the
// admin-plane rows are excluded in the store, and the comment on the exclusion
// below says why they are roster material.
//
// total is the number of entries in the returned window: repository.AuditFilter
// has no counterpart that counts matches without returning them. The key is
// fixed here so that adding a true filtered count later changes a value, not the
// response shape.
func (h *Handler) QueryAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, offset := parsePagination(r)
	filter := repository.AuditFilter{
		UserID:    q.Get("user_id"),
		EventType: q.Get("event_type"),
		Limit:     limit,
		Offset:    offset,
	}

	if v := q.Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			filter.Since = &t
		}
	}
	if v := q.Get("until"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			filter.Until = &t
		}
	}
	// min_risk_score selects on the internal/audit severity scale: 0 routine,
	// 25 notable, 50 elevated, 75 serious, 100 critical. A value that does not
	// parse, or one below the scale, leaves the predicate off rather than
	// landing on some other threshold -- the same shape as since and until
	// above, and for the same reason: a filter that silently becomes a
	// different filter gives a wrong answer rather than no answer.
	if v := q.Get("min_risk_score"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			filter.MinRiskScore = n
		}
	}
	// The admin plane is roster material here too, so a caller who may not read
	// the roster does not get it back out of the trail.
	//
	// GET /admin/sessions is gated on admins:manage, not on the viewer-tier
	// sessions:list it used to take, because the live roster of who administers
	// the deployment is reconnaissance for an attacker holding a lower-tier
	// admin session. This route is gated on audit:read, which viewer holds, and
	// the admin-plane rows in the trail are a superset of what that other gate
	// denies: admin_login carries every admin's id, source address, user agent,
	// username and role, admin_account_create carries the created admin's
	// username and role, admin_authz_denied carries the refused admin's role,
	// and admin_session_rejected enumerates admin ids against the paths they
	// were refused. Historical rather than live, and with the role attached.
	//
	// Withholding the rows rather than refusing the request, because an auditor
	// or an on-call responder is exactly who the viewer tier is for and the
	// user-plane trail is what they are there to read. Refusing on the event
	// type would also have covered only the request that names one: an
	// unfiltered GET /admin/audit returns the same rows mixed into the page.
	//
	// The exclusion goes into the filter and not over the result, so that the
	// limit still counts rows the caller receives; repository.AuditFilter
	// carries the arithmetic.
	if !callerMayReadTheAdminRoster(r) {
		filter.ExcludeEventTypePrefixes = audit.AdminPlaneEventPrefixes()
	}

	entries, err := h.auditRepo.Query(r.Context(), filter)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	// The admin's id also reaches user-plane rows: an erasure started from
	// DELETE /admin/users/{id} writes account_erased with deleted_by
	// "admin:<id>" (migration 046), a class nothing above withholds. For a
	// caller who may not read the roster the id is cut to "admin"; the row,
	// and the fact that an operator erased the account, stay (V42C-20).
	mayReadRoster := callerMayReadTheAdminRoster(r)
	views := make([]auditEntryView, 0, len(entries))
	for _, e := range entries {
		metadata := e.Metadata
		if !mayReadRoster {
			metadata = withoutAdminActorIDs(metadata)
		}
		views = append(views, auditEntryView{
			ID:        e.ID,
			Timestamp: e.Timestamp,
			EventType: e.EventType,
			UserID:    e.UserID,
			ClientID:  e.ClientID,
			IP:        e.IP,
			UserAgent: e.UserAgent,
			DeviceID:  e.DeviceID,
			Metadata:  metadata,
			RiskScore: e.RiskScore,
		})
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"entries": views,
		"total":   len(views),
		"limit":   limit,
		"offset":  offset,
	})
}

// adminActorPrefix marks a metadata value naming the admin who acted, as
// DeleteUser passes it to the erasure function: "admin:<admin id>".
const adminActorPrefix = "admin:"

// withoutAdminActorIDs returns md with every "admin:<id>" string value cut to
// "admin". md itself is not changed; a map without such a value is returned
// as is.
func withoutAdminActorIDs(md map[string]interface{}) map[string]interface{} {
	var out map[string]interface{}
	for k, v := range md {
		str, ok := v.(string)
		if !ok || !strings.HasPrefix(str, adminActorPrefix) || len(str) == len(adminActorPrefix) {
			continue
		}
		if out == nil {
			out = make(map[string]interface{}, len(md))
			for k2, v2 := range md {
				out[k2] = v2
			}
		}
		out[k] = "admin"
	}
	if out == nil {
		return md
	}
	return out
}

// ========== Client Management ==========

// clientView is the response projection of a service client. SecretHash is the
// argon2id hash of the client secret and is never projected: GET on a client
// must not hand an operator's browser offline-crackable credential material.
type clientView struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Role         string    `json:"role"`
	Scopes       []string  `json:"scopes"`
	RedirectURIs []string  `json:"redirect_uris"`
	Active       bool      `json:"active"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func toClientView(c *model.Client) clientView {
	scopes := c.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	redirects := c.RedirectURIs
	if redirects == nil {
		redirects = []string{}
	}
	return clientView{
		ID:           c.ID,
		Name:         c.Name,
		Role:         c.Role,
		Scopes:       scopes,
		RedirectURIs: redirects,
		Active:       c.Active,
		CreatedAt:    c.CreatedAt,
		UpdatedAt:    c.UpdatedAt,
	}
}

// ListClients handles GET /admin/clients.
func (h *Handler) ListClients(w http.ResponseWriter, r *http.Request) {
	clients, err := h.clients.List(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	views := make([]clientView, 0, len(clients))
	for _, c := range clients {
		views = append(views, toClientView(c))
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"clients": views,
		"total":   len(views),
	})
}

// GetClient handles GET /admin/clients/{id}.
func (h *Handler) GetClient(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_id")
		return
	}

	client, err := h.clients.GetByID(r.Context(), id)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if client == nil {
		httputil.WriteError(w, http.StatusNotFound, "client_not_found")
		return
	}

	httputil.WriteJSON(w, http.StatusOK, toClientView(client))
}

// CreateClient handles POST /admin/clients.
func (h *Handler) CreateClient(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string   `json:"name"`
		Role         string   `json:"role"`
		Scopes       []string `json:"scopes"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if req.Name == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_name")
		return
	}
	// The role goes straight into the token's roles claim. The seed path has always
	// refused an empty one. Scopes are not validated against a list on purpose: the
	// vocabulary is open, because a relying party defines its own.
	if req.Role == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_role")
		return
	}
	// The role is signed into the roles claim of every token the client is
	// issued, and this route accepted any string for it, super_admin included.
	// It is the admin plane, which may grant capability scopes, but a role name
	// outside the client vocabulary is not a capability: it is a claim relying
	// parties authorize on and nothing here defines.
	if !seed.IsValidClientRole(req.Role) {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_role")
		return
	}

	id, err := vaultcrypto.RandomUUID()
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	secretBytes, err := vaultcrypto.RandomBytes(32)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	secret := hex.EncodeToString(secretBytes)
	secretHash, err := vaultcrypto.HashPassword(secret)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	now := time.Now()
	client := &model.Client{
		ID:           id,
		Name:         req.Name,
		SecretHash:   secretHash,
		Role:         req.Role,
		Scopes:       req.Scopes,
		RedirectURIs: req.RedirectURIs,
		Active:       true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := h.clients.Create(r.Context(), client); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	admin := GetAdmin(r.Context())
	_ = h.auditLog.Log(r.Context(), audit.AdminClientCreate, admin.ID, id, r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"client_name": req.Name,
		"role":        req.Role,
		"scopes":      req.Scopes,
	})

	httputil.WriteJSON(w, http.StatusCreated, map[string]string{
		"id":     id,
		"name":   req.Name,
		"secret": secret,
	})
}

// RevokeClient handles POST /admin/clients/{id}/revoke.
func (h *Handler) RevokeClient(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_id")
		return
	}

	if err := h.clients.Deactivate(r.Context(), id); err != nil {
		if errors.Is(err, repository.ErrClientNotFound) {
			httputil.WriteError(w, http.StatusNotFound, "client_not_found")
			return
		}
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	admin := GetAdmin(r.Context())
	_ = h.auditLog.Log(r.Context(), audit.AdminClientRevoke, admin.ID, id, r.RemoteAddr, r.UserAgent(), "", "", nil)

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// RotateClientSecret handles POST /admin/clients/{id}/rotate.
func (h *Handler) RotateClientSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_id")
		return
	}

	client, err := h.clients.GetByID(r.Context(), id)
	if err != nil || client == nil {
		httputil.WriteError(w, http.StatusNotFound, "client_not_found")
		return
	}

	secretBytes, err := vaultcrypto.RandomBytes(32)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	secret := hex.EncodeToString(secretBytes)
	secretHash, err := vaultcrypto.HashPassword(secret)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	// The hash alone, and only while the client is still active: a revoke that
	// committed after the read above stands, and the rotation is refused rather
	// than handing out a secret for a client that is no longer live.
	if err := h.clients.RotateSecret(r.Context(), id, secretHash); err != nil {
		if errors.Is(err, repository.ErrClientInactive) {
			httputil.WriteError(w, http.StatusConflict, "client_not_active")
			return
		}
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	admin := GetAdmin(r.Context())
	_ = h.auditLog.Log(r.Context(), audit.AdminClientRotate, admin.ID, id, r.RemoteAddr, r.UserAgent(), "", "", nil)

	httputil.WriteJSON(w, http.StatusOK, map[string]string{
		"status": "rotated",
		"secret": secret,
	})
}

// ========== Config Management ==========

// redactedConfigKeys are auth.admin_config entries that hold credential
// material rather than operator-facing runtime configuration. admin_token_hash
// is the Argon2id hash of the CLI admin token, written to this table by
// InitAdminToken and rotate-admin-token. GET /admin/config is a ConfigRead
// (viewer-tier) route, so returning the whole table would hand a read-only
// admin an offline-crackable hash of a privileged credential — the same class
// of secret clientView and adminView are careful never to project. The row is
// left in place (the CLI reads it directly); it is stripped from the response.
var redactedConfigKeys = map[string]bool{
	"admin_token_hash": true,
}

// GetConfig handles GET /admin/config. entries is a key/value object, not a
// list, so it carries no list envelope; an empty store is an empty object
// rather than null. Credential-bearing keys (see redactedConfigKeys) are
// stripped so a viewer-tier reader never receives them.
func (h *Handler) GetConfig(w http.ResponseWriter, r *http.Request) {
	entries, err := h.adminConfig.List(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if entries == nil {
		entries = map[string]string{}
	}
	for k := range redactedConfigKeys {
		delete(entries, k)
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// internalConfigKeys are the auth.admin_config rows vault42 keeps for itself.
// They share a table with operator-facing entries for historical reasons and
// are not configuration: each one is read at boot by a control that trusts it.
//
//   - admin_token_hash: the Argon2id hash of the CLI admin token
//     (internal/cli). Writing it hands CLI authority to whoever chose the hash.
//   - hmac_secret_fingerprint: the cross-plane HMAC agreement record
//     (internal/config/crossplane.go). Overwriting it makes the vault and the
//     gateway both refuse to start, with a message that blames a re-keyed
//     secret; deleting it disarms the check.
//   - first_admin_bootstrapped_at: the once-only bootstrap marker
//     (EnsureFirstAdmin). Deleting it is half of reopening first boot.
//
// PUT and DELETE /admin/config/{key} used to accept any key that matched a
// shape (PUT) or any string at all (DELETE), so a config:write session could do
// all three. They are refused here before the allowlist is consulted, so an
// operator-supplied allowlist cannot name them back in. Migration 050 holds the
// same line against a direct write by vault_app.
var internalConfigKeys = map[string]bool{
	"admin_token_hash":        true,
	config.HMACFingerprintKey: true,
	firstAdminMarkerKey:       true,
}

// defaultConfigKeyAllowlist is what the config write routes accept when
// ADMIN_GW_CONFIG_KEY_ALLOWLIST is unset: the "ops." namespace. No vault42
// component reads behavior from auth.admin_config, so an entry here is an
// operator's own note or flag; a namespace keeps those apart from any key a
// later release starts keeping for itself.
var defaultConfigKeyAllowlist = []string{"ops.*"}

// configKeyWritable reports whether key may be written or deleted through the
// API: well-formed, not internal, and on the allowlist.
func (h *Handler) configKeyWritable(key string) (reason string, ok bool) {
	if !configKeyPattern.MatchString(key) {
		return "invalid_key_format", false
	}
	if internalConfigKeys[key] {
		return "reserved_key", false
	}
	allowed := h.configKeys
	if allowed == nil {
		allowed = defaultConfigKeyAllowlist
	}
	for _, entry := range allowed {
		if prefix, isPrefix := strings.CutSuffix(entry, "*"); isPrefix {
			if prefix != "" && strings.HasPrefix(key, prefix) {
				return "", true
			}
			continue
		}
		if entry == key {
			return "", true
		}
	}
	return "key_not_allowed", false
}

// refuseConfigKey answers a config write the key policy refused, and records
// it. A refused attempt on an internal key is the event worth having: it is
// somebody with config:write reaching for a boot-critical row.
func (h *Handler) refuseConfigKey(w http.ResponseWriter, r *http.Request, key, reason, action string) {
	if reason == "invalid_key_format" {
		httputil.WriteError(w, http.StatusBadRequest, reason)
		return
	}
	if admin := GetAdmin(r.Context()); admin != nil {
		_ = h.auditLog.Log(r.Context(), audit.AdminConfigChange, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
			"config_key": key,
			"action":     action,
			"refused":    reason,
		})
	}
	httputil.WriteError(w, http.StatusForbidden, reason)
}

// UpdateConfig handles PUT /admin/config/{key}.
func (h *Handler) UpdateConfig(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if key == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_key")
		return
	}

	// Shape, then the internal keys, then the operator allowlist.
	if reason, ok := h.configKeyWritable(key); !ok {
		h.refuseConfigKey(w, r, key, reason, "set")
		return
	}

	var req struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	if err := h.adminConfig.Set(r.Context(), key, req.Value); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	admin := GetAdmin(r.Context())
	_ = h.auditLog.Log(r.Context(), audit.AdminConfigChange, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"config_key": key,
	})

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "updated", "key": key})
}

// DeleteConfig handles DELETE /admin/config/{key}.
func (h *Handler) DeleteConfig(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if key == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_key")
		return
	}

	// The same policy as PUT. This route had no key validation of any kind, so
	// it deleted hmac_secret_fingerprint and first_admin_bootstrapped_at, and
	// answered 200 "deleted" for strings that could never have been keys.
	if reason, ok := h.configKeyWritable(key); !ok {
		h.refuseConfigKey(w, r, key, reason, "delete")
		return
	}

	if err := h.adminConfig.Delete(r.Context(), key); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	admin := GetAdmin(r.Context())
	_ = h.auditLog.Log(r.Context(), audit.AdminConfigChange, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"config_key": key,
		"action":     "delete",
	})

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "deleted", "key": key})
}

// ========== Metrics ==========

// GetMetrics handles GET /admin/metrics.
func (h *Handler) GetMetrics(w http.ResponseWriter, r *http.Request) {
	// Proxy to the main vault's metrics if available, or expose admin-specific metrics
	httputil.WriteJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"note":   "Admin-specific metrics not yet implemented",
	})
}

// ========== Admin User Management ==========

// ListAdmins handles GET /admin/admins.
// Results are paginated via enforced limit/offset query params (default 50,
// max 100) to bound the response size of an unbounded admin-user set.
func (h *Handler) ListAdmins(w http.ResponseWriter, r *http.Request) {
	admins, err := h.admins.List(r.Context())
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	limit, offset := parsePagination(r)
	total := len(admins)
	admins = paginate(admins, limit, offset)

	type adminView struct {
		ID          string     `json:"id"`
		Username    string     `json:"username"`
		Role        string     `json:"role"`
		TOTP        bool       `json:"totp_configured"`
		LockedUntil *time.Time `json:"locked_until,omitempty"`
		LastLoginAt *time.Time `json:"last_login_at,omitempty"`
		CreatedAt   time.Time  `json:"created_at"`
		CreatedBy   string     `json:"created_by,omitempty"`
	}

	views := make([]adminView, 0, len(admins))
	for _, a := range admins {
		views = append(views, adminView{
			ID:          a.ID,
			Username:    a.Username,
			Role:        a.Role,
			TOTP:        a.TOTPVerified,
			LockedUntil: a.LockedUntil,
			LastLoginAt: a.LastLoginAt,
			CreatedAt:   a.CreatedAt,
			CreatedBy:   a.CreatedBy,
		})
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"admins": views,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

// adminUsernameRe is what an admin username may be (V42C-20). Anything went:
// a newline reached the process log through the boot and failure lines, and
// '?', '#', '&' or ':' rewrote the otpauth URI TOTP setup builds from the name.
// Letters, digits and . _ @ -, starting with a letter or digit, 1 to 64 bytes.
var adminUsernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// CreateAdmin handles POST /admin/admins.
func (h *Handler) CreateAdmin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	if req.Username == "" || req.Password == "" || req.Role == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_fields")
		return
	}

	if !adminUsernameRe.MatchString(req.Username) {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_username")
		return
	}

	if !rbac.IsValidRole(req.Role) {
		httputil.WriteError(w, http.StatusBadRequest, "invalid_role")
		return
	}

	// Password minimum length for admin accounts, shared with ChangePassword.
	if len(req.Password) < minAdminPasswordLen {
		httputil.WriteError(w, http.StatusBadRequest, "password_too_short")
		return
	}

	// Check for existing username
	existing, err := h.admins.GetByUsername(r.Context(), req.Username)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if existing != nil {
		httputil.WriteError(w, http.StatusConflict, "username_exists")
		return
	}

	id, err := vaultcrypto.RandomUUID()
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	hash, err := vaultcrypto.HashPassword(req.Password, h.pepper)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	creator := GetAdmin(r.Context())
	now := time.Now()
	admin := &model.AdminUser{
		ID:           id,
		Username:     req.Username,
		PasswordHash: hash,
		Role:         req.Role,
		CreatedAt:    now,
		UpdatedAt:    now,
		CreatedBy:    creator.ID,
	}

	if err := h.admins.Create(r.Context(), admin); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	_ = h.auditLog.Log(r.Context(), audit.AdminAccountCreate, creator.ID, id, r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"new_admin_id":       id,
		"new_admin_username": req.Username,
		"new_admin_role":     req.Role,
	})

	httputil.WriteJSON(w, http.StatusCreated, map[string]string{
		"id":       id,
		"username": req.Username,
		"role":     req.Role,
	})
}

// UnlockAdmin handles POST /admin/admins/{id}/unlock. It clears the
// failed-login counter and the lock it set.
//
// The lock is written by AuthHandler.handleFailedLogin and nothing in the API
// could lift it: a locked admin cannot log in to reset their own counter, so an
// account somebody kept locked from another client certificate stayed locked
// until its window ran out or an operator reached for SQL. The lock is still
// the per-account brake AR-8 leans on; this is the way out of it that does not
// need the database.
//
// An unknown id is 404 rather than a 200 that audits an unlock of nobody.
func (h *Handler) UnlockAdmin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_id")
		return
	}

	target, err := h.admins.GetByID(r.Context(), id)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if target == nil {
		httputil.WriteError(w, http.StatusNotFound, "admin_not_found")
		return
	}

	if err := h.admins.ResetFailedLogin(r.Context(), id); err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	actor := GetAdmin(r.Context())
	_ = h.auditLog.Log(r.Context(), audit.AdminAccountUnlock, actor.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"unlocked_admin_id":       id,
		"unlocked_admin_username": target.Username,
	})

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "unlocked", "id": id})
}

// RevokeAdminSessions handles POST /admin/admins/{id}/sessions/revoke.
//
// It signs one admin out everywhere and leaves the account alone: the answer to
// a stolen admin session or a lost laptop, for which the only lever used to be
// deleting the account (V42C-3). POST /admin/sessions/revoke-all is the control
// for users and does not touch admin sessions.
//
// On the caller's own id the session making the request survives, so an admin
// can end their other sessions without losing the one they are working in.
func (h *Handler) RevokeAdminSessions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_id")
		return
	}

	target, err := h.admins.GetByID(r.Context(), id)
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if target == nil {
		httputil.WriteError(w, http.StatusNotFound, "admin_not_found")
		return
	}

	// From here on the row's own id: the path may spell the same UUID in upper
	// case, and that one is not equal to the caller's.
	id = target.ID

	actor := GetAdmin(r.Context())
	keptCurrent := actor.ID == id
	if keptCurrent {
		err = revokeAdminSessionsExcept(r.Context(), h.sessions, id, GetSession(r.Context()))
	} else {
		err = h.sessions.RevokeAllForAdmin(r.Context(), id)
	}

	outcome := "revoked"
	if err != nil {
		// Audited as well: a containment action that did not contain is the
		// row somebody has to see.
		outcome = "failed"
		log.Printf("admin-gateway: sessions of admin %s NOT revoked: %v", id, err) // #nosec G706 -- id is the stored row's UUID, not the path value
	}
	_ = h.auditLog.Log(r.Context(), audit.AdminSessionRevoke, actor.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
		"scope":                 "admin",
		"target":                "admin_sessions",
		"target_admin_id":       id,
		"target_admin_username": target.Username,
		"current_session_kept":  keptCurrent,
		"outcome":               outcome,
	})
	if err != nil {
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"status":               "sessions_revoked",
		"id":                   id,
		"current_session_kept": keptCurrent,
	})
}

// sameUUID compares two ids the way PostgreSQL does, which takes a UUID in any
// case, in braces and with the hyphens left out or moved.
func sameUUID(a, b string) bool {
	x, okX := parseUUID(a)
	y, okY := parseUUID(b)
	if !okX || !okY {
		return a == b
	}
	return x == y
}

func parseUUID(s string) (id [16]byte, ok bool) {
	b, err := hex.DecodeString(strings.NewReplacer("-", "", "{", "", "}", "").Replace(s))
	if err != nil || len(b) != len(id) {
		return id, false
	}
	return [16]byte(b), true
}

// RevokeAdmin handles POST /admin/admins/{id}/revoke.
func (h *Handler) RevokeAdmin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		httputil.WriteError(w, http.StatusBadRequest, "missing_id")
		return
	}

	actor := GetAdmin(r.Context())

	// Prevent self-revocation
	if sameUUID(actor.ID, id) {
		httputil.WriteError(w, http.StatusBadRequest, "cannot_revoke_self")
		return
	}

	// Audited on the way out. A failed revoke is the event an operator most
	// needs to see: this route is the only containment lever there is, so a
	// 500 here means a compromised account is still live and nothing else
	// can stop it. Returning before the audit call left no trace at all.
	failed := func(err error) {
		_ = h.auditLog.Log(r.Context(), audit.AdminAccountRevoke, actor.ID, id, r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
			"revoked_admin_id": id,
			"outcome":          "failed",
			"error":            err.Error(),
		})
		httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
	}

	// Read the row before deleting it. 042 makes created_by ON DELETE SET NULL,
	// so revoking a creator nulls that column on every account it opened; this
	// is where the answer to "who authorized this account" is preserved. A read
	// failure stops the revoke: without the row the check on the caller's own
	// account is not complete. A missing row is left to Revoke, which answers it.
	target, err := h.admins.GetByID(r.Context(), id)
	if err != nil {
		failed(err)
		return
	}
	var revokedCreatedBy string
	if target != nil {
		// Again on the row's own id, which is the database's reading of the path.
		if target.ID == actor.ID {
			httputil.WriteError(w, http.StatusBadRequest, "cannot_revoke_self")
			return
		}
		revokedCreatedBy = target.CreatedBy
	}

	// Revoke admin first — sessions CASCADE delete via FK.
	// This eliminates the race window where an in-flight request could
	// pass SessionAuth between session revoke and admin revoke.
	if err := h.admins.Revoke(r.Context(), id); err != nil {
		if errors.Is(err, repository.ErrAdminNotFound) {
			httputil.WriteError(w, http.StatusNotFound, "admin_not_found")
			return
		}
		failed(err)
		return
	}

	meta := map[string]interface{}{
		"revoked_admin_id": id,
		"outcome":          "revoked",
	}
	if revokedCreatedBy != "" {
		meta["revoked_admin_created_by"] = revokedCreatedBy
	}
	_ = h.auditLog.Log(r.Context(), audit.AdminAccountRevoke, actor.ID, id, r.RemoteAddr, r.UserAgent(), "", "", meta)

	httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}
