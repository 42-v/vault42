// Package adminapi provides the admin gateway HTTP handlers, middleware, and
// server-rendered frontend for The Vault's RBAC admin interface.
package adminapi

import (
	"context"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/42-v/vault42/internal/audit"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/httputil"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/rbac"
	"github.com/42-v/vault42/internal/repository"
)

type ctxKey string

const (
	adminSessionKey ctxKey = "admin_session"
	adminUserKey    ctxKey = "admin_user"
)

// auditFieldMax bounds a caller-chosen string (a request path, a username) in
// the metadata of an audit row the gateway writes before anyone is
// authenticated, or for an admin who was refused. The path was stored whole,
// and the server accepts 1 MiB of request line and headers, so each rejected
// request could add up to 1 MiB to an append-only table in the vault's own
// database. A few hundred bytes still say which route was probed.
const auditFieldMax = 256

// auditClamp cuts s to auditFieldMax bytes, on a UTF-8 boundary, and marks the
// cut so a reader of the trail can tell the value was longer.
func auditClamp(s string) string {
	if len(s) <= auditFieldMax {
		return s
	}
	cut := auditFieldMax
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...(truncated)"
}

// proxyHeaders are HTTP headers that indicate a request was relayed through a proxy.
// The admin gateway rejects any request carrying these headers to ensure only
// direct local connections are accepted. Every X-Forwarded-* header is refused
// as well (proxyHeaderPrefix), which is what docs/admin-gateway.md promises;
// the list used to hold three of that family by name, so X-Forwarded-Port,
// X-Forwarded-Server and the rest went through (V42C-20).
var proxyHeaders = []string{
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"Via",
	"Forwarded",
	"X-Real-IP",
}

// proxyHeaderPrefix is the canonical prefix of the X-Forwarded-* family.
const proxyHeaderPrefix = "X-Forwarded-"

// proxyHeaderIn names the first proxy header r carries, or "". A header that
// is present with an empty value counts: its presence is the relay's mark.
func proxyHeaderIn(r *http.Request) string {
	for _, h := range proxyHeaders {
		if _, ok := r.Header[http.CanonicalHeaderKey(h)]; ok {
			return h
		}
	}
	for name := range r.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(name), proxyHeaderPrefix) {
			return name
		}
	}
	return ""
}

// killswitchPrefix is the panic sentinel that Recovery must not catch.
const killswitchPrefix = "KILLSWITCH: "

// LocalOnly middleware rejects any request where RemoteAddr is not a loopback address.
// This is layer 4 of the 6-layer local-only enforcement (on top of bind address,
// hostNetwork, and mTLS).
//
// When killswitch is enabled (default), a non-loopback request triggers a panic
// that crashes the pod — a hard crash signals a security breach and triggers
// CrashLoopBackOff for immediate visibility. When disabled (dev mode), it returns 403.
func LocalOnly(killswitch bool, auditRepo repository.AuditRepository) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}

			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				// The masked network, not the address: the audit entry written
				// immediately below carries the whole one, and docs/PRIVACY.md
				// inventories the audit store as the place that holds it. The
				// same split the proxy-header line at the bottom of this file
				// already makes.
				log.Printf("CRITICAL admin-gateway: non-loopback connection from %s (UA: %s)", // #nosec G706 — masked network, and the user agent is encoded
					httputil.ObfuscatedIP(r.RemoteAddr), httputil.SafeLogValue(r.UserAgent()))

				// Best-effort audit entry
				if auditRepo != nil {
					entry := &model.AuditEntry{
						EventType: audit.AdminKillswitchTriggered,
						IP:        r.RemoteAddr,
						UserAgent: r.UserAgent(),
						RiskScore: audit.Severity(audit.AdminKillswitchTriggered),
						Metadata: map[string]interface{}{
							"method": r.Method,
							"path":   auditClamp(r.URL.Path),
						},
					}
					if id, idErr := vaultcrypto.RandomUUID(); idErr == nil {
						entry.ID = id
					}
					entry.Timestamp = time.Now()
					_ = auditRepo.Insert(r.Context(), entry)
				}

				if killswitch {
					panic(killswitchPrefix + "admin-gateway received request from non-local source: " + httputil.SafeLogValue(host))
				}

				httputil.WriteError(w, http.StatusForbidden, "local_only")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RejectProxyHeaders middleware rejects requests containing proxy relay headers.
// This is layer 6 of the local-only enforcement — even if a reverse proxy somehow
// reaches the gateway, requests with these headers are rejected.
func RejectProxyHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := proxyHeaderIn(r); h != "" {
			log.Printf("admin-gateway: rejected request with proxy header %s from %s", auditClamp(strconv.Quote(h)), httputil.ObfuscatedIP(r.RemoteAddr)) // #nosec G706 -- quoted header name and a masked network, never a full address
			httputil.WriteError(w, http.StatusForbidden, "proxy_not_allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SessionAuth middleware validates admin session tokens from the Authorization
// header. It looks up the session by SHA-256 hash, checks expiry and revocation,
// and loads the admin user into context. Each token or session validity failure
// (missing or malformed Authorization header, an unknown, revoked or expired
// session, or a session whose admin no longer exists) is written to the
// append-only audit log as an admin_session_rejected event naming the reason
// (ASVS V16.3.2): the rejection is enforced regardless, and the record is what
// makes session-token replay and bogus-token probing detectable after the fact.
// auditLog may be nil, in which case the rejection is still enforced but not
// recorded; the wired gateway always supplies one.
//
// rejections, when not nil, caps how many of those rows one source can cause
// per window. Past the cap the request is still refused, with 429
// rate_limited, and no row is written: every rejection was a row, a caller
// with a client certificate needs no account to cause one, and a loop of them
// was a way to fill the database the whole product runs on. The router passes
// a limiter of its own; nil (tests that build the middleware directly) records
// every rejection.
//
//nolint:gocognit // explicit branches for token-format check, hash lookup, expiry, revocation, killswitch — security boundary; flat is clearer than helpers
func SessionAuth(sessions repository.AdminSessionRepository, admins repository.AdminUserRepository, auditLog *audit.Logger, rejections *LoginRateLimit) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// reject records an admin_session_rejected audit event naming the
			// reason (when a logger is wired) and answers 401. It covers the
			// token and session validity failures only; the 2fa_required
			// policy gate below applies to an already-valid session and keeps
			// its own handling.
			// actorID is the admin the looked-up session belongs to, or empty
			// when the token never resolved to a row. A canceled request
			// context must not erase the row: the client that is probing can
			// drop the connection the instant the gateway starts handling it.
			reject := func(reason, actorID string) {
				if rejections != nil && !rejections.allow(r) {
					httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited")
					return
				}
				if auditLog != nil {
					_ = auditLog.Log(context.WithoutCancel(r.Context()), audit.AdminSessionRejected, actorID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
						"reason": reason,
						"method": r.Method,
						"path":   auditClamp(r.URL.Path),
					})
				}
				httputil.WriteError(w, http.StatusUnauthorized, reason)
			}

			auth := r.Header.Get("Authorization")
			if auth == "" {
				reject("missing_authorization", "")
				return
			}

			parts := strings.SplitN(auth, " ", 2)
			if len(parts) != 2 || parts[0] != "Bearer" {
				reject("invalid_authorization", "")
				return
			}

			token := parts[1]
			if len(token) == 0 || len(token) > 256 {
				reject("invalid_token", "")
				return
			}

			hash := hashSessionToken(token)
			session, err := sessions.GetByTokenHash(r.Context(), hash)
			if err != nil || session == nil {
				reject("invalid_session", "")
				return
			}

			if session.Revoked {
				reject("session_revoked", session.AdminID)
				return
			}

			if time.Now().After(session.ExpiresAt) {
				reject("session_expired", session.AdminID)
				return
			}

			admin, err := admins.GetByID(r.Context(), session.AdminID)
			if err != nil || admin == nil {
				reject("admin_not_found", session.AdminID)
				return
			}

			// locked_until is not checked here. Its only writer is the failed-login
			// counter, so it says someone guessed at this username, not that the session
			// is suspect. Enforcing it let anyone with a client certificate throw out a
			// super_admin mid-incident with five bad passwords. It stops new logins, in
			// Login; a session is ended by revoking it.

			// Require 2FA to be set up and verified for all admin users
			if !admin.TOTPVerified {
				// Allow access to TOTP setup/verify endpoints only
				if !isTOTPSetupPath(r.URL.Path) {
					httputil.WriteError(w, http.StatusForbidden, "2fa_required")
					return
				}
			}

			// Through the exported setters rather than context.WithValue here.
			// They were the only writers a test could reach, so every fixture in
			// the tree built its admin context with WithAdmin while the
			// middleware built its own beside them; a change to either key would
			// have left RBACCheck reading nil in production and every test green.
			next.ServeHTTP(w, r.WithContext(WithAdmin(WithSession(r.Context(), session), admin)))
		})
	}
}

// isTOTPSetupPath returns true for the paths an unenrolled session may reach:
// TOTP setup/verify, the TOTP setup UI page, and logout. Logout was refused with
// 2fa_required, so an admin who logged in and did not enroll could not end the
// session they had just been handed (V42C-20).
func isTOTPSetupPath(path string) bool {
	return path == "/admin/admins/me/totp/setup" || path == "/admin/admins/me/totp/verify" ||
		path == "/admin/ui/totp-setup" || path == "/admin/auth/logout"
}

// RBACCheck middleware enforces that the authenticated admin has the required
// permission. A permission denial is written to the append-only audit log as an
// admin_authz_denied event (ASVS V16.3.2): the decision is enforced regardless,
// and the record is what makes privilege-boundary probing detectable after the
// fact. auditLog may be nil, in which case the denial is enforced but not
// recorded — the wired gateway always supplies one.
func RBACCheck(perm rbac.Permission, auditLog *audit.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			admin := GetAdmin(r.Context())
			if admin == nil {
				httputil.WriteError(w, http.StatusUnauthorized, "unauthorized")
				return
			}

			if !rbac.HasPermission(rbac.Role(admin.Role), perm) {
				if auditLog != nil {
					_ = auditLog.Log(context.WithoutCancel(r.Context()), audit.AdminAuthzDenied, admin.ID, "", r.RemoteAddr, r.UserAgent(), "", "", map[string]interface{}{
						"role":       admin.Role,
						"permission": string(perm),
						"method":     r.Method,
						"path":       auditClamp(r.URL.Path),
					})
				}
				httputil.WriteError(w, http.StatusForbidden, "insufficient_permissions")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RecordMutation makes the state-changing admin routes fail closed on the
// audit trail: it writes an admin_request entry before the handler runs and
// refuses the request with 503 audit_unavailable when the entry does not land.
//
// Every handler behind it writes its own event, after the change, and discards
// the error. That order cannot fail closed -- by the time the store declines
// the row the key is rotated or the super_admin exists -- and it is how an
// admin could act with no trail at all. A row written first can refuse the
// action, so this is the one that is required (audit.Required: synchronous in
// either logger mode). The handler's event stays best-effort and stays the
// detailed one; if it is lost the failure is logged and counted, and this row
// still says who called what, from where.
//
// Safe methods pass straight through: a read changes nothing, and a row per
// page load would bury the trail. It sits inside SessionAuth and RBACCheck, so
// the admin is known and a refusal -- which those two record themselves --
// never reaches it. auditLog may be nil, as it may for its neighbors, in
// which case nothing is recorded and nothing is refused; the wired gateway
// always supplies one.
func RecordMutation(auditLog *audit.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if auditLog == nil || r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}
			meta := map[string]interface{}{
				"method": r.Method,
				"path":   auditClamp(r.URL.Path),
			}
			adminID := ""
			if admin := GetAdmin(r.Context()); admin != nil {
				adminID = admin.ID
				meta["role"] = admin.Role
			}
			// Detached for the reason reject above gives: the caller can drop
			// the connection, and that must not be a way to skip the row and
			// race the handler.
			if err := auditLog.Log(audit.Required(context.WithoutCancel(r.Context())), audit.AdminRequest, adminID, "", r.RemoteAddr, r.UserAgent(), "", "", meta); err != nil {
				httputil.WriteError(w, http.StatusServiceUnavailable, "audit_unavailable")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// GetSession extracts the admin session from context.
func GetSession(ctx context.Context) *model.AdminSession {
	s, _ := ctx.Value(adminSessionKey).(*model.AdminSession)
	return s
}

// GetAdmin extracts the admin user from context.
func GetAdmin(ctx context.Context) *model.AdminUser {
	u, _ := ctx.Value(adminUserKey).(*model.AdminUser)
	return u
}

// WithAdmin attaches an admin user to the context. [SessionAuth] calls it once a
// session resolves, and tests that drive handlers directly with a
// pre-authenticated admin call the same function, so the fixture and the
// deployment write the same key.
func WithAdmin(ctx context.Context, admin *model.AdminUser) context.Context {
	return context.WithValue(ctx, adminUserKey, admin)
}

// WithSession attaches an admin session to the context. Same role as
// [WithAdmin] but for the session value handlers read via [GetSession].
func WithSession(ctx context.Context, session *model.AdminSession) context.Context {
	return context.WithValue(ctx, adminSessionKey, session)
}

// MaxBody limits request body size.
func MaxBody(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			next.ServeHTTP(w, r)
		})
	}
}

// RequestID generates a unique request ID and adds it to the response headers.
// Never trusts client-supplied X-Request-ID — always generates a new one.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Strip any client-supplied request ID to prevent header injection
		r.Header.Del("X-Request-ID")
		id, err := vaultcrypto.RandomUUID()
		if err != nil {
			id = "00000000-0000-0000-0000-000000000000"
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r)
	})
}

// Recovery catches panics and returns 500. Killswitch panics are re-panicked
// to ensure the pod crashes — Recovery must never swallow a security breach signal.
func Recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				// Never recover from killswitch — let the pod crash
				if msg, ok := err.(string); ok && strings.HasPrefix(msg, killswitchPrefix) {
					panic(err)
				}
				log.Printf("admin-gateway: panic: %v", err)
				httputil.WriteError(w, http.StatusInternalServerError, "internal_error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// SecurityHeaders adds security headers to all responses.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "0")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// object-src and base-uri are declared, not inherited (ASVS V3.4.3):
		// base-uri has no default-src fallback, so without it an injected
		// <base> re-points every relative URL the admin UI resolves.
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; form-action 'self'; object-src 'none'; base-uri 'none'")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

// SameOriginJSON refuses a request that a page on another site could have made
// the browser send without asking first. Login is the one admin route that
// needs no bearer token, so an operator who holds the client certificate and
// the tunnel could be made to post to it by any page they had open: a
// text/plain form post needs no CORS preflight, and three of them locked the
// account and spent the login budget every source shares. The dashboard sends
// application/json from its own origin, which such a page cannot do without a
// preflight the gateway never answers. So the body has to be declared JSON, a
// browser that says the request is cross-site or same-site is refused, and an
// Origin header, when there is one, has to name this host. Non-browser clients
// send neither header and pass on the content type alone.
func SameOriginJSON(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			httputil.WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
			return
		}
		switch r.Header.Get("Sec-Fetch-Site") {
		case "", "same-origin", "none":
		default:
			httputil.WriteError(w, http.StatusForbidden, "cross_site_request")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
				httputil.WriteError(w, http.StatusForbidden, "cross_site_request")
				return
			}
		}
		next(w, r)
	}
}

// loginAttempt tracks login rate limiting state per IP.
type loginAttempt struct {
	count    int
	windowAt time.Time
}

// LoginRateLimit provides per-IP rate limiting for the login endpoint.
// Allows maxAttempts per window period. Independent of account lockout.
// SessionAuth uses a second instance to cap the rows its rejections write.
type LoginRateLimit struct {
	mu          sync.Mutex
	attempts    map[string]*loginAttempt
	maxAttempts int
	window      time.Duration
}

// NewLoginRateLimit creates a login rate limiter.
func NewLoginRateLimit(maxAttempts int, window time.Duration) *LoginRateLimit {
	return &LoginRateLimit{
		attempts:    make(map[string]*loginAttempt),
		maxAttempts: maxAttempts,
		window:      window,
	}
}

// Wrap wraps a handler with per-IP login rate limiting.
func (rl *LoginRateLimit) Wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !rl.allow(r) {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			log.Printf("admin-gateway: login rate limit exceeded for %s", httputil.SafeLogValue(host)) // #nosec G706 — sanitized
			httputil.WriteError(w, http.StatusTooManyRequests, "rate_limited")
			return
		}

		next(w, r)
	}
}

// allow counts one attempt from r's source and reports whether it is within
// the limit.
func (rl *LoginRateLimit) allow(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	a, ok := rl.attempts[host]
	if !ok || now.After(a.windowAt) {
		a = &loginAttempt{count: 0, windowAt: now.Add(rl.window)}
		rl.attempts[host] = a
	}
	a.count++
	return a.count <= rl.maxAttempts
}

// configKeyPattern validates config key names — alphanumeric, underscores, dots only.
var configKeyPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.]{0,63}$`)
