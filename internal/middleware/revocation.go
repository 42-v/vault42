package middleware

import (
	"net/http"
	"time"

	"github.com/42-v/vault42/internal/httputil"
	"github.com/42-v/vault42/internal/revocation"
)

// AccountOption configures ActiveAccount.
type AccountOption func(*accountOptions)

type accountOptions struct {
	allowErased bool
}

// AllowErasedAccount admits a token whose account has been tombstoned. It
// exists for DELETE /user/account alone, for the reason LiveAccount gives: the
// erasure cascade spans nine stores with no transaction, every step is
// idempotent, and re-running an interrupted erasure is the documented way to
// finish it. Everything else ActiveAccount checks still applies.
func AllowErasedAccount() AccountOption {
	return func(o *accountOptions) { o.allowErased = true }
}

// ActiveAccount refuses a request whose token outlived its account's
// permission to use it.
//
// Auth establishes that this server signed the token and that it has not
// expired. It cannot establish that the subject is still an account, still
// allowed to sign in, or has not signed out since, because none of that is in
// the token. So a banned user kept reading and writing for the rest of the
// access-token lifetime; the step-up window opened by POST /auth/confirm
// survived the logout and the sign-out-everywhere meant to end it; a
// 2fa_challenge minted with a password that was then changed still completed
// into a new session; and a client-credentials token, whose subject is a
// client and not a user at all, was admitted to every user route that happened
// not to look the user up.
//
// It must be chained after an Auth middleware, and it goes in front of every
// route that acts for a user. lookup is a revocation.AccountLookup: the cached
// one on ordinary routes, the uncached one where a revocation made by the admin
// gateway must not wait for the cache entry to expire.
//
// A bearer token is admitted when its subject is an account that is not
// erased, banned, disabled or locked by an operator, and the token was issued
// no earlier than the account's sessions_valid_after.
//
// A 2fa_challenge token is held to the last of those only. The rest is already
// decided, with its own answers, by AuthService.CompleteMFALogin, which re-reads
// the row before it issues anything; and a subject that resolves to no account
// has to reach the handler, because that is what a honeypot deployment's trap
// challenge is and answering it differently here would mark it. What nothing
// checked was whether the challenge predates a password change, a reset or a
// sign-out-everywhere, and that is the check this adds.
//
// It fails closed, and says so with a 503 rather than a 401: a lookup that
// errored has not learned that the token is bad, and a 401 would tell a client
// to throw away a session that is probably fine. Every route behind this needs
// the database to serve the request anyway, so no availability is being bought
// by guessing.
//
// A refusal is a 401 with the invalid_token challenge, whatever the reason. It
// is the answer an expired token gets, which is what this token now is, and it
// sends a well-behaved client to the refresh endpoint, where the account's
// actual state is reported by the code path that has always reported it.
func ActiveAccount(lookup revocation.AccountLookup, opts ...AccountOption) func(http.Handler) http.Handler {
	var o accountOptions
	for _, opt := range opts {
		opt(&o)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := GetClaims(r.Context())
			if claims == nil {
				httputil.WriteError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			state, err := lookup(r.Context(), claims.Subject)
			if err != nil {
				httputil.WriteError(w, http.StatusServiceUnavailable, "account_state_unavailable")
				return
			}

			var issuedAt time.Time
			if claims.IssuedAt != nil {
				issuedAt = claims.IssuedAt.Time
			}

			var refused bool
			if claims.TokenType == "2fa_challenge" {
				refused = state.Exists && state.SessionEnded(issuedAt)
			} else {
				if o.allowErased {
					state.Deleted = false
				}
				refused = state.Admits(issuedAt, time.Now()) != nil
			}
			if refused {
				httputil.WriteBearerError(w, http.StatusUnauthorized, "unauthorized", httputil.BearerChallenge{
					Error:       httputil.BearerErrInvalidToken,
					Description: "the token has been revoked",
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ActiveClient refuses a client-credentials token whose client has been
// revoked or deleted since the token was issued.
//
// POST /client/token refuses an inactive client, so revoking one stops it
// obtaining tokens. It did not stop the token it already held: POST /mint kept
// signing, POST /kms/unwrap kept releasing data-root keys and the service
// document store kept reading and writing for the remaining access-token
// lifetime, after the operator had been told the credential was cut off.
// Revocation is the containment action for a stolen client secret, so that
// interval is the one in which it matters.
//
// It must be chained after an Auth middleware, and belongs after RequireScope
// so that a token which could never have used the route is refused, and
// audited, the way it always was, without a lookup. A token with no client_id
// is not a client-credentials token and gets the 403 the handlers behind this
// already give it. Like ActiveAccount it fails closed with a 503.
//
// It takes RequireScope's options, and WithScopeRefusalAudit means here what it
// means there: a refusal in front of the handler is one the handler cannot
// record. POST /mint promises an audit row for every refused request, and a
// revoked credential still being tried is the row an operator most wants.
func ActiveClient(lookup revocation.ClientLookup, opts ...ScopeOption) func(http.Handler) http.Handler {
	var o scopeOptions
	for _, opt := range opts {
		opt(&o)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := GetClaims(r.Context())
			if claims == nil {
				httputil.WriteBearerError(w, http.StatusUnauthorized, "unauthorized", httputil.BearerChallenge{})
				return
			}
			if claims.ClientID == "" {
				o.recordRefusal(r, claims, "client_credentials_required", "")
				httputil.WriteError(w, http.StatusForbidden, "client_credentials_required")
				return
			}
			active, err := lookup(r.Context(), claims.ClientID)
			if err != nil {
				httputil.WriteError(w, http.StatusServiceUnavailable, "client_state_unavailable")
				return
			}
			if !active {
				o.recordRefusal(r, claims, "client_revoked", "")
				httputil.WriteBearerError(w, http.StatusUnauthorized, "unauthorized", httputil.BearerChallenge{
					Error:       httputil.BearerErrInvalidToken,
					Description: "the token has been revoked",
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
