package handler

import (
	"context"
	"net/http"
	"net/url"
	"regexp"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
)

// V42C-16. The browser leg of the social login carried nothing the app could
// check: the callback redirect handed the app a one-time code in the fragment,
// and the app exchanged whatever code it found there. A client SDK now binds
// its own flow, with two optional parameters on GET /auth/oauth2/authorize:
//
//   - app_state: an opaque value the app generated and kept. It travels inside
//     the HMAC-signed server state, so neither the IdP nor the browser can
//     change it, and comes back as `state` in every fragment the callback
//     redirects to. The app refuses a callback whose state is not the one it
//     kept.
//   - code_challenge (with code_challenge_method=S256): the S256 of a verifier
//     the app kept. It travels the same way, is stored with the exchange code,
//     and POST /auth/oauth2/exchange then requires code_verifier and compares
//     its S256 in constant time. A verifier sent for a flow without a
//     challenge is refused too: it is the downgrade RFC 9700 4.8.2 names.
//
// Both are optional. A client that sends neither gets today's flow unchanged.

// appStateRe is what app_state may be: base64url, 1 to 128 characters. The
// alphabet has no '.', which is the separator of the signed state.
var appStateRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// codeChallengeRe is an S256 challenge: the unpadded base64url of a SHA-256,
// which is always 43 characters (RFC 7636 4.2).
var codeChallengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// codeVerifierRe is the RFC 7636 4.1 verifier: 43 to 128 unreserved characters.
var codeVerifierRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// oauthClientBinding is what the app asked the flow to carry.
type oauthClientBinding struct {
	AppState      string
	CodeChallenge string
}

// readOAuthClientBinding reads app_state, code_challenge and
// code_challenge_method off the authorize request, and answers the refusal
// itself: 400 invalid_app_state, invalid_code_challenge or
// invalid_code_challenge_method. "plain" is refused: it puts the verifier in
// the URL, which is what the challenge exists to keep out of it.
func readOAuthClientBinding(w http.ResponseWriter, q url.Values) (oauthClientBinding, bool) {
	var b oauthClientBinding
	if _, present := q["app_state"]; present {
		b.AppState = q.Get("app_state")
		if !appStateRe.MatchString(b.AppState) {
			WriteError(w, http.StatusBadRequest, "invalid_app_state")
			return b, false
		}
	}
	_, hasChallenge := q["code_challenge"]
	_, hasMethod := q["code_challenge_method"]
	if hasChallenge || hasMethod {
		if q.Get("code_challenge_method") != "S256" {
			WriteError(w, http.StatusBadRequest, "invalid_code_challenge_method")
			return b, false
		}
		b.CodeChallenge = q.Get("code_challenge")
		if !codeChallengeRe.MatchString(b.CodeChallenge) {
			WriteError(w, http.StatusBadRequest, "invalid_code_challenge")
			return b, false
		}
	}
	return b, true
}

type oauthClientBindingKey struct{}

// withOAuthClientBinding carries the binding read out of a verified state
// through the rest of the callback, so every redirect it ends in can echo it.
func withOAuthClientBinding(r *http.Request, b oauthClientBinding) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), oauthClientBindingKey{}, b))
}

func oauthClientBindingFrom(ctx context.Context) oauthClientBinding {
	b, _ := ctx.Value(oauthClientBindingKey{}).(oauthClientBinding)
	return b
}

// redirectToAppCallback sends the browser to the SPA callback route with
// fragment, adding the app's state when its flow carried one. Every fragment
// redirect at the end of the callback goes through here.
func (h *OAuthHandler) redirectToAppCallback(w http.ResponseWriter, r *http.Request, fragment url.Values) {
	if s := oauthClientBindingFrom(r.Context()).AppState; s != "" {
		fragment.Set("state", s)
	}
	http.Redirect(w, r, h.origin+"/oauth/callback#"+fragment.Encode(), http.StatusFound)
}

// oauthExchangeRecord is what the exchange code is stored with: the token
// data the exchange returns, and the challenge the exchange must be answered
// against. Only the token data is ever returned.
type oauthExchangeRecord struct {
	OAuthExchangeData
	CodeChallenge string `json:"code_challenge,omitempty"`
	// UserID names the account in the audit row of a refused exchange.
	UserID string `json:"user_id,omitempty"`
}

// verifierRefusal is why the exchange's code_verifier does not answer the
// flow's challenge, or "" when it does. A flow without a challenge takes no
// verifier: one sent anyway is refused rather than ignored (RFC 9700 4.8.2),
// because a client that sends one believes its flow is bound, and an
// attacker's unbound code planted in its tab must not be redeemed on that
// belief.
func verifierRefusal(challenge, verifier string) string {
	switch {
	case challenge == "" && verifier == "":
		return ""
	case challenge == "":
		return "verifier_without_challenge"
	case verifier == "":
		return "verifier_missing"
	case !codeVerifierRe.MatchString(verifier),
		!vaultcrypto.SecureCompare(vaultcrypto.SHA256Base64URL(verifier), challenge):
		return "verifier_mismatch"
	}
	return ""
}
