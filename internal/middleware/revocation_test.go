package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	vjwt "github.com/42-v/vault42/internal/jwt"
	"github.com/42-v/vault42/internal/revocation"
)

func revocationReq(claims *vaultcrypto.VaultClaims) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	if claims == nil {
		return req
	}
	return req.WithContext(context.WithValue(req.Context(), ClaimsKey, claims))
}

func serveGate(mw func(http.Handler) http.Handler, claims *vaultcrypto.VaultClaims) (*httptest.ResponseRecorder, bool) {
	reached := false
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })).ServeHTTP(rec, revocationReq(claims))
	return rec, reached
}

func accountLookup(s revocation.AccountState, err error) revocation.AccountLookup {
	return func(context.Context, string) (revocation.AccountState, error) { return s, err }
}

func TestActiveAccount(t *testing.T) {
	issued := time.Now().Add(-time.Minute)
	bearer := func() *vaultcrypto.VaultClaims {
		return &vaultcrypto.VaultClaims{
			RegisteredClaims: vjwt.RegisteredClaims{Subject: "u-1", IssuedAt: vjwt.NewNumericDate(issued)},
			TokenType:        "Bearer",
		}
	}
	challenge := bearer()
	challenge.TokenType = "2fa_challenge"
	legacy := bearer()
	legacy.TokenType = "" // Auth treats an empty type as Bearer; so must this.

	live := revocation.AccountState{Exists: true}
	ended := revocation.AccountState{Exists: true, SessionsValidAfter: issued.Add(time.Second)}
	banned := revocation.AccountState{Exists: true, Banned: true}
	erased := revocation.AccountState{Exists: true, Deleted: true}

	cases := []struct {
		name   string
		state  revocation.AccountState
		err    error
		claims *vaultcrypto.VaultClaims
		opts   []AccountOption
		want   int // 0: reaches the handler
	}{
		{"live account", live, nil, bearer(), nil, 0},
		{"no claims", live, nil, nil, nil, http.StatusUnauthorized},
		{"signed out since", ended, nil, bearer(), nil, http.StatusUnauthorized},
		{"banned", banned, nil, bearer(), nil, http.StatusUnauthorized},
		{"erased", erased, nil, bearer(), nil, http.StatusUnauthorized},
		{"not an account", revocation.AccountState{}, nil, bearer(), nil, http.StatusUnauthorized},
		{"untyped token, not an account", revocation.AccountState{}, nil, legacy, nil, http.StatusUnauthorized},
		{"lookup failed", live, errors.New("db down"), bearer(), nil, http.StatusServiceUnavailable},
		{"erased, on the erasure route", erased, nil, bearer(), []AccountOption{AllowErasedAccount()}, 0},
		{"banned, on the erasure route", banned, nil, bearer(), []AccountOption{AllowErasedAccount()}, http.StatusUnauthorized},
		{"signed out, on the erasure route", ended, nil, bearer(), []AccountOption{AllowErasedAccount()}, http.StatusUnauthorized},
		{"challenge older than the revocation", ended, nil, challenge, nil, http.StatusUnauthorized},
		{"challenge, live account", live, nil, challenge, nil, 0},
		{"challenge, banned: left to CompleteMFALogin", banned, nil, challenge, nil, 0},
		{"challenge, unknown subject: left to the handler", revocation.AccountState{}, nil, challenge, nil, 0},
		{"challenge, lookup failed", live, errors.New("db down"), challenge, nil, http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, reached := serveGate(ActiveAccount(accountLookup(tc.state, tc.err), tc.opts...), tc.claims)
			if tc.want == 0 {
				if !reached {
					t.Fatalf("refused with %d %s, want the handler reached", rec.Code, rec.Body.String())
				}
				return
			}
			if reached || rec.Code != tc.want {
				t.Fatalf("status = %d (handler reached: %v), want %d", rec.Code, reached, tc.want)
			}
		})
	}

	// A revocation answers like an expired token, so a client refreshes.
	rec, _ := serveGate(ActiveAccount(accountLookup(ended, nil)), bearer())
	if h := rec.Header().Get("WWW-Authenticate"); !strings.Contains(h, `error="invalid_token"`) {
		t.Errorf("WWW-Authenticate = %q, want the invalid_token challenge", h)
	}
}

func TestActiveClient(t *testing.T) {
	client := &vaultcrypto.VaultClaims{
		RegisteredClaims: vjwt.RegisteredClaims{Subject: "c-1"},
		ClientID:         "c-1",
	}
	lookup := func(active bool, err error) revocation.ClientLookup {
		return func(_ context.Context, id string) (bool, error) {
			if id != "c-1" {
				t.Errorf("looked up %q, want the token's client_id", id)
			}
			return active, err
		}
	}

	if rec, reached := serveGate(ActiveClient(lookup(true, nil)), client); !reached {
		t.Errorf("an active client was refused with %d", rec.Code)
	}
	if rec, reached := serveGate(ActiveClient(lookup(false, nil)), client); reached || rec.Code != http.StatusUnauthorized {
		t.Errorf("a revoked client: status %d, handler reached %v; want 401", rec.Code, reached)
	}
	if rec, reached := serveGate(ActiveClient(lookup(true, errors.New("db down"))), client); reached || rec.Code != http.StatusServiceUnavailable {
		t.Errorf("a failed lookup: status %d, handler reached %v; want 503", rec.Code, reached)
	}
	user := &vaultcrypto.VaultClaims{RegisteredClaims: vjwt.RegisteredClaims{Subject: "u-1"}}
	never := func(context.Context, string) (bool, error) {
		t.Error("a token with no client_id cost a lookup")
		return true, nil
	}
	if rec, reached := serveGate(ActiveClient(never), user); reached || rec.Code != http.StatusForbidden {
		t.Errorf("a token with no client_id: status %d, handler reached %v; want 403", rec.Code, reached)
	}
	if rec, reached := serveGate(ActiveClient(never), nil); reached || rec.Code != http.StatusUnauthorized {
		t.Errorf("no claims: status %d, handler reached %v; want 401", rec.Code, reached)
	}
}
