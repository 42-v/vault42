package middleware

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	vjwt "github.com/42-v/vault42/internal/jwt"
)

func TestAuth_BearerPrefixVariations(t *testing.T) {
	key := newTestKey(t)
	kid := "aabb0011-2233"
	keys := map[string]*rsa.PublicKey{kid: &key.PublicKey}

	handler := Auth(keys, "test-issuer", "test-audience")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	tests := []struct {
		name       string
		authHeader string
		wantStatus int
	}{
		{"lowercase bearer", "bearer some-token", http.StatusUnauthorized},
		{"BEARER uppercase", "BEARER some-token", http.StatusUnauthorized},
		{"no space after Bearer", "Bearersome-token", http.StatusUnauthorized},
		{"double space", "Bearer  some-token", http.StatusUnauthorized},
		{"only Bearer no token", "Bearer", http.StatusUnauthorized},
		{"empty string", "", http.StatusUnauthorized},
		{"whitespace only", " ", http.StatusUnauthorized},
		{"tab separated", "Bearer\ttoken", http.StatusUnauthorized},
		{"Basic scheme", "Basic dXNlcjpwYXNz", http.StatusUnauthorized},
		{"Digest scheme", "Digest realm=test", http.StatusUnauthorized},
		{"Token scheme", "Token abc123", http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}

// RFC 9449 §7.1 reserves the DPoP scheme for sender-constrained tokens.
// vault42 issues none, so the scheme is rejected unless an operator opts in.
func TestAuth_DPoPScheme(t *testing.T) {
	key := newTestKey(t)
	kid := "aa00bb11-cc22"
	keys := map[string]*rsa.PublicKey{kid: &key.PublicKey}

	tokenStr := signTestToken(t, key, kid, "test-issuer", "test-audience", "user-dpop", 5*time.Minute)

	serve := func(mw func(http.Handler) http.Handler) *httptest.ResponseRecorder {
		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.Header.Set("Authorization", "DPoP "+tokenStr)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	t.Run("rejected by default", func(t *testing.T) {
		rec := serve(Auth(keys, "test-issuer", "test-audience"))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
		if body := rec.Body.String(); !strings.Contains(body, "invalid_authorization") {
			t.Errorf("body = %q, want invalid_authorization", body)
		}
	})

	t.Run("rejected when explicitly disabled", func(t *testing.T) {
		rec := serve(Auth(keys, "test-issuer", "test-audience", WithDPoPScheme(false)))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("accepted when enabled", func(t *testing.T) {
		rec := serve(Auth(keys, "test-issuer", "test-audience", WithDPoPScheme(true)))
		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rec.Code)
		}
	})

	t.Run("Bearer still accepted when enabled", func(t *testing.T) {
		handler := Auth(keys, "test-issuer", "test-audience", WithDPoPScheme(true))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.Header.Set("Authorization", "Bearer "+tokenStr)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rec.Code)
		}
	})
}

// The option must reach every constructor, not only Auth.
func TestAuth_DPoPSchemeOptionOnAllConstructors(t *testing.T) {
	key := newTestKey(t)
	kid := "aa00bb11-dd33"
	keys := map[string]*rsa.PublicKey{kid: &key.PublicKey}
	provider := func() map[string]*rsa.PublicKey { return keys }
	tokenStr := signTestToken(t, key, kid, "test-issuer", "test-audience", "user-dpop-all", 5*time.Minute)

	constructors := map[string]func(bool) func(http.Handler) http.Handler{
		"AuthChallenge": func(on bool) func(http.Handler) http.Handler {
			return AuthChallenge(keys, "test-issuer", "test-audience", WithDPoPScheme(on))
		},
		"AuthDynamic": func(on bool) func(http.Handler) http.Handler {
			return AuthDynamic(provider, "test-issuer", "test-audience", WithDPoPScheme(on))
		},
		"AuthChallengeDynamic": func(on bool) func(http.Handler) http.Handler {
			return AuthChallengeDynamic(provider, "test-issuer", "test-audience", WithDPoPScheme(on))
		},
	}

	for name, build := range constructors {
		for _, tc := range []struct {
			enabled bool
			want    int
		}{{false, http.StatusUnauthorized}, {true, http.StatusOK}} {
			t.Run(name, func(t *testing.T) {
				handler := build(tc.enabled)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				}))
				req := httptest.NewRequest(http.MethodGet, "/protected", nil)
				req.Header.Set("Authorization", "DPoP "+tokenStr)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("dpopScheme=%v: status = %d, want %d", tc.enabled, rec.Code, tc.want)
				}
			})
		}
	}
}

// A token that is perfectly signed but was minted for somewhere else must still
// be refused. Without these two checks any vault42 deployment sharing a signing
// key would accept the others' tokens.
func TestAuth_WrongIssuerOrAudience(t *testing.T) {
	key := newTestKey(t)
	kid := "aabb0033-5566"
	keys := map[string]*rsa.PublicKey{kid: &key.PublicKey}

	tests := []struct {
		name                     string
		wantIssuer, wantAudience string
		tokenIssuer              string
		tokenAudience            string
	}{
		{
			name: "wrong issuer", wantIssuer: "expected-issuer", wantAudience: "test-audience",
			tokenIssuer: "wrong-issuer", tokenAudience: "test-audience",
		},
		{
			name: "wrong audience", wantIssuer: "test-issuer", wantAudience: "expected-audience",
			tokenIssuer: "test-issuer", tokenAudience: "wrong-audience",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := Auth(keys, tt.wantIssuer, tt.wantAudience)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("the handler ran on a token minted for somewhere else")
			}))

			tokenStr := signTestToken(t, key, kid, tt.tokenIssuer, tt.tokenAudience, "user-123", 5*time.Minute)

			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			req.Header.Set("Authorization", "Bearer "+tokenStr)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", rec.Code)
			}
		})
	}
}

func TestAuth_TokenSignedWithDifferentKey(t *testing.T) {
	signingKey := newTestKey(t)
	verifyKey := newTestKey(t) // Different key
	kid := "aabb0055-9900"
	keys := map[string]*rsa.PublicKey{kid: &verifyKey.PublicKey}

	handler := Auth(keys, "test-issuer", "test-audience")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	tokenStr := signTestToken(t, signingKey, kid, "test-issuer", "test-audience", "user-123", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	t.Run("rejects token signed with different key", func(t *testing.T) {
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})
}

func TestAuth_EmptyKeyMap(t *testing.T) {
	keys := map[string]*rsa.PublicKey{} // No keys at all

	handler := Auth(keys, "test-issuer", "test-audience")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	key := newTestKey(t)
	tokenStr := signTestToken(t, key, "aabb0066-1122", "test-issuer", "test-audience", "user-123", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	t.Run("rejects when no keys configured", func(t *testing.T) {
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})
}

func TestAuth_NotYetValidToken(t *testing.T) {
	key := newTestKey(t)
	kid := "aabb0077-3344"
	keys := map[string]*rsa.PublicKey{kid: &key.PublicKey}

	handler := Auth(keys, "test-issuer", "test-audience")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	claims := vaultcrypto.VaultClaims{
		RegisteredClaims: vjwt.RegisteredClaims{
			Issuer:    "test-issuer",
			Audience:  vjwt.ClaimStrings{"test-audience"},
			Subject:   "user-future",
			ExpiresAt: vjwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			NotBefore: vjwt.NewNumericDate(time.Now().Add(30 * time.Minute)), // Future
			IssuedAt:  vjwt.NewNumericDate(time.Now()),
			ID:        "future-jti",
		},
	}
	tokenStr, err := vaultcrypto.SignToken(claims, key, kid)
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	t.Run("rejects not-yet-valid token", func(t *testing.T) {
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})
}

func TestAuth_NonBearerTokenType(t *testing.T) {
	key := newTestKey(t)
	kid := "aabb0088-5566"
	keys := map[string]*rsa.PublicKey{kid: &key.PublicKey}

	handler := Auth(keys, "test-issuer", "test-audience")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	claims := vaultcrypto.VaultClaims{
		RegisteredClaims: vjwt.RegisteredClaims{
			Issuer:    "test-issuer",
			Audience:  vjwt.ClaimStrings{"test-audience"},
			Subject:   "user-2fa",
			ExpiresAt: vjwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
			NotBefore: vjwt.NewNumericDate(time.Now()),
			IssuedAt:  vjwt.NewNumericDate(time.Now()),
			ID:        "2fa-jti",
		},
		TokenType: "2fa_challenge",
	}
	tokenStr, err := vaultcrypto.SignToken(claims, key, kid)
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	t.Run("rejects non-Bearer token type", func(t *testing.T) {
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("error is invalid_token_type", func(t *testing.T) {
		body := rec.Body.String()
		if !strings.Contains(body, "invalid_token_type") {
			t.Errorf("body = %q, want invalid_token_type error", body)
		}
	})
}

// signTypedToken signs a token whose token_type is exactly tokenType, the empty
// string included, in which case the claim is absent from the payload.
func signTypedToken(t *testing.T, key *rsa.PrivateKey, kid, tokenType, clientID string) string {
	t.Helper()
	tokenStr, err := vaultcrypto.SignToken(vaultcrypto.VaultClaims{
		RegisteredClaims: vjwt.RegisteredClaims{
			Issuer:    "test-issuer",
			Audience:  vjwt.ClaimStrings{"test-audience"},
			Subject:   "subject-1",
			ExpiresAt: vjwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
			NotBefore: vjwt.NewNumericDate(time.Now()),
			IssuedAt:  vjwt.NewNumericDate(time.Now()),
			ID:        "typed-jti",
		},
		ClientID:  clientID,
		TokenType: tokenType,
	}, key, kid)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return tokenStr
}

// TestAuth_EachMiddlewareAcceptsOnlyItsOwnTokenTypes pins the whole acceptance
// matrix: three middlewares, four kinds of token.
//
// Two cells are the reason it exists. A client-credentials token used to be
// token_type "Bearer" and so passed Auth, which made a service credential valid
// on every user route. And a token with no token_type at all was read as
// "Bearer", so the one credential no issuer had classified was accepted
// wherever an access token was.
func TestAuth_EachMiddlewareAcceptsOnlyItsOwnTokenTypes(t *testing.T) {
	key := newTestKey(t)
	kid := "aabb0099-7788"
	keys := map[string]*rsa.PublicKey{kid: &key.PublicKey}
	provider := func() map[string]*rsa.PublicKey { return keys }

	middlewares := map[string]func(http.Handler) http.Handler{
		"Auth":                 Auth(keys, "test-issuer", "test-audience"),
		"AuthDynamic":          AuthDynamic(provider, "test-issuer", "test-audience"),
		"AuthChallenge":        AuthChallenge(keys, "test-issuer", "test-audience"),
		"AuthChallengeDynamic": AuthChallengeDynamic(provider, "test-issuer", "test-audience"),
		"AuthClient":           AuthClient(keys, "test-issuer", "test-audience"),
		"AuthClientDynamic":    AuthClientDynamic(provider, "test-issuer", "test-audience"),
	}
	accepts := map[string]map[string]bool{
		"Auth":                 {vaultcrypto.TokenTypeBearer: true},
		"AuthDynamic":          {vaultcrypto.TokenTypeBearer: true},
		"AuthChallenge":        {vaultcrypto.TokenTypeBearer: true, vaultcrypto.TokenTypeChallenge: true},
		"AuthChallengeDynamic": {vaultcrypto.TokenTypeBearer: true, vaultcrypto.TokenTypeChallenge: true},
		"AuthClient":           {vaultcrypto.TokenTypeClient: true},
		"AuthClientDynamic":    {vaultcrypto.TokenTypeClient: true},
	}

	for name, mw := range middlewares {
		for _, tokenType := range []string{"", vaultcrypto.TokenTypeBearer, vaultcrypto.TokenTypeChallenge, vaultcrypto.TokenTypeClient, "mint"} {
			label := tokenType
			if label == "" {
				label = "(absent)"
			}
			t.Run(name+"/"+label, func(t *testing.T) {
				reached := false
				h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reached = true
					w.WriteHeader(http.StatusOK)
				}))
				req := httptest.NewRequest(http.MethodGet, "/protected", nil)
				req.Header.Set("Authorization", "Bearer "+signTypedToken(t, key, kid, tokenType, "client-1"))
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)

				if accepts[name][tokenType] {
					if rec.Code != http.StatusOK || !reached {
						t.Fatalf("status = %d, want 200: %s must accept token_type %s", rec.Code, name, label)
					}
					return
				}
				if rec.Code != http.StatusUnauthorized || reached {
					t.Fatalf("status = %d (handler reached: %v), want 401: %s must refuse token_type %s",
						rec.Code, reached, name, label)
				}
				if !strings.Contains(rec.Body.String(), "invalid_token_type") {
					t.Errorf("body = %q, want invalid_token_type", rec.Body.String())
				}
			})
		}
	}
}

func TestAuth_BearerTokenTypeExplicit(t *testing.T) {
	key := newTestKey(t)
	kid := "aabb00aa-bb11"
	keys := map[string]*rsa.PublicKey{kid: &key.PublicKey}

	handler := Auth(keys, "test-issuer", "test-audience")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	claims := vaultcrypto.VaultClaims{
		RegisteredClaims: vjwt.RegisteredClaims{
			Issuer:    "test-issuer",
			Audience:  vjwt.ClaimStrings{"test-audience"},
			Subject:   "user-explicit-bearer",
			ExpiresAt: vjwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
			NotBefore: vjwt.NewNumericDate(time.Now()),
			IssuedAt:  vjwt.NewNumericDate(time.Now()),
			ID:        "bearer-jti",
		},
		TokenType: "Bearer",
	}
	tokenStr, err := vaultcrypto.SignToken(claims, key, kid)
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	t.Run("explicit Bearer token type is accepted", func(t *testing.T) {
		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rec.Code)
		}
	})
}

func TestAuth_ClaimsAvailableInContext(t *testing.T) {
	key := newTestKey(t)
	kid := "aabb00cc-dd22"
	keys := map[string]*rsa.PublicKey{kid: &key.PublicKey}

	var extractedClaims *vaultcrypto.VaultClaims
	handler := Auth(keys, "test-issuer", "test-audience")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extractedClaims = GetClaims(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	tokenStr := signTestToken(t, key, kid, "test-issuer", "test-audience", "user-ctx-test", 5*time.Minute)

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tokenStr)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; cannot test claims", rec.Code)
	}

	// One Fatal rather than four subtests each skipping on a nil pointer: those
	// skips turned "the middleware put nothing on the context" into three green
	// results and one red one.
	if extractedClaims == nil {
		t.Fatal("claims should be set in context")
	}
	if extractedClaims.Subject != "user-ctx-test" {
		t.Errorf("subject = %q, want user-ctx-test", extractedClaims.Subject)
	}
	if extractedClaims.Issuer != "test-issuer" {
		t.Errorf("issuer = %q, want test-issuer", extractedClaims.Issuer)
	}
	if len(extractedClaims.Roles) == 0 {
		t.Error("roles should be present")
	}
}

func TestGetClaims_WrongContextValueType(t *testing.T) {
	// Store a non-VaultClaims value under the ClaimsKey
	ctx := context.WithValue(context.Background(), ClaimsKey, "not-a-claims-object")
	claims := GetClaims(ctx)

	t.Run("returns nil for wrong type", func(t *testing.T) {
		if claims != nil {
			t.Errorf("expected nil claims for wrong type assertion, got %v", claims)
		}
	})
}

func TestAuth_MalformedJWT(t *testing.T) {
	key := newTestKey(t)
	kid := "aabb00dd-ee33"
	keys := map[string]*rsa.PublicKey{kid: &key.PublicKey}

	handler := Auth(keys, "test-issuer", "test-audience")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	malformed := []struct {
		name  string
		token string
	}{
		{"empty token", "Bearer "},
		{"single dot", "Bearer a.b"},
		{"no dots", "Bearer abcdef"},
		{"four dots", "Bearer a.b.c.d.e"},
		{"base64 garbage header", "Bearer !!!.!!!.!!!"},
	}

	for _, tt := range malformed {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			req.Header.Set("Authorization", tt.token)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401 for malformed token", rec.Code)
			}
		})
	}
}

func TestAuth_MultipleKeys(t *testing.T) {
	key1 := newTestKey(t)
	key2 := newTestKey(t)
	kid1 := "aabb00ee-ff44"
	kid2 := "aabb00ff-0055"
	keys := map[string]*rsa.PublicKey{
		kid1: &key1.PublicKey,
		kid2: &key2.PublicKey,
	}

	handler := Auth(keys, "test-issuer", "test-audience")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("key1 valid", func(t *testing.T) {
		tokenStr := signTestToken(t, key1, kid1, "test-issuer", "test-audience", "user-1", 5*time.Minute)
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.Header.Set("Authorization", "Bearer "+tokenStr)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rec.Code)
		}
	})

	t.Run("key2 valid", func(t *testing.T) {
		tokenStr := signTestToken(t, key2, kid2, "test-issuer", "test-audience", "user-2", 5*time.Minute)
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.Header.Set("Authorization", "Bearer "+tokenStr)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rec.Code)
		}
	})

	t.Run("unknown kid rejected", func(t *testing.T) {
		key3, _ := rsa.GenerateKey(rand.Reader, 2048)
		tokenStr := signTestToken(t, key3, "aabb1122-3344", "test-issuer", "test-audience", "user-3", 5*time.Minute)
		req := httptest.NewRequest(http.MethodGet, "/protected", nil)
		req.Header.Set("Authorization", "Bearer "+tokenStr)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})
}
