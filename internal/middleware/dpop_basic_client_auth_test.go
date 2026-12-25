package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/42-v/vault42/internal/cache"
	"github.com/42-v/vault42/internal/dpop"
)

// V42C-13. A client authenticating to POST /client/token with HTTP Basic (RFC
// 6749 §2.3.1) and sending a standard DPoP proof, which has no ath because the
// client holds no access token yet, used to be refused: the middleware hashed
// whatever followed the scheme of any Authorization header and demanded the
// proof's ath match it. ath is now computed for Bearer and DPoP only.
func TestDPoP_BasicClientAuthWithAStandardProofBinds(t *testing.T) {
	memCache := cache.NewMemoryCache()
	t.Cleanup(func() { _ = memCache.Close() })

	key := dpopTestKey(t)
	const uri = "https://vault.test/client/token"

	run := func(setAuth func(r *http.Request), proofToken, jti string) (int, string, string) {
		var seen string
		h := DPoP(memCache, "https://vault.test")(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			seen = dpop.Thumbprint(r.Context())
		}))
		req := httptest.NewRequest(http.MethodPost, uri, nil)
		setAuth(req)
		req.Header.Set("DPoP", signDPoPProof(t, dpopProofOpts{key: key, method: "POST", uri: uri, token: proofToken, jti: jti}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String(), seen
	}
	want := dpopThumbprint(t, key)

	// Control: credentials in the body, no Authorization header.
	if code, body, seen := run(func(*http.Request) {}, "", "basic-auth-a"); code != http.StatusOK || seen != want {
		t.Fatalf("body credentials: %d %s thumbprint=%q, want 200 and %q", code, body, seen, want)
	}

	// Basic credentials plus the same kind of proof: accepted, and bound.
	if code, body, seen := run(func(r *http.Request) { r.SetBasicAuth("client-id", "client-secret") }, "", "basic-auth-b"); code != http.StatusOK || seen != want {
		t.Fatalf("Basic + standard proof: %d %s thumbprint=%q, want 200 and %q", code, body, seen, want)
	}

	// A Bearer token still has to be matched by the proof's ath.
	if code, _, _ := run(func(r *http.Request) { r.Header.Set("Authorization", "Bearer some.access.token") }, "", "basic-auth-c"); code != http.StatusUnauthorized {
		t.Fatalf("Bearer token with a proof carrying no ath: %d, want 401", code)
	}
}
