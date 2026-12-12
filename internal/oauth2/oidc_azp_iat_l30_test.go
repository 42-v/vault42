package oauth2

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"
)

// L-30 / R2-FLOW-5: an id_token whose aud lists extra audiences was accepted
// without azp, an azp naming another client was ignored, and an iat far in the
// future was accepted. OIDC Core 3.1.3.7 says otherwise on all three.
func TestVerifyIDToken_AZPAndIssuedAt_L30(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	srv := idTokenIssuer(t, &key.PublicKey)
	p := NewOIDCProvider("okta", srv.URL, "client-1", "secret", "https://app/cb", "")
	ctx := context.Background()

	cases := []struct {
		name   string
		edit   func(c map[string]any)
		reject string // "" = accepted
	}{
		{"several audiences, no azp", func(c map[string]any) { c["aud"] = []string{"client-1", "client-2"} }, "no azp"},
		{"several audiences, azp another client", func(c map[string]any) {
			c["aud"] = []string{"client-1", "client-2"}
			c["azp"] = "client-2"
		}, "azp"},
		{"several audiences, azp this client", func(c map[string]any) {
			c["aud"] = []string{"client-1", "client-2"}
			c["azp"] = "client-1"
		}, ""},
		{"one audience, azp another client", func(c map[string]any) { c["azp"] = "client-2" }, "azp"},
		{"one audience, azp this client", func(c map[string]any) { c["azp"] = "client-1" }, ""},
		{"iat a day ahead", func(c map[string]any) { c["iat"] = time.Now().Add(24 * time.Hour).Unix() }, "future"},
		{"iat ten minutes ahead", func(c map[string]any) { c["iat"] = time.Now().Add(10 * time.Minute).Unix() }, "future"},
		{"iat one minute ahead (skew)", func(c map[string]any) { c["iat"] = time.Now().Add(time.Minute).Unix() }, ""},
		{"iat missing", func(c map[string]any) { delete(c, "iat") }, "missing iat"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := baseClaims(srv.URL, "client-1")
			tc.edit(claims)
			_, err := p.VerifyIDToken(ctx, signIDToken(t, key, "k1", claims), "nonce-xyz")
			switch {
			case tc.reject == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.reject != "" && (err == nil || !strings.Contains(err.Error(), tc.reject)):
				t.Fatalf("want rejection mentioning %q, got %v", tc.reject, err)
			}
		})
	}
}
