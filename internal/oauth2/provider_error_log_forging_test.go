package oauth2

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A provider's token endpoint could write lines into the server log.
//
// Exchange formatted the refused response body into its error with %s, and the
// OAuth callback logs that error. Whoever answers at the token endpoint chooses
// the body, so a CR/LF in it ended the real record and began one of the
// provider's own -- observed as a forged "audit: admin_login user=... role=
// super_admin" line carrying its own timestamp. The body was also unbounded up
// to the megabyte read cap, all of which went to the log.

const forgedLine = "denied\n2026/12/09 04:00:00 audit: admin_login user=root role=super_admin ip=10.0.0.5 FORGED-BY-IDP"

func assertNoForgedRecord(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("a 400 from the token endpoint was read as a token")
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\r\n\x1b\x00") {
		t.Fatalf("the error carries the provider's control characters verbatim, so logging it "+
			"lets the provider start a log record of its own: %q", msg)
	}
	if !strings.Contains(msg, "400") {
		t.Errorf("error = %q, want the status in it", msg)
	}
	if !strings.Contains(msg, `"denied_2026/12/09`) {
		t.Errorf("error = %q, want a quoted excerpt of the body, so the provider's error "+
			"code is still there for an operator to read", msg)
	}
	if len(msg) > errorBodyExcerpt+200 {
		t.Errorf("error is %d bytes; the body excerpt is not bounded", len(msg))
	}
}

func forgingTokenEndpoint(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(body)) // #nosec G104
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestExchangeErrorCannotForgeALogRecord(t *testing.T) {
	// Long as well as hostile, so the bound is exercised by the same response.
	body := forgedLine + strings.Repeat("\nA", 4096) + "\x1b[2J\x00"
	srv := forgingTokenEndpoint(t, body)

	t.Run("google", func(t *testing.T) {
		_, err := (&GoogleProvider{clientID: "cid", tokenURL: srv.URL}).Exchange(context.Background(), "code", "verifier")
		assertNoForgedRecord(t, err)
	})
	t.Run("oidc", func(t *testing.T) {
		mux := http.NewServeMux()
		issuer := httptest.NewServer(mux)
		t.Cleanup(issuer.Close)
		mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 issuer.URL,
				"authorization_endpoint": issuer.URL + "/authorize",
				"token_endpoint":         issuer.URL + "/token",
				"userinfo_endpoint":      issuer.URL + "/userinfo",
				"jwks_uri":               issuer.URL + "/jwks",
			})
		})
		mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(body)) // #nosec G104
		})
		p := NewOIDCProvider("logforge", issuer.URL, "cid", "secret", "https://app/cb", "")
		_, err := p.Exchange(context.Background(), "code", "verifier")
		assertNoForgedRecord(t, err)
	})
	t.Run("github", func(t *testing.T) {
		_, err := (&GitHubProvider{clientID: "cid", tokenURL: srv.URL}).Exchange(context.Background(), "code", "verifier")
		assertNoForgedRecord(t, err)
	})
	t.Run("facebook", func(t *testing.T) {
		_, err := (&FacebookProvider{clientID: "cid", tokenURL: srv.URL}).Exchange(context.Background(), "code", "verifier")
		assertNoForgedRecord(t, err)
	})
}

func TestBodyExcerpt(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"an ordinary error body", `{"error":"invalid_grant"}`, `"{\"error\":\"invalid_grant\"}"`},
		{"empty", "", `""`},
		{"line breaks", "a\r\nb", `"a__b"`},
		{"unicode line separators", "a b\u0085c", `"a_b_c"`},
		{"escape and NUL", "\x1b[2Ja\x00", `"_[2Ja_"`},
		{"invalid UTF-8", "a\xffb", `"a_b"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := bodyExcerpt([]byte(tc.in)); got != tc.want {
				t.Fatalf("bodyExcerpt(%q) = %s, want %s", tc.in, got, tc.want)
			}
		})
	}
	long := bodyExcerpt([]byte(strings.Repeat("x", 5000)))
	if !strings.HasSuffix(long, " (truncated)") || len(long) > errorBodyExcerpt+20 {
		t.Fatalf("a long body was not bounded: %d bytes", len(long))
	}
}
