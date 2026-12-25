package adminapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// V42C-8. Login is the one admin route without a bearer token, so a page on
// another site, open in the browser of an operator who holds the client
// certificate and the tunnel, could post to it. A text/plain form post needs no
// CORS preflight; three of them locked the account and spent the login budget
// every source shares. The router now refuses such a request before the rate
// limiter and before Login.
func TestLogin_RefusesACrossSiteSimplePost(t *testing.T) {
	repo := newFakeAdminRepo()
	victim := seedAdmin(t, repo, "admin", "the-real-admin-password-0001")
	auth := newTestAuth(repo, nil) // maxFailed = 3
	router := NewRouter(auth, newTestHandler(repo, nil, nil, nil), RouterOpts{Killswitch: false})

	post := func(contentType string, headers map[string]string, body string) int {
		req := httptest.NewRequest(http.MethodPost, "/admin/auth/login", strings.NewReader(body))
		req.Host = "localhost:8443"
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.RemoteAddr = "127.0.0.1:40000"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}
	const wrong = `{"username":"admin","password":"x","pad":"="}`
	crossSite := map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors"}

	// Twelve attempts: more than the account's lockout threshold and more than
	// the ten per minute the login limiter allows one source.
	for i := 0; i < 4; i++ {
		if code := post("text/plain", crossSite, wrong); code != http.StatusUnsupportedMediaType {
			t.Errorf("cross-site text/plain post = %d, want 415", code)
		}
		if code := post("application/x-www-form-urlencoded", nil, "username=admin&password=x"); code != http.StatusUnsupportedMediaType {
			t.Errorf("form post = %d, want 415", code)
		}
		if code := post("application/json", map[string]string{"Origin": "https://evil.example"}, wrong); code != http.StatusForbidden {
			t.Errorf("JSON post from a foreign Origin = %d, want 403", code)
		}
	}
	for _, site := range []string{"cross-site", "same-site"} {
		if code := post("application/json", map[string]string{"Sec-Fetch-Site": site}, wrong); code != http.StatusForbidden {
			t.Errorf("JSON post with Sec-Fetch-Site %s = %d, want 403", site, code)
		}
	}

	if got := repo.users[victim.ID]; got.FailedLoginCount != 0 || got.LockedUntil != nil {
		t.Fatalf("refused requests reached Login: failed_login_count=%d locked=%v", got.FailedLoginCount, got.LockedUntil != nil)
	}

	// The dashboard's own request still signs in: same origin, JSON, and the
	// shared budget was not spent by the refusals above.
	ok := post("application/json; charset=utf-8",
		map[string]string{"Origin": "https://localhost:8443", "Sec-Fetch-Site": "same-origin"},
		`{"username":"admin","password":"the-real-admin-password-0001"}`)
	if ok != http.StatusOK {
		t.Fatalf("same-origin JSON login = %d, want 200", ok)
	}
	// A non-browser client sends neither header.
	if code := post("application/json", nil, `{"username":"admin","password":"the-real-admin-password-0001"}`); code != http.StatusOK {
		t.Fatalf("headerless JSON login = %d, want 200", code)
	}
}
