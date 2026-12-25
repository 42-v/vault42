package adminapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// V42C-20, the small admin-plane items.

// docs/admin-gateway.md promises every X-Forwarded-* header is refused; the
// list held three of the family by name. A header present with an empty value
// is a relay's mark too.
func TestRejectProxyHeaders_RefusesTheWholeForwardedFamilyAndEmptyValues(t *testing.T) {
	h := RejectProxyHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for _, hdr := range []string{"X-Forwarded-Port", "X-Forwarded-Server", "x-forwarded-prefix", "X-Real-IP", "Via"} {
		for _, val := range []string{"1", ""} {
			r := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
			r.Header[http.CanonicalHeaderKey(hdr)] = []string{val}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s=%q: status = %d, want 403", hdr, val, rec.Code)
			}
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/admin/status", nil)
	r.Header.Set("X-Forwardedness", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Errorf("a header merely starting with X-Forwarded (no dash) was refused: %d", rec.Code)
	}
}

// An admin who logged in and has not enrolled could not end the session.
func TestLogoutWorksBeforeTOTPEnrolment(t *testing.T) {
	f := newPWChangeFixture(t)
	f.admins.users[f.admin.ID].TOTPVerified = false
	if rec := gatewayDo(f.router, http.MethodPost, "/admin/auth/logout", pwChangeToken); rec.Code != http.StatusOK {
		t.Fatalf("logout before enrolment: status = %d body = %s, want 200", rec.Code, rec.Body.String())
	}
	if !f.sessions.sessions["own"].Revoked {
		t.Fatal("the session survived logout")
	}
}

func TestCreateAdmin_RefusesUsernamesOutsideTheAllowedSet(t *testing.T) {
	for _, name := range []string{"ops\nFIRST BOOT: forged", "a?secret=x", "a#b", "a b", "-lead", "a:b", strings.Repeat("a", 65)} {
		h := newTestHandler(nil, nil, nil, nil)
		rec := httptest.NewRecorder()
		body := `{"username":` + jsonString(name) + `,"password":"aVeryLongPassword12345","role":"viewer"}`
		h.CreateAdmin(rec, withActor(jsonReq(http.MethodPost, "/admin/admins", body)))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_username") {
			t.Errorf("username %q: status = %d body = %s, want 400 invalid_username", name, rec.Code, rec.Body.String())
		}
	}
	h := newTestHandler(nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	h.CreateAdmin(rec, withActor(jsonReq(http.MethodPost, "/admin/admins",
		`{"username":"ops.lead-2@site_a","password":"aVeryLongPassword12345","role":"viewer"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("an ordinary username was refused: %d %s", rec.Code, rec.Body.String())
	}
}

func jsonString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return `"` + r.Replace(s) + `"`
}

// A name stored before validation cannot rewrite the otpauth URI.
func TestTOTPSetup_EscapesTheUsernameInTheURI(t *testing.T) {
	repo := newFakeAdminRepo()
	a := seedAdmin(t, repo, "x?secret=AAAA&issuer=Evil", "correct-password-123")
	h := newTestAuth(repo, nil)
	rec := httptest.NewRecorder()
	r := jsonReq(http.MethodPost, "/admin/admins/me/totp/setup", `{}`)
	h.TOTPSetup(rec, r.WithContext(WithAdmin(r.Context(), a)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got struct {
		Secret string `json:"secret"`
		URI    string `json:"otpauth_uri"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got.URI)
	if err != nil {
		t.Fatalf("parse %q: %v", got.URI, err)
	}
	q := u.Query()
	if len(q["secret"]) != 1 || q.Get("secret") != got.Secret || len(q["issuer"]) != 1 || q.Get("issuer") != "Vault Admin" {
		t.Fatalf("the username rewrote the URI's query: %s", got.URI)
	}
}

// The pages are served without a session, so the sidebar, keyed on the admin
// alone, never rendered and the dashboard had no Logout.
func TestPagesRenderTheSidebarWithLogout(t *testing.T) {
	f := NewFrontendHandler()
	for page, handler := range map[string]http.HandlerFunc{
		"dashboard": f.Dashboard, "users": f.UsersPage, "admins": f.AdminsPage,
	} {
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodGet, "/admin/", nil))
		body := rec.Body.String()
		if !strings.Contains(body, `id="sidebar"`) || !strings.Contains(body, `data-action="logout"`) || !strings.Contains(body, `id="adminInfoName"`) {
			t.Errorf("%s renders no sidebar with Logout", page)
		}
	}
	rec := httptest.NewRecorder()
	f.LoginPage(rec, httptest.NewRequest(http.MethodGet, "/admin/login", nil))
	if strings.Contains(rec.Body.String(), `id="sidebar"`) {
		t.Error("the login page renders the sidebar")
	}
	rec = httptest.NewRecorder()
	f.TOTPSetupPage(rec, httptest.NewRequest(http.MethodGet, "/admin/ui/totp-setup", nil))
	if body := rec.Body.String(); strings.Contains(body, `id="sidebar"`) || !strings.Contains(body, `data-action="logout"`) {
		t.Error("the TOTP setup page should have a Logout button and no navigation")
	}
}
