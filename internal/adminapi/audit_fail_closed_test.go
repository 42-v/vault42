package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/rbac"
	"github.com/42-v/vault42/tests/mocks"
)

// An admin could change the deployment and leave no trail.
//
// Every mutating handler writes its audit event after the change and discards
// the error, so a store that refused the row -- a User-Agent with a byte
// PostgreSQL will not store was enough -- still locked the user, rotated the
// key or created the super_admin, with nothing recorded. rbac.go says an admin
// who can edit the audit trail can erase their own actions; this was the same
// result without needing to edit anything.
//
// RecordMutation writes an admin_request row before the handler and refuses
// the request when that row does not land.

// failClosedGateway is the real router over a logger the test controls. It
// returns the router, a session token for an admin of the given role, the
// audit entries written so far, and how many times the lock route's repository
// call ran -- the observable that says a handler executed.
func failClosedGateway(t *testing.T, role rbac.Role, flushEvery time.Duration, refuse *bool) (http.Handler, string, *[]*model.AuditEntry, *int) {
	t.Helper()

	var entries []*model.AuditEntry
	repo := &mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		if *refuse {
			return errors.New("audit store refused the row")
		}
		cp := *e
		entries = append(entries, &cp)
		return nil
	}}
	logger := audit.NewLogger(repo, flushEvery)
	t.Cleanup(func() { _ = logger.Close(context.Background()) })

	admins := newFakeAdminRepo()
	admin := &model.AdminUser{
		ID:           "00000000-0000-0000-0000-0000000000ac",
		Username:     "someone",
		Role:         string(role),
		TOTPVerified: true,
	}
	admins.users[admin.ID] = admin

	const token = "session-token-for-the-audit-fail-closed-gate"
	sessions := newFakeSessionRepo()
	sessions.sessions["s1"] = &model.AdminSession{
		ID:        "s1",
		AdminID:   admin.ID,
		TokenHash: hashSessionToken(token),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	locks := new(int)
	users := &mocks.MockUserRepo{LockUntilFn: func(context.Context, string, time.Time) error { *locks++; return nil }}
	api := newTestHandler(admins, users, nil, nil)
	api.sessions = sessions
	api.auditLog = logger
	auth := newTestAuth(admins, sessions)
	auth.auditLog = logger

	return NewRouter(auth, api, RouterOpts{DevMode: true}), token, &entries, locks
}

func gatewayDo(router http.Handler, method, path, token string) *httptest.ResponseRecorder {
	req := jsonReq(method, path, `{}`)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "Mozilla/5.0 \xff\xfe")
	req.RemoteAddr = "127.0.0.1:5200"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

const lockRoute = "/admin/users/11111111-1111-1111-1111-111111111111/lock"

func TestMutatingAdminRouteIsRefusedWhenTheAuditRowDoesNotLand(t *testing.T) {
	// Buffered as well as immediate: a queued entry is not a written one, and
	// the gateway's own logger can be either.
	for name, flush := range map[string]time.Duration{"immediate": 0, "buffered": time.Hour} {
		t.Run(name, func(t *testing.T) {
			refuse := true
			router, token, _, locks := failClosedGateway(t, rbac.RoleSuperAdmin, flush, &refuse)

			rec := gatewayDo(router, http.MethodPost, lockRoute, token)
			if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "audit_unavailable") {
				t.Fatalf("status = %d body = %s, want 503 audit_unavailable", rec.Code, rec.Body.String())
			}
			if *locks != 0 {
				t.Fatal("the account was locked although nothing could be recorded: the route did not fail closed")
			}

			// The session-only mutating routes take the same gate.
			if rec := gatewayDo(router, http.MethodPost, "/admin/admins/me/totp/setup", token); rec.Code != http.StatusServiceUnavailable {
				t.Errorf("totp setup status = %d, want 503", rec.Code)
			}

			// Reads are not gated: an operator has to be able to look at a
			// deployment whose audit store is in trouble.
			if rec := gatewayDo(router, http.MethodGet, "/admin/status", token); rec.Code != http.StatusOK {
				t.Errorf("GET /admin/status = %d, want 200 with the audit store refusing writes", rec.Code)
			}
		})
	}
}

func TestMutatingAdminRouteWritesItsRequestRowBeforeItRuns(t *testing.T) {
	refuse := false
	router, token, entries, locks := failClosedGateway(t, rbac.RoleSuperAdmin, 0, &refuse)

	rec := gatewayDo(router, http.MethodPost, lockRoute, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if *locks != 1 {
		t.Fatalf("lock calls = %d, want 1", *locks)
	}
	if len(*entries) != 2 {
		t.Fatalf("audit entries = %d, want the request row and the handler's own", len(*entries))
	}
	first, second := (*entries)[0], (*entries)[1]
	if first.EventType != audit.AdminRequest || second.EventType != audit.AdminUserLock {
		t.Fatalf("order = %s, %s; want %s first, then %s", first.EventType, second.EventType,
			audit.AdminRequest, audit.AdminUserLock)
	}
	if first.UserID != "00000000-0000-0000-0000-0000000000ac" {
		t.Errorf("actor = %q", first.UserID)
	}
	if first.Metadata["method"] != http.MethodPost || first.Metadata["path"] != lockRoute ||
		first.Metadata["role"] != string(rbac.RoleSuperAdmin) {
		t.Errorf("metadata = %v", first.Metadata)
	}
	if !audit.IsAdminPlaneEvent(first.EventType) {
		t.Error("admin_request is not classified as admin-plane, so a viewer could read the roster out of it")
	}

	// A read leaves no request row.
	before := len(*entries)
	gatewayDo(router, http.MethodGet, "/admin/status", token)
	if len(*entries) != before {
		t.Errorf("a GET wrote %d audit rows", len(*entries)-before)
	}
}

// A refused request never reaches the gate: RBACCheck has already recorded the
// refusal, and a second row per probe would be noise a viewer controls.
func TestDeniedMutationWritesNoRequestRow(t *testing.T) {
	refuse := false
	router, token, entries, locks := failClosedGateway(t, rbac.RoleViewer, 0, &refuse)

	rec := gatewayDo(router, http.MethodPost, lockRoute, token)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if *locks != 0 {
		t.Fatal("a viewer locked an account")
	}
	if len(*entries) != 1 || (*entries)[0].EventType != audit.AdminAuthzDenied {
		t.Fatalf("entries = %v, want exactly the denial", *entries)
	}
}

func TestRecordMutation_NilLoggerPassesThrough(t *testing.T) {
	reached := false
	h := RecordMutation(nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/admin/keys/rotate", nil))
	if !reached {
		t.Fatal("a gateway wired without a logger refused every mutation")
	}
}

// The login is the same shape one step earlier: the session row is written,
// then the audit event, then the token is handed over. A login the trail
// cannot hold is not handed a token, and the session it created is revoked.
func TestLogin_NoSessionIsHandedOutWhenTheAuditRowDoesNotLand(t *testing.T) {
	repo := newFakeAdminRepo()
	key := make([]byte, 32)
	const secret = "JBSWY3DPEHPK3PXP"
	a := seedAdmin(t, repo, "mfa-audit", "correct-password-123")
	enc, _ := encryptTOTPSecret(secret, key, a.ID)
	a.TOTPSecretEnc = enc
	a.TOTPVerified = true
	code, err := vaultcrypto.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("gen code: %v", err)
	}

	sessions := newFakeSessionRepo()
	h := newTestAuth(repo, sessions)
	h.auditLog = audit.NewLogger(&mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		if e.EventType == audit.AdminLogin {
			return errors.New("audit store refused the row")
		}
		return nil
	}}, time.Hour)
	t.Cleanup(func() { _ = h.auditLog.Close(context.Background()) })

	rec := httptest.NewRecorder()
	body := `{"username":"mfa-audit","password":"correct-password-123","totp_code":"` + code + `"}`
	h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", body))

	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "audit_unavailable") {
		t.Fatalf("status = %d body = %s, want 503 audit_unavailable", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatal("the response carries a session token")
	}
	if len(sessions.sessions) != 1 {
		t.Fatalf("sessions = %d; the login did not reach the audit write this test is about", len(sessions.sessions))
	}
	for _, s := range sessions.sessions {
		if !s.Revoked {
			t.Fatal("the session of an unaudited login is still live")
		}
	}
}

// An unaudited login whose session cannot be revoked is still refused, and the
// session left behind is logged.
func TestLogin_AnUnauditedSessionThatCannotBeRevokedIsLogged(t *testing.T) {
	repo := newFakeAdminRepo()
	seedAdmin(t, repo, "root", "correct-password-123")
	h := newTestAuth(repo, &fakeSessionRepoWithErr{fakeSessionRepo: newFakeSessionRepo(), errRevoke: errors.New("revoke failed")})
	h.auditLog = audit.NewLogger(&mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		if e.EventType == audit.AdminLogin {
			return errors.New("audit store refused the row")
		}
		return nil
	}}, 0)
	logs := captureAdminLog(t)

	rec := httptest.NewRecorder()
	h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"correct-password-123"}`))

	if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatalf("status = %d body = %s, want 503 and no token", rec.Code, rec.Body.String())
	}
	want := "admin-gateway: could not revoke the session of an unaudited login: revoke failed"
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("log does not carry %q: %q", want, logs.String())
	}
}

// R5-PLAT-7. Logout was behind the same gate, so an audit outage answered 503
// and left the session live. Ending one's own session must always work.
func TestLogoutIsNotRefusedDuringAnAuditOutage(t *testing.T) {
	refuse := true
	router, token, _, _ := failClosedGateway(t, rbac.RoleSuperAdmin, 0, &refuse)
	if rec := gatewayDo(router, http.MethodPost, "/admin/auth/logout", token); rec.Code != http.StatusOK {
		t.Fatalf("logout status = %d body = %s, want 200 with the audit store refusing writes", rec.Code, rec.Body.String())
	}
	if rec := gatewayDo(router, http.MethodGet, "/admin/status", token); rec.Code != http.StatusUnauthorized {
		t.Fatalf("the session still works after logout: GET /admin/status = %d, want 401", rec.Code)
	}
}
