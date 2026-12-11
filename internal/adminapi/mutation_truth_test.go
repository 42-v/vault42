package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/tests/mocks"
)

// auditRows records what a handler wrote, so a test can tell an operator being told
// the truth from one reading "locked" in the audit log about nobody.
func auditRows(t *testing.T) (*audit.Logger, func() []*model.AuditEntry) {
	t.Helper()
	var mu sync.Mutex
	var rows []*model.AuditEntry
	logger := audit.NewLogger(&mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		mu.Lock()
		defer mu.Unlock()
		rows = append(rows, e)
		return nil
	}}, 0)
	return logger, func() []*model.AuditEntry {
		mu.Lock()
		defer mu.Unlock()
		return append([]*model.AuditEntry(nil), rows...)
	}
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	return body.Error
}

// UPDATE and DELETE match no row without failing, so a mistyped id answered 200 and
// wrote a success row to the audit log. Whoever was containing an incident during
// that moment believed an account was locked or revoked when nothing had happened.
func TestAMutationOfNothingSaysSoAndAuditsNoSuccess(t *testing.T) {
	const missing = "00000000-0000-0000-0000-00000000dead"
	notThere := func(context.Context, string) error { return repository.ErrUserNotUpdatable }

	h := newTestHandler(nil, &mocks.MockUserRepo{
		LockUntilFn: func(context.Context, string, time.Time) error { return repository.ErrUserNotUpdatable },
		UnlockFn:    notThere,
	}, &mocks.MockClientRepo{
		DeactivateFn: func(context.Context, string) error { return repository.ErrClientNotFound },
	}, nil)
	logger, rows := auditRows(t)
	h.auditLog = logger

	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		path    string
		code    string
	}{
		{"lock", h.LockUser, "/admin/users/" + missing + "/lock", "user_not_found"},
		{"unlock", h.UnlockUser, "/admin/users/" + missing + "/unlock", "user_not_found"},
		{"revoke client", h.RevokeClient, "/admin/clients/" + missing + "/revoke", "client_not_found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := withActor(jsonReq(http.MethodPost, tc.path, `{}`))
			req.SetPathValue("id", missing)
			rec := httptest.NewRecorder()
			tc.handler(rec, req)
			if rec.Code != http.StatusNotFound || errorCode(t, rec) != tc.code {
				t.Errorf("status = %d (%s), want 404 %s", rec.Code, rec.Body.String(), tc.code)
			}
		})
	}
	if got := rows(); len(got) != 0 {
		t.Errorf("wrote %d audit rows for mutations that changed nothing; first: %s", len(got), got[0].EventType)
	}
}

func TestRevokingAnAdminWhoIsNotThereIsNotReportedAsRevoked(t *testing.T) {
	admins := newFakeAdminRepo()
	admins.errRevoke = repository.ErrAdminNotFound
	h := newTestHandler(admins, nil, nil, nil)
	logger, rows := auditRows(t)
	h.auditLog = logger

	const missing = "00000000-0000-0000-0000-00000000dead"
	req := withActor(jsonReq(http.MethodPost, "/admin/admins/"+missing+"/revoke", ""))
	req.SetPathValue("id", missing)
	rec := httptest.NewRecorder()
	h.RevokeAdmin(rec, req)

	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "admin_not_found" {
		t.Errorf("status = %d (%s), want 404 admin_not_found", rec.Code, rec.Body.String())
	}
	for _, row := range rows() {
		if row.Metadata["outcome"] == "revoked" {
			t.Errorf("audit row claims a revocation that did not happen: %+v", row.Metadata)
		}
	}
}

// A failed login locks the account against further logins. Rejecting the session too
// made that a kill switch for anyone holding a client certificate and the username:
// five bad passwords, none of them needing to be close, and the super_admin working
// an incident is thrown out mid-session with nobody able to log in to help.
func TestALockoutStopsLoginsAndLeavesALiveSessionAlone(t *testing.T) {
	sessions := newFakeSessionRepo()
	admins := newFakeAdminRepo()
	until := time.Now().Add(time.Hour)
	admins.users["a1"] = &model.AdminUser{ID: "a1", LockedUntil: &until, TOTPVerified: true}
	token := "tok-locked"
	sessions.sessions["s1"] = &model.AdminSession{
		ID: "s1", AdminID: "a1", TokenHash: hashSessionToken(token),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	rec := httptest.NewRecorder()
	sessionAuthHandler(sessions, admins).ServeHTTP(rec, authedRequest(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s), want the live session to carry on", rec.Code, rec.Body.String())
	}
}

func TestCreateClientRequiresARoleAndAuditsWhatItGranted(t *testing.T) {
	h := newTestHandler(nil, nil, nil, nil)
	logger, rows := auditRows(t)
	h.auditLog = logger

	req := withActor(jsonReq(http.MethodPost, "/admin/clients", `{"name":"c1","scopes":["mint:token"]}`))
	rec := httptest.NewRecorder()
	h.CreateClient(rec, req)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "missing_role" {
		t.Errorf("no role: status = %d (%s), want 400 missing_role: the seed path already refuses this", rec.Code, rec.Body.String())
	}

	req = withActor(jsonReq(http.MethodPost, "/admin/clients", `{"name":"c1","role":"service","scopes":["mint:token","kms:unwrap"]}`))
	rec = httptest.NewRecorder()
	h.CreateClient(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body.String())
	}
	got := rows()
	if len(got) != 1 {
		t.Fatalf("audit rows = %d, want 1", len(got))
	}
	// A client that can mint tokens is exactly what an incident review goes looking for.
	if got[0].Metadata["role"] != "service" {
		t.Errorf("audit metadata role = %v", got[0].Metadata["role"])
	}
	scopes, _ := got[0].Metadata["scopes"].([]string)
	if strings.Join(scopes, " ") != "mint:token kms:unwrap" {
		t.Errorf("audit metadata scopes = %v, want the scopes granted", got[0].Metadata["scopes"])
	}
}

// These three keys are the server's own bookkeeping, not operator configuration.
// Writing admin_token_hash replaces the CLI credential, and deleting
// first_admin_bootstrapped_at reopens first boot.
func TestInternalConfigKeysCannotBeWrittenThroughTheAPI(t *testing.T) {
	for _, key := range []string{"admin_token_hash", "hmac_secret_fingerprint", "first_admin_bootstrapped_at"} {
		t.Run(key, func(t *testing.T) {
			var writes int
			h := newTestHandler(nil, nil, nil, nil)
			h.adminConfig = &mocks.MockAdminConfigRepo{
				SetFn:    func(context.Context, string, string) error { writes++; return nil },
				DeleteFn: func(context.Context, string) error { writes++; return nil },
			}

			put := withActor(jsonReq(http.MethodPut, "/admin/config/"+key, `{"value":"attacker"}`))
			put.SetPathValue("key", key)
			rec := httptest.NewRecorder()
			h.UpdateConfig(rec, put)
			if rec.Code != http.StatusForbidden || errorCode(t, rec) != "reserved_key" {
				t.Errorf("PUT = %d (%s), want 403 reserved_key", rec.Code, rec.Body.String())
			}

			del := withActor(jsonReq(http.MethodDelete, "/admin/config/"+key, ""))
			del.SetPathValue("key", key)
			rec = httptest.NewRecorder()
			h.DeleteConfig(rec, del)
			if rec.Code != http.StatusForbidden || errorCode(t, rec) != "reserved_key" {
				t.Errorf("DELETE = %d (%s), want 403 reserved_key", rec.Code, rec.Body.String())
			}
			if writes != 0 {
				t.Errorf("%d writes reached the store", writes)
			}
		})
	}
}

func TestOrdinaryConfigKeysStillWrite(t *testing.T) {
	var wrote string
	h := newTestHandler(nil, nil, nil, nil)
	h.adminConfig = &mocks.MockAdminConfigRepo{
		SetFn: func(_ context.Context, key, _ string) error { wrote = key; return nil },
	}
	// An ordinary key is one the operator allowlist admits (ADMIN_GW_CONFIG_KEY_ALLOWLIST,
	// default ops.*); the reserved-key refusal must not reach it.
	req := withActor(jsonReq(http.MethodPut, "/admin/config/ops.site_name", `{"value":"x"}`))
	req.SetPathValue("key", "ops.site_name")
	rec := httptest.NewRecorder()
	h.UpdateConfig(rec, req)
	if rec.Code != http.StatusOK || wrote != "ops.site_name" {
		t.Errorf("status = %d, wrote %q: the refusal reaches too far", rec.Code, wrote)
	}
}

// The column only ever holds a folded address and the query is exact, so a search
// typed the way it appears in a support ticket found nothing and looked like
// "no such user".
func TestAdminEmailSearchFoldsTheAddress(t *testing.T) {
	var asked string
	h := newTestHandler(nil, &mocks.MockUserRepo{
		GetByEmailFn: func(_ context.Context, e string) (*model.User, error) {
			asked = e
			return &model.User{ID: "u-1", Email: e}, nil
		},
	}, nil, nil)
	req := withActor(httptest.NewRequest(http.MethodGet, "/admin/users?q=%20Alice.Search@Test.com%20", nil))
	rec := httptest.NewRecorder()
	h.ListUsers(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body.String())
	}
	if asked != "alice.search@test.com" {
		t.Errorf("looked up %q, want the folded alice.search@test.com", asked)
	}
}
