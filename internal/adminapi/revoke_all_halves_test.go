package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/42-v/vault42/tests/mocks"
)

// R6 V2-5. v2 skipped the refresh revocation when the access-token stamp
// failed, so a missing migration 051, a missing grant or one failed statement
// turned revoke-all into a no-op. Both halves now run, and each is reported.
func TestRevokeAllSessions_RevokesRefreshTokensWhenTheStampFails(t *testing.T) {
	var order []string
	users := &mocks.MockUserRepo{InvalidateAllFn: func(context.Context) error {
		order = append(order, "access")
		return errors.New(`relation "auth.global_session_epoch" does not exist`)
	}}
	tokens := &mocks.MockRefreshTokenRepo{RevokeAllFn: func(context.Context) error { order = append(order, "refresh"); return nil }}
	logger, _ := auditCapture()
	h := &Handler{users: users, tokens: tokens, auditLog: logger}

	rec := httptest.NewRecorder()
	h.RevokeAllSessions(rec, banReq("/admin/sessions/revoke-all", "", ""))
	if len(order) != 2 || order[0] != "access" || order[1] != "refresh" {
		t.Fatalf("calls = %v, want the stamp and then the refresh revocation", order)
	}
	body := decodeBody(t, rec)
	if rec.Code != http.StatusInternalServerError || body["error"] != "revoke_all_incomplete" ||
		body["access_tokens_ended"] != false || body["refresh_tokens_ended"] != true {
		t.Fatalf("status %d body %v; want 500 revoke_all_incomplete saying refresh tokens ended and access tokens did not", rec.Code, body)
	}

	// Both failing is reported as both failing.
	order = nil
	tokens.RevokeAllFn = func(context.Context) error { order = append(order, "refresh"); return errors.New("statement timeout") }
	rec = httptest.NewRecorder()
	h.RevokeAllSessions(rec, banReq("/admin/sessions/revoke-all", "", ""))
	body = decodeBody(t, rec)
	if len(order) != 2 || rec.Code != http.StatusInternalServerError || body["access_tokens_ended"] != false || body["refresh_tokens_ended"] != false {
		t.Fatalf("calls %v status %d body %v", order, rec.Code, body)
	}
}
