package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// V5: a ban revoked the refresh families, and the access token already issued
// kept reading and writing for the rest of its lifetime. The ban now stamps
// sessions_valid_after, which is the only thing the web server can see from
// here: the gateway shares no cache with it.
func TestBanUser_EndsTheAccessTokensAlreadyIssued(t *testing.T) {
	users := newBanRecorder(&model.User{ID: "u-1", Email: "rider@example.test"})
	var invalidated []string
	users.InvalidateSessionsFn = func(_ context.Context, id string) (time.Time, error) {
		invalidated = append(invalidated, id)
		return time.Time{}, nil
	}
	logger, rows := auditCapture()
	h := &Handler{users: users, tokens: &mocks.MockRefreshTokenRepo{}, auditLog: logger}

	rec := httptest.NewRecorder()
	h.BanUser(rec, banReq("/admin/users/u-1/ban", "u-1", `{"reason":"fraud"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if len(invalidated) != 1 || invalidated[0] != "u-1" {
		t.Errorf("InvalidateSessions calls = %v, want [u-1]: the banned account's access token is still honoured", invalidated)
	}
	if body := decodeBody(t, rec); body["sessions_revoked"] != true {
		t.Errorf("sessions_revoked = %v, want true", body["sessions_revoked"])
	}

	// A stamp that failed is the operator's to know about, the same way a
	// failed refresh revocation is.
	users.InvalidateSessionsFn = func(context.Context, string) (time.Time, error) { return time.Time{}, errors.New("db down") }
	rec = httptest.NewRecorder()
	h.BanUser(rec, banReq("/admin/users/u-1/ban", "u-1", `{"reason":"fraud"}`))
	if body := decodeBody(t, rec); body["sessions_revoked"] != false {
		t.Errorf("sessions_revoked = %v after the stamp failed, want false", body["sessions_revoked"])
	}
	if last := (*rows)[len(*rows)-1]; last.Metadata["sessions_revoked"] != false {
		t.Errorf("audit sessions_revoked = %v after the stamp failed, want false", last.Metadata["sessions_revoked"])
	}
}

// The fleet-wide control revoked every refresh token and no access token.
func TestRevokeAllSessions_EndsEveryAccessToken(t *testing.T) {
	stamped := 0
	users := &mocks.MockUserRepo{InvalidateAllFn: func(context.Context) error { stamped++; return nil }}
	logger, _ := auditCapture()
	h := &Handler{users: users, tokens: &mocks.MockRefreshTokenRepo{}, auditLog: logger}

	rec := httptest.NewRecorder()
	h.RevokeAllSessions(rec, banReq("/admin/sessions/revoke-all", "", ""))
	if rec.Code != http.StatusOK || stamped != 1 {
		t.Errorf("status = %d, InvalidateAllSessions calls = %d; want 200 and 1", rec.Code, stamped)
	}

	users.InvalidateAllFn = func(context.Context) error { return errors.New("db down") }
	rec = httptest.NewRecorder()
	h.RevokeAllSessions(rec, banReq("/admin/sessions/revoke-all", "", ""))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d when the stamp failed, want 500: a containment control must not report success it did not deliver", rec.Code)
	}
}

// R5-AUTH-1: reset-mfa revoked the refresh families and answered
// sessions_revoked: true, while the access token that had planted the factor
// planted it again seconds later. It now stamps the epoch like every other
// admin containment action, and reports a failed stamp as a failed revocation.
func TestResetUserMFA_EndsTheAccessTokenThatPlantedTheFactor(t *testing.T) {
	f := newMFAResetFixture(t, &model.User{ID: "u1", Email: "owner@example.com"})
	users := f.h.users.(*mocks.MockUserRepo)
	var invalidated []string
	users.InvalidateSessionsFn = func(_ context.Context, id string) (time.Time, error) {
		invalidated = append(invalidated, id)
		return time.Time{}, nil
	}
	reset := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		r := withActor(jsonReq(http.MethodPost, "/admin/users/u1/reset-mfa", `{"reason":"planted factor"}`))
		r.SetPathValue("id", "u1")
		f.h.ResetUserMFA(rec, r)
		return rec
	}

	rec := reset()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if len(invalidated) != 1 || invalidated[0] != "u1" {
		t.Fatalf("InvalidateSessions calls = %v, want [u1]: the access token that planted the factor is still honoured", invalidated)
	}
	if body := decodeBody(t, rec); body["sessions_revoked"] != true {
		t.Errorf("sessions_revoked = %v, want true", body["sessions_revoked"])
	}

	users.InvalidateSessionsFn = func(context.Context, string) (time.Time, error) { return time.Time{}, errors.New("db down") }
	if body := decodeBody(t, reset()); body["sessions_revoked"] != false {
		t.Errorf("sessions_revoked = %v after the stamp failed, want false", body["sessions_revoked"])
	}
}

// R5-AUTH-5: revoke-all revoked the refresh tokens first and then ran the
// table-wide stamp, which timed out at scale and answered a bare 500 with
// every access token alive. The one-row stamp now runs first, and each half's
// outcome is reported.
func TestRevokeAllSessions_EndsAccessTokensFirstAndReportsEachHalf(t *testing.T) {
	var order []string
	users := &mocks.MockUserRepo{InvalidateAllFn: func(context.Context) error { order = append(order, "access"); return nil }}
	tokens := &mocks.MockRefreshTokenRepo{RevokeAllFn: func(context.Context) error { order = append(order, "refresh"); return errors.New("statement timeout") }}
	logger, _ := auditCapture()
	h := &Handler{users: users, tokens: tokens, auditLog: logger}

	rec := httptest.NewRecorder()
	h.RevokeAllSessions(rec, banReq("/admin/sessions/revoke-all", "", ""))
	if len(order) != 2 || order[0] != "access" {
		t.Fatalf("order = %v, want the access-token stamp first", order)
	}
	body := decodeBody(t, rec)
	if rec.Code != http.StatusInternalServerError || body["access_tokens_ended"] != true || body["refresh_tokens_ended"] != false {
		t.Fatalf("refresh revocation failed: status %d body %v; want 500 saying access tokens ended and refresh tokens did not", rec.Code, body)
	}

	order = nil
	users.InvalidateAllFn = func(context.Context) error { order = append(order, "access"); return errors.New("db down") }
	rec = httptest.NewRecorder()
	h.RevokeAllSessions(rec, banReq("/admin/sessions/revoke-all", "", ""))
	if body := decodeBody(t, rec); rec.Code != http.StatusInternalServerError || body["access_tokens_ended"] != false {
		t.Fatalf("stamp failed: status %d body %v", rec.Code, body)
	}
}
