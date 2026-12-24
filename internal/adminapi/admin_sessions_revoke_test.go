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
	"github.com/42-v/vault42/internal/model"
)

// V42C-3: nothing on the gateway could end another admin's session short of
// deleting the account. The route lives behind admins:revoke; these drive the
// handler.

const adminSessionsSelf = "00000000-0000-0000-0000-000000000099" // withActor's id

// sweepSessionRepo makes RevokeAllForAdmin real and lets it, or the listing,
// fail.
type sweepSessionRepo struct {
	*fakeSessionRepo
	errSweep, errList error
}

func (s *sweepSessionRepo) RevokeAllForAdmin(_ context.Context, adminID string) error {
	if s.errSweep != nil {
		return s.errSweep
	}
	for _, sess := range s.sessions {
		if sess.AdminID == adminID {
			sess.Revoked = true
		}
	}
	return nil
}

func (s *sweepSessionRepo) ListByAdmin(ctx context.Context, adminID string) ([]*model.AdminSession, error) {
	if s.errList != nil {
		return nil, s.errList
	}
	return s.fakeSessionRepo.ListByAdmin(ctx, adminID)
}

func adminSessionsFixture(t *testing.T) (*Handler, *fakeAdminRepo, *sweepSessionRepo, *adminapiCollectedAudit) {
	t.Helper()
	admins := newFakeAdminRepo()
	admins.users["a1"] = &model.AdminUser{ID: "a1", Username: "ops"}
	admins.users[adminSessionsSelf] = &model.AdminUser{ID: adminSessionsSelf, Username: "actor"}
	sessions := &sweepSessionRepo{fakeSessionRepo: newFakeSessionRepo()}
	for id, owner := range map[string]string{
		"a1-laptop": "a1", "a1-stolen": "a1", "own-current": adminSessionsSelf, "own-other": adminSessionsSelf,
	} {
		sessions.sessions[id] = &model.AdminSession{ID: id, AdminID: owner, ExpiresAt: time.Now().Add(time.Hour)}
	}
	h := newTestHandler(admins, nil, nil, nil)
	h.sessions = sessions
	collected := &adminapiCollectedAudit{}
	h.auditLog = collected.logger()
	return h, admins, sessions, collected
}

func revokeAdminSessions(h *Handler, id string, current *model.AdminSession) *httptest.ResponseRecorder {
	r := withActor(httptest.NewRequest(http.MethodPost, "/admin/admins/x/sessions/revoke", nil))
	r = r.WithContext(WithSession(r.Context(), current))
	r.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	h.RevokeAdminSessions(rec, r)
	return rec
}

func TestRevokeAdminSessions_EndsAnotherAdminsSessionsAndLeavesTheAccount(t *testing.T) {
	h, admins, sessions, collected := adminSessionsFixture(t)
	rec := revokeAdminSessions(h, "a1", sessions.sessions["own-current"])
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"current_session_kept":false`) {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	for id, s := range sessions.sessions {
		if want := s.AdminID == "a1"; s.Revoked != want {
			t.Errorf("session %s revoked = %v, want %v", id, s.Revoked, want)
		}
	}
	if admins.users["a1"] == nil {
		t.Error("the account went with its sessions")
	}
	assertAdminSessionsRow(t, collected, "revoked")
}

func TestRevokeAdminSessions_OnYourselfKeepsTheSessionInUse(t *testing.T) {
	h, _, sessions, _ := adminSessionsFixture(t)
	rec := revokeAdminSessions(h, adminSessionsSelf, sessions.sessions["own-current"])
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"current_session_kept":true`) {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if sessions.sessions["own-current"].Revoked {
		t.Error("the session making the request was ended")
	}
	if !sessions.sessions["own-other"].Revoked {
		t.Error("the caller's other session is still live")
	}
	if sessions.sessions["a1-stolen"].Revoked {
		t.Error("another admin's session was ended")
	}
}

func TestRevokeAdminSessions_Refusals(t *testing.T) {
	h, admins, sessions, _ := adminSessionsFixture(t)
	if rec := revokeAdminSessions(h, "", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("no id = %d, want 400", rec.Code)
	}
	if rec := revokeAdminSessions(h, "nobody", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown admin = %d, want 404", rec.Code)
	}
	admins.errGetByID = errors.New("db down")
	if rec := revokeAdminSessions(h, "a1", nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("unreadable admin = %d, want 500", rec.Code)
	}
	if sessions.sessions["a1-stolen"].Revoked {
		t.Error("a refused request ended a session")
	}
}

// A sweep that failed must not answer 200, and must leave a row saying so.
func TestRevokeAdminSessions_AFailedSweepIsReportedAndAudited(t *testing.T) {
	for name, tc := range map[string]struct {
		id  string
		arm func(*sweepSessionRepo)
	}{
		"another admin": {"a1", func(s *sweepSessionRepo) { s.errSweep = errors.New("db down") }},
		"yourself":      {adminSessionsSelf, func(s *sweepSessionRepo) { s.errList = errors.New("db down") }},
	} {
		t.Run(name, func(t *testing.T) {
			h, _, sessions, collected := adminSessionsFixture(t)
			tc.arm(sessions)
			if rec := revokeAdminSessions(h, tc.id, sessions.sessions["own-current"]); rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500", rec.Code)
			}
			assertAdminSessionsRow(t, collected, "failed")
		})
	}
}

// anySpellingRepo reads an id the way PostgreSQL reads a UUID: case does not
// matter, and the row that comes back carries the canonical form.
type anySpellingRepo struct{ *fakeAdminRepo }

func (r anySpellingRepo) GetByID(ctx context.Context, id string) (*model.AdminUser, error) {
	return r.fakeAdminRepo.GetByID(ctx, strings.ToLower(id))
}

func (r anySpellingRepo) Revoke(ctx context.Context, id string) error {
	return r.fakeAdminRepo.Revoke(ctx, strings.ToLower(id))
}

// Both routes compared the caller's id with the path as it was typed. Your own
// id in upper case was somebody else's: it ended the session in use, and it
// deleted the account that cannot_revoke_self protects.
func TestYourOwnAccountIsRecognizedInAnySpellingOfItsID(t *testing.T) {
	const self = "aaaaaaaa-0000-4000-8000-00000000000a"
	h, admins, sessions, _ := adminSessionsFixture(t)
	admins.users[self] = &model.AdminUser{ID: self, Username: "root"}
	h.admins = anySpellingRepo{admins}
	current := &model.AdminSession{ID: "root-current", AdminID: self, ExpiresAt: time.Now().Add(time.Hour)}
	sessions.sessions["root-current"] = current

	call := func(fn http.HandlerFunc) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/admin/admins/x/revoke", nil)
		r = r.WithContext(WithSession(WithAdmin(r.Context(), admins.users[self]), current))
		r.SetPathValue("id", strings.ToUpper(self))
		rec := httptest.NewRecorder()
		fn(rec, r)
		return rec
	}
	if rec := call(h.RevokeAdminSessions); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"current_session_kept":true`) {
		t.Errorf("sessions/revoke on yourself = %d %s", rec.Code, rec.Body.String())
	}
	if sessions.sessions["root-current"].Revoked {
		t.Error("the session making the request was ended")
	}
	if rec := call(h.RevokeAdmin); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "cannot_revoke_self") {
		t.Errorf("revoke on yourself = %d %s, want cannot_revoke_self", rec.Code, rec.Body.String())
	}
	if admins.users[self] == nil {
		t.Error("the caller deleted their own account")
	}
}

func assertAdminSessionsRow(t *testing.T, collected *adminapiCollectedAudit, outcome string) {
	t.Helper()
	for _, e := range collected.snapshot() {
		if e.EventType != audit.AdminSessionRevoke {
			continue
		}
		if e.Metadata["outcome"] != outcome || e.Metadata["target"] != "admin_sessions" {
			t.Fatalf("admin_session_revoke metadata = %v, want outcome %s on admin_sessions", e.Metadata, outcome)
		}
		return
	}
	t.Fatal("no admin_session_revoke row")
}
