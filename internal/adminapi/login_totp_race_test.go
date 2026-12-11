package adminapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
)

// enrolledDuringLogin hands Login the row as it was before the owner's TOTP
// enrolment committed, while every later read sees the enrolment.
type enrolledDuringLogin struct{ *fakeAdminRepo }

func (r enrolledDuringLogin) GetByUsername(ctx context.Context, name string) (*model.AdminUser, error) {
	u, err := r.fakeAdminRepo.GetByUsername(ctx, name)
	if err != nil || u == nil {
		return u, err
	}
	stale := *u
	stale.TOTPVerified, stale.TOTPSecretEnc = false, ""
	return &stale, nil
}

// R5-PLAT-6. A password-only login whose row was read before TOTP enrolment
// committed, and whose session lands after the enrolment's sweep listed
// sessions, must not come out holding a live session.
func TestAdminLogin_PasswordOnlySessionRacedByEnrolmentIsWithdrawn(t *testing.T) {
	repo := newFakeAdminRepo()
	admin := seedAdmin(t, repo, "root", "the-real-admin-password")
	admin.TOTPVerified, admin.TOTPSecretEnc = true, "enc"
	sessions := newFakeSessionRepo()

	h := NewAuthHandler(enrolledDuringLogin{repo}, sessions, testAuditLog(), make([]byte, 32), "", time.Hour, 5, 30*time.Minute)
	rec := httptest.NewRecorder()
	h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"the-real-admin-password"}`))
	if rec.Code == http.StatusOK {
		t.Fatalf("login raced by enrolment answered 200 with a password-only session: %s", rec.Body.String())
	}
	for _, s := range sessions.sessions {
		if !s.Revoked {
			t.Fatalf("session %s survived the enrolment it raced", s.ID)
		}
	}
}

// The ordinary pre-enrolment login (no TOTP yet, none racing) still succeeds.
func TestAdminLogin_PreEnrolmentLoginStillWorks(t *testing.T) {
	repo := newFakeAdminRepo()
	seedAdmin(t, repo, "root", "the-real-admin-password")
	h := NewAuthHandler(repo, newFakeSessionRepo(), testAuditLog(), make([]byte, 32), "", time.Hour, 5, 30*time.Minute)
	rec := httptest.NewRecorder()
	h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"the-real-admin-password"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
