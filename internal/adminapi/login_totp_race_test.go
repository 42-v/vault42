package adminapi

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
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

// captureAdminLog sends the standard logger to a buffer for the test.
func captureAdminLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return &buf
}

// A raced session that cannot be withdrawn is still refused, and the failure to
// withdraw it is logged for the operator.
func TestAdminLogin_RacedSessionThatCannotBeWithdrawnIsLogged(t *testing.T) {
	repo := newFakeAdminRepo()
	admin := seedAdmin(t, repo, "root", "the-real-admin-password")
	admin.TOTPVerified, admin.TOTPSecretEnc = true, "enc"
	sessions := &fakeSessionRepoWithErr{fakeSessionRepo: newFakeSessionRepo(), errRevoke: errors.New("revoke failed")}
	logs := captureAdminLog(t)

	h := NewAuthHandler(enrolledDuringLogin{repo}, sessions, testAuditLog(), make([]byte, 32), "", time.Hour, 5, 30*time.Minute)
	rec := httptest.NewRecorder()
	h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"the-real-admin-password"}`))

	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatalf("status = %d body = %s; want 401 and no token", rec.Code, rec.Body.String())
	}
	want := "admin-gateway: could not withdraw a password-only session raced by TOTP enrolment: revoke failed"
	if !strings.Contains(logs.String(), want) {
		t.Fatalf("log does not carry %q: %q", want, logs.String())
	}
}

// vanishedDuringLogin answers the login's lookup by name, then has no row for
// the account's ID.
type vanishedDuringLogin struct{ *fakeAdminRepo }

func (vanishedDuringLogin) GetByID(context.Context, string) (*model.AdminUser, error) {
	return nil, nil
}

// A session whose account cannot be read back is not handed out: the session
// is withdrawn and the login answers 500, not a password-only success.
func TestAdminLogin_SessionWithAnUnreadableAccountIsWithdrawn(t *testing.T) {
	for name, wrap := range map[string]func(*fakeAdminRepo) repository.AdminUserRepository{
		"read fails": func(r *fakeAdminRepo) repository.AdminUserRepository {
			r.errGetByID = errors.New("database unavailable")
			return r
		},
		"row gone": func(r *fakeAdminRepo) repository.AdminUserRepository { return vanishedDuringLogin{r} },
	} {
		t.Run(name, func(t *testing.T) {
			repo := newFakeAdminRepo()
			seedAdmin(t, repo, "root", "the-real-admin-password")
			sessions := newFakeSessionRepo()

			h := NewAuthHandler(wrap(repo), sessions, testAuditLog(), make([]byte, 32), "", time.Hour, 5, 30*time.Minute)
			rec := httptest.NewRecorder()
			h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"the-real-admin-password"}`))

			if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), `"token"`) {
				t.Fatalf("status = %d body = %s; want 500 and no token", rec.Code, rec.Body.String())
			}
			if len(sessions.sessions) != 1 {
				t.Fatalf("sessions = %d; the login did not reach the re-read", len(sessions.sessions))
			}
			for _, s := range sessions.sessions {
				if !s.Revoked {
					t.Fatal("the session of an account that could not be read back is live")
				}
			}
		})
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
