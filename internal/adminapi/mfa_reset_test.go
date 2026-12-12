package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/rbac"
	"github.com/42-v/vault42/tests/mocks"
)

type mfaResetFixture struct {
	h                                *Handler
	totpGone, webauthnGone, codeGone bool
	revoked                          bool
	lockouts                         *mocks.MockMFALockoutRepo
	mu                               sync.Mutex
	events                           []*model.AuditEntry
}

func newMFAResetFixture(t *testing.T, user *model.User) *mfaResetFixture {
	t.Helper()
	f := &mfaResetFixture{lockouts: &mocks.MockMFALockoutRepo{}}
	users := &mocks.MockUserRepo{GetByIDFn: func(_ context.Context, _ string) (*model.User, error) {
		return user, nil
	}}
	auditRepo := &mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.events = append(f.events, e)
		return nil
	}}
	tokens := &mocks.MockRefreshTokenRepo{RevokeAllForUserFn: func(_ context.Context, _ string) error {
		f.revoked = true
		return nil
	}}
	f.h = NewHandler(users, &mocks.MockClientRepo{}, tokens, auditRepo,
		newFakeAdminRepo(), newFakeSessionRepo(), &mocks.MockAdminConfigRepo{}, nil,
		audit.NewLogger(auditRepo, 0), make([]byte, 32), "")
	f.h.SetMFARepos(
		&mocks.MockTOTPRepo{DeleteByUserIDFn: func(_ context.Context, _ string) error { f.totpGone = true; return nil }},
		&mocks.MockWebAuthnRepo{DeleteAllForUserFn: func(_ context.Context, _ string) error { f.webauthnGone = true; return nil }},
		&mocks.MockBackupCodeRepo{PurgeAllForUserFn: func(_ context.Context, _ string) error { f.codeGone = true; return nil }},
		f.lockouts,
	)
	return f
}

func (f *mfaResetFixture) lock(t *testing.T, userID string) {
	t.Helper()
	until := time.Now().Add(time.Hour)
	for i := 0; i < 10; i++ {
		if _, err := f.lockouts.RecordFailure(context.Background(), userID, time.Now(), func(int) time.Time { return until }); err != nil {
			t.Fatalf("seed lockout: %v", err)
		}
	}
}

// R2-CHAIN-2: an account gated by a second factor its owner does not hold had
// no way back short of SQL. A planted authenticator survives a password reset
// and blocks the mailed-code fallback, and nothing on the admin plane touched
// a user's factors.
func TestResetUserMFA_RemovesEveryFactorClearsTheLockAndIsAudited(t *testing.T) {
	f := newMFAResetFixture(t, &model.User{ID: "u1", Email: "owner@example.com"})
	f.lock(t, "u1")

	rec := httptest.NewRecorder()
	r := withActor(jsonReq(http.MethodPost, "/admin/users/u1/reset-mfa", `{"reason":"lost phone, verified by support"}`))
	r.SetPathValue("id", "u1")
	f.h.ResetUserMFA(rec, r)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "mfa_reset") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if !f.totpGone || !f.webauthnGone || !f.codeGone {
		t.Fatalf("a factor was left behind: totp=%v webauthn=%v backup=%v", f.totpGone, f.webauthnGone, f.codeGone)
	}
	if row, _ := f.lockouts.Get(context.Background(), "u1"); row != nil {
		t.Fatalf("the second-factor lock survived the reset: %+v", row)
	}
	if !f.revoked {
		t.Fatal("the account's sessions were left alive")
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.events {
		if e.EventType != audit.AdminUserMFAReset {
			continue
		}
		if e.Metadata["target_user"] != "u1" || e.Metadata["reason"] != "lost phone, verified by support" {
			t.Fatalf("audit row does not name the target and reason: %+v", e.Metadata)
		}
		return
	}
	t.Fatalf("no %s audit row among %d", audit.AdminUserMFAReset, len(f.events))
}

func TestResetUserMFA_Refusals(t *testing.T) {
	t.Run("erased account", func(t *testing.T) {
		f := newMFAResetFixture(t, &model.User{ID: "u1", Deleted: true})
		rec := httptest.NewRecorder()
		r := withActor(jsonReq(http.MethodPost, "/admin/users/u1/reset-mfa", ``))
		r.SetPathValue("id", "u1")
		f.h.ResetUserMFA(rec, r)
		if rec.Code != http.StatusNotFound || f.totpGone {
			t.Fatalf("status %d, totp deleted=%v", rec.Code, f.totpGone)
		}
	})
	t.Run("stores not wired", func(t *testing.T) {
		h := newTestHandler(nil, nil, nil, nil)
		rec := httptest.NewRecorder()
		r := withActor(jsonReq(http.MethodPost, "/admin/users/u1/reset-mfa", ``))
		r.SetPathValue("id", "u1")
		h.ResetUserMFA(rec, r)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status %d, want 503", rec.Code)
		}
	})
	t.Run("store failure is not reported as success", func(t *testing.T) {
		f := newMFAResetFixture(t, &model.User{ID: "u1"})
		f.h.totp = &mocks.MockTOTPRepo{DeleteByUserIDFn: func(_ context.Context, _ string) error { return errors.New("db") }}
		rec := httptest.NewRecorder()
		r := withActor(jsonReq(http.MethodPost, "/admin/users/u1/reset-mfa", ``))
		r.SetPathValue("id", "u1")
		f.h.ResetUserMFA(rec, r)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status %d, want 500", rec.Code)
		}
	})
}

func (f *mfaResetFixture) resetMFA() *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r := withActor(jsonReq(http.MethodPost, "/admin/users/u1/reset-mfa", ``))
	r.SetPathValue("id", "u1")
	f.h.ResetUserMFA(rec, r)
	return rec
}

func (f *mfaResetFixture) resetAudit() *model.AuditEntry {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.events {
		if e.EventType == audit.AdminUserMFAReset {
			return e
		}
	}
	return nil
}

// The stores are reached in order and the first that fails ends the request
// with a 500: what came after it is not touched and no reset is audited.
func TestResetUserMFA_AFailingStoreStopsTheReset(t *testing.T) {
	failing := errors.New("db")
	for name, tc := range map[string]struct {
		edit    func(*mfaResetFixture)
		reached func(*mfaResetFixture) bool
	}{
		"webauthn": {
			edit: func(f *mfaResetFixture) {
				f.h.webauthn = &mocks.MockWebAuthnRepo{DeleteAllForUserFn: func(context.Context, string) error { return failing }}
			},
			reached: func(f *mfaResetFixture) bool { return f.codeGone },
		},
		"backup codes": {
			edit: func(f *mfaResetFixture) {
				f.h.backupCodes = &mocks.MockBackupCodeRepo{PurgeAllForUserFn: func(context.Context, string) error { return failing }}
			},
			reached: func(f *mfaResetFixture) bool { return f.revoked },
		},
		"second-factor lock": {
			edit:    func(f *mfaResetFixture) { f.lockouts.Err = failing },
			reached: func(f *mfaResetFixture) bool { return f.revoked },
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newMFAResetFixture(t, &model.User{ID: "u1"})
			tc.edit(f)

			rec := f.resetMFA()

			if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "mfa_reset") {
				t.Fatalf("status %d body %s; want 500", rec.Code, rec.Body.String())
			}
			if tc.reached(f) {
				t.Error("the reset went on past the store that failed")
			}
			if e := f.resetAudit(); e != nil {
				t.Errorf("a failed reset was audited: %+v", e.Metadata)
			}
		})
	}
}

// The factors are gone whether or not the sessions could be ended, so the reset
// answers 200; the answer and the audit row say the sessions were not revoked.
func TestResetUserMFA_SessionsNotRevokedAreReportedSo(t *testing.T) {
	for name, edit := range map[string]func(*mfaResetFixture){
		"no token store": func(f *mfaResetFixture) { f.h.tokens = nil },
		"revoke fails": func(f *mfaResetFixture) {
			f.h.tokens = &mocks.MockRefreshTokenRepo{RevokeAllForUserFn: func(context.Context, string) error {
				return errors.New("refresh store unavailable")
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newMFAResetFixture(t, &model.User{ID: "u1"})
			edit(f)

			rec := f.resetMFA()

			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sessions_revoked":false`) {
				t.Fatalf("status %d body %s; want 200 with sessions_revoked false", rec.Code, rec.Body.String())
			}
			e := f.resetAudit()
			if e == nil || e.Metadata["sessions_revoked"] != false {
				t.Fatalf("audit row does not record the unrevoked sessions: %+v", e)
			}
		})
	}
}

// The route removes the last barrier in front of an account whose password is
// known, so it sits with the other irreversible user operations: super_admin
// only.
func TestResetUserMFA_IsSuperAdminOnly(t *testing.T) {
	for _, role := range []rbac.Role{rbac.RoleOperator, rbac.RoleViewer} {
		if rbac.HasPermission(role, rbac.UsersUnenroll) {
			t.Errorf("role %q may reset a user's second factors", role)
		}
	}
	if !rbac.HasPermission(rbac.RoleSuperAdmin, rbac.UsersUnenroll) {
		t.Error("super_admin cannot reset a user's second factors")
	}
}

// AUTH-2: the terminal second-factor lock is cleared by an operator through
// the unlock route that already exists, without removing the factors.
func TestUnlockUser_ClearsTheSecondFactorLock(t *testing.T) {
	f := newMFAResetFixture(t, &model.User{ID: "u1"})
	f.lock(t, "u1")

	rec := httptest.NewRecorder()
	r := withActor(httptest.NewRequest(http.MethodPost, "/admin/users/u1/unlock", nil))
	r.SetPathValue("id", "u1")
	f.h.UnlockUser(rec, r)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if row, _ := f.lockouts.Get(context.Background(), "u1"); row != nil {
		t.Fatalf("unlock left the second-factor lock: %+v", row)
	}
	if f.totpGone || f.webauthnGone || f.codeGone {
		t.Fatal("unlock removed a factor; that is reset-mfa's job")
	}
}

// An unlock whose second-factor lock could not be cleared is reported as a
// failure and not audited: the owner still could not pass a second factor.
func TestUnlockUser_ALockThatCannotBeClearedIsAFailure(t *testing.T) {
	f := newMFAResetFixture(t, &model.User{ID: "u1"})
	f.lockouts.Err = errors.New("db")

	rec := httptest.NewRecorder()
	r := withActor(httptest.NewRequest(http.MethodPost, "/admin/users/u1/unlock", nil))
	r.SetPathValue("id", "u1")
	f.h.UnlockUser(rec, r)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d body %s; want 500", rec.Code, rec.Body.String())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.events {
		if e.EventType == audit.AdminUserUnlock {
			t.Fatalf("an unlock that left the lock was audited: %+v", e.Metadata)
		}
	}
}
