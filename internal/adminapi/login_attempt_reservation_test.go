package adminapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// V42C-20. The lockout check read a row fetched before Argon2, so a burst of
// parallel logins all passed it and each got a full password check. Attempts
// are now reserved on the counter first, and one past the budget is refused
// without a check. Run with -race.
func TestAdminLogin_ParallelWrongPasswordsNeverExceedTheBudget(t *testing.T) {
	const budget, burst = 5, 24

	var mu sync.Mutex
	reasons := map[string]int{}
	logger := audit.NewLogger(&mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		if e.EventType == audit.AdminLoginFailure {
			mu.Lock()
			reasons[e.Metadata["reason"].(string)]++
			mu.Unlock()
		}
		return nil
	}}, 0)

	repo := newFakeAdminRepo()
	admin := seedAdmin(t, repo, "root", "the-real-admin-password")
	h := NewAuthHandler(repo, newFakeSessionRepo(), logger, make([]byte, 32), "", time.Hour, budget, time.Hour)

	start := make(chan struct{})
	var wg sync.WaitGroup
	codes := make([]int, burst)
	for i := range burst {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			rec := httptest.NewRecorder()
			h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"wrong-password"}`))
			codes[i] = rec.Code
		}(i)
	}
	close(start)
	wg.Wait()

	for i, code := range codes {
		if code != http.StatusUnauthorized {
			t.Errorf("attempt %d: status = %d, want 401", i, code)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if checked := reasons["wrong_password"]; checked > budget {
		t.Fatalf("%d of %d parallel wrong passwords were checked; the budget is %d", checked, burst, budget)
	}
	if reasons["wrong_password"]+reasons["attempt_budget_spent"]+reasons["account_locked"] != burst {
		t.Errorf("reasons = %v, want every attempt accounted for", reasons)
	}
	repo.mu.Lock()
	locked := repo.users[admin.ID].LockedUntil
	repo.mu.Unlock()
	if locked == nil || !locked.After(time.Now()) {
		t.Error("the burst did not lock the account")
	}
}

// A right password is refunded: it does not spend the budget it was reserved
// from, and a wrong one keeps its charge.
func TestAdminLogin_ARightPasswordIsRefunded(t *testing.T) {
	repo := newFakeAdminRepo()
	admin := seedAdmin(t, repo, "root", "the-real-admin-password")
	h := NewAuthHandler(repo, newFakeSessionRepo(), testAuditLog(), make([]byte, 32), "", time.Hour, 5, time.Hour)

	rec := httptest.NewRecorder()
	h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"wrong-password"}`))
	if got := repo.failed[admin.ID]; got != 1 {
		t.Fatalf("after one wrong password the count is %d, want 1", got)
	}
	rec = httptest.NewRecorder()
	h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"the-real-admin-password"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("right password: status = %d", rec.Code)
	}
	if got := repo.failed[admin.ID]; got != 1 {
		t.Fatalf("after the right password the count is %d, want 1: its own reservation is refunded", got)
	}
}

// An attempt whose reservation is past the budget is refused even with the
// right password: it is never checked.
func TestAdminLogin_AReservationPastTheBudgetIsNotChecked(t *testing.T) {
	repo := newFakeAdminRepo()
	admin := seedAdmin(t, repo, "root", "the-real-admin-password")
	repo.failed[admin.ID] = 5 // spent by attempts still in flight; no lock yet
	sessions := newFakeSessionRepo()
	h := NewAuthHandler(repo, sessions, testAuditLog(), make([]byte, 32), "", time.Hour, 5, time.Hour)

	rec := httptest.NewRecorder()
	h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"root","password":"the-real-admin-password"}`))
	if rec.Code != http.StatusUnauthorized || len(sessions.sessions) != 0 {
		t.Fatalf("status = %d sessions = %d, want 401 and none", rec.Code, len(sessions.sessions))
	}
	if l := repo.users[admin.ID].LockedUntil; l == nil || !l.After(time.Now()) {
		t.Error("an over-budget attempt did not make sure the account is locked")
	}
}

// The password change reserves the same way.
func TestChangePassword_AReservationPastTheBudgetIsNotChecked(t *testing.T) {
	f := newPWChangeFixture(t)
	f.admins.failed[f.admin.ID] = 3 // newTestAuth's budget is 3
	rec := f.post(t, pwBody(pwChangeOld, pwChangeNew, currentCode(t)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if rows := f.rows(audit.AdminPasswordChange); len(rows) != 1 || rows[0].Metadata["reason"] != "attempt_budget_spent" {
		t.Fatalf("rows = %+v", rows)
	}
	if ok := f.admins.users[f.admin.ID].PasswordHash == f.admin.PasswordHash; !ok {
		t.Fatal("the password changed past the budget")
	}
}
