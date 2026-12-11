package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// resetTokenFixture is a reset link stored in a real in-memory cache, so the
// tests below exercise the cache's own atomic GetAndDelete rather than a stub
// that answers whatever it is told.
type resetTokenFixture struct {
	cache   *cache.MemoryCache
	token   string
	key     string
	userID  string
	writes  atomic.Int32
	users   *mocks.MockUserRepo
	history *mocks.MockPasswordHistoryRepo
}

func newResetTokenFixture(t *testing.T) *resetTokenFixture {
	t.Helper()
	f := &resetTokenFixture{
		cache:  cache.NewMemoryCache(),
		token:  "a-live-reset-token",
		userID: "user-reset-token",
	}
	t.Cleanup(func() { _ = f.cache.Close() })
	f.key = "reset:" + vaultcrypto.SHA256Hex(f.token)
	if err := f.cache.Set(context.Background(), f.key, f.userID, time.Hour); err != nil {
		t.Fatalf("store reset token: %v", err)
	}
	f.users = &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "reset@example.com"}, nil
		},
		UpdatePasswordFn: func(context.Context, string, string) error {
			f.writes.Add(1)
			return nil
		},
	}
	f.history = &mocks.MockPasswordHistoryRepo{}
	return f
}

// resetLookup is a cache Get for a stub that resolves every reset token to
// userID. The account's current-link key ("pwreset_user:") is reported absent,
// which currentResetToken accepts, so the stub reaches the check under test
// instead of being refused as a superseded link.
func resetLookup(userID string) func(context.Context, string) (string, error) {
	return func(_ context.Context, key string) (string, error) {
		if strings.HasPrefix(key, "reset:") {
			return userID, nil
		}
		return "", cache.ErrNotFound
	}
}

func (f *resetTokenFixture) confirm(t *testing.T, password string) *httptest.ResponseRecorder {
	t.Helper()
	h := NewPasswordHandler(
		f.users, f.history, &mocks.MockRefreshTokenRepo{}, &mocks.MockEmailSender{},
		newTestAuditLogger(), f.cache, "https://vault.test", "TestVault", "", 15, nil, false,
	)
	req := httptest.NewRequest(http.MethodPost, "/auth/password/reset/confirm", jsonBody(t, map[string]string{
		"token": f.token, "password": password,
	}))
	rec := httptest.NewRecorder()
	h.ResetConfirm(rec, req)
	return rec
}

// The link was consumed before the new password was checked, so a password
// refused as recently used (or breached) spent it, and the user, who had done
// nothing wrong with the link, had to go back and request another mail.
func TestResetConfirm_ARefusedPasswordLeavesTheLinkUsable(t *testing.T) {
	const reused = "a passphrase this account used last month"
	reusedHash, err := vaultcrypto.HashPassword(reused)
	if err != nil {
		t.Fatalf("precompute history hash: %v", err)
	}
	f := newResetTokenFixture(t)
	f.history.GetRecentByUserFn = func(context.Context, string, int) ([]*model.PasswordHistory, error) {
		return []*model.PasswordHistory{{UserID: f.userID, PasswordHash: reusedHash}}, nil
	}

	rec := f.confirm(t, reused)
	if rec.Code != http.StatusBadRequest || acctErrorCode(t, rec) != "password_recently_used" {
		t.Fatalf("first confirm: %d %s, want 400 password_recently_used", rec.Code, rec.Body.String())
	}

	rec = f.confirm(t, "a passphrase this account has never used")
	if rec.Code != http.StatusOK {
		t.Fatalf("second confirm: %d %s, want 200: the refused password spent the link",
			rec.Code, rec.Body.String())
	}
	if got := f.writes.Load(); got != 1 {
		t.Fatalf("password writes = %d, want 1", got)
	}

	// Still single use once a password has been accepted.
	rec = f.confirm(t, "yet another passphrase nobody has used")
	if rec.Code != http.StatusBadRequest || acctErrorCode(t, rec) != "invalid_or_expired_token" {
		t.Fatalf("third confirm: %d %s, want 400 invalid_or_expired_token", rec.Code, rec.Body.String())
	}
	if got := f.writes.Load(); got != 1 {
		t.Fatalf("password writes = %d after a spent link was reused, want 1", got)
	}
}

// Every racer passes the lookup and the checks; only the atomic GetAndDelete
// decides, and it hands the token to exactly one of them.
func TestResetConfirm_ConcurrentConfirmsWithOneTokenNeverBothSucceed(t *testing.T) {
	f := newResetTokenFixture(t)

	const racers = 4
	start := make(chan struct{})
	codes := make([]int, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			codes[i] = f.confirm(t, "a passphrase racing for one link").Code
		}(i)
	}
	close(start)
	wg.Wait()

	succeeded := 0
	for _, code := range codes {
		if code == http.StatusOK {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("%d of %d confirms with one token succeeded (codes %v), want exactly 1",
			succeeded, racers, codes)
	}
	if got := f.writes.Load(); got != 1 {
		t.Fatalf("password writes = %d, want exactly 1", got)
	}
}

// The link can be retired while a confirm is between its lookup and its consume:
// a newer reset request or a password change deletes it. The confirm must then
// refuse rather than write on the strength of the lookup it made earlier.
func TestResetConfirm_ATokenDeletedBetweenLookupAndConsumeIsRefused(t *testing.T) {
	f := newResetTokenFixture(t)
	f.history.GetRecentByUserFn = func(ctx context.Context, _ string, _ int) ([]*model.PasswordHistory, error) {
		_ = f.cache.Delete(ctx, f.key)
		return nil, nil
	}

	rec := f.confirm(t, "a passphrase checked against a link since retired")
	if rec.Code != http.StatusBadRequest || acctErrorCode(t, rec) != "invalid_or_expired_token" {
		t.Fatalf("confirm: %d %s, want 400 invalid_or_expired_token", rec.Code, rec.Body.String())
	}
	if got := f.writes.Load(); got != 0 {
		t.Fatalf("password writes = %d, want 0: the write rode on a lookup of a retired link", got)
	}
}

// The consume must hand back the account the lookup saw. A different id means
// the password was checked against one account and would be written to another.
func TestResetConfirm_AConsumeThatNamesAnotherAccountIsRefused(t *testing.T) {
	written := false
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "reset@example.com"}, nil
		},
		UpdatePasswordFn: func(context.Context, string, string) error {
			written = true
			return nil
		},
	}
	c := &mocks.MockCache{
		GetFn:          resetLookup("user-looked-up"),
		GetAndDeleteFn: func(context.Context, string) (string, error) { return "user-other", nil },
	}
	h := NewPasswordHandler(
		users, &mocks.MockPasswordHistoryRepo{}, &mocks.MockRefreshTokenRepo{}, &mocks.MockEmailSender{},
		newTestAuditLogger(), c, "https://vault.test", "TestVault", "", 15, nil, false,
	)
	req := httptest.NewRequest(http.MethodPost, "/auth/password/reset/confirm", jsonBody(t, map[string]string{
		"token": "a-live-reset-token", "password": "a passphrase for the looked-up account",
	}))
	rec := httptest.NewRecorder()
	h.ResetConfirm(rec, req)

	if rec.Code != http.StatusBadRequest || acctErrorCode(t, rec) != "invalid_or_expired_token" {
		t.Fatalf("confirm: %d %s, want 400 invalid_or_expired_token", rec.Code, rec.Body.String())
	}
	if written {
		t.Fatal("a password was written although the consumed token named a different account")
	}
}
