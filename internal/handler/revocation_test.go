package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/service"
	"github.com/42-v/vault42/tests/mocks"
)

func newAccountHandlerWithCache(t *testing.T, users *mocks.MockUserRepo) (*AccountHandler, cache.Cache) {
	t.Helper()
	c := cache.NewMemoryCache()
	t.Cleanup(func() { _ = c.Close() })
	erasure := service.NewErasureService(
		users, &mocks.MockIdentityRepo{}, &mocks.MockBlobRepo{}, &mocks.MockDeviceRepo{},
		&mocks.MockSocialAccountRepo{}, &mocks.MockPasswordHistoryRepo{}, &mocks.MockRefreshTokenRepo{},
		&mocks.MockTOTPRepo{}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{},
		&mocks.MockAccountRecoveryRepo{}, newTestAuditLogger(), nil, nil,
	)
	return NewAccountHandler(erasure, users, newTestAuditLogger(), "", c), c
}

// V3: DELETE /user/account verified the password behind a per-IP limit of three
// an hour and nothing per account, so a token holder had three guesses per
// source address for as many addresses as they could send from. Eighteen wrong
// guesses were answered 401 and the nineteenth request, with the right
// password, erased the account.
func TestAccountDelete_WrongPasswordsLockTheAccountOut(t *testing.T) {
	const password = "correctP@ssw0rd!"
	hash, _ := vaultcrypto.HashPassword(password)
	scrubbed := false
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", PasswordHash: hash}, nil
		},
		SoftDeleteScrubFn: func(context.Context, string, string, repository.ErasureRecord) error { scrubbed = true; return nil },
	}
	h, c := newAccountHandlerWithCache(t, users)

	attempt := func(pw string) int {
		req := httptest.NewRequest(http.MethodDelete, "/user/account", jsonBody(t, map[string]string{"password": pw}))
		rec := httptest.NewRecorder()
		h.Delete(rec, setAuthContext(req, "user-123"))
		return rec.Code
	}

	for i := 1; i <= 5; i++ {
		if got := attempt("wrong-password-xyz"); got != http.StatusUnauthorized {
			t.Fatalf("wrong guess %d = %d, want 401", i, got)
		}
	}
	if got := attempt("wrong-password-xyz"); got != http.StatusTooManyRequests {
		t.Errorf("sixth wrong guess = %d, want 429: nothing bounds password guesses per account on this route", got)
	}
	if got := attempt(password); got != http.StatusTooManyRequests {
		t.Errorf("the correct password during the lockout = %d, want 429; a lockout that a correct guess ends is not one", got)
	}
	if scrubbed {
		t.Fatal("the account was erased by a request made during the lockout")
	}

	// It is POST /auth/confirm's counter, not a second budget beside it.
	if v, err := c.Get(context.Background(), "confirm_lockout:user-123"); err != nil || v != "5" {
		t.Errorf("confirm_lockout:user-123 = %q, %v; want the five failures counted on the key POST /auth/confirm reads", v, err)
	}
}

// A successful erasure leaves nothing in the cache that still describes the
// account as usable.
func TestAccountDelete_SuccessDropsTheCachedAccountState(t *testing.T) {
	const password = "correctP@ssw0rd!"
	hash, _ := vaultcrypto.HashPassword(password)
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", PasswordHash: hash}, nil
		},
	}
	h, c := newAccountHandlerWithCache(t, users)
	ctx := context.Background()
	for _, key := range []string{"acctstate:user-123", "confirm:user-123", "confirm_lockout:user-123"} {
		_ = c.Set(ctx, key, "1", time.Minute)
	}

	req := httptest.NewRequest(http.MethodDelete, "/user/account", jsonBody(t, map[string]string{"password": password}))
	rec := httptest.NewRecorder()
	h.Delete(rec, setAuthContext(req, "user-123"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	for _, key := range []string{"acctstate:user-123", "confirm:user-123", "confirm_lockout:user-123"} {
		if ok, _ := c.Exists(ctx, key); ok {
			t.Errorf("%s survived the erasure", key)
		}
	}
}

// M11 / R2-WAN-2: a password change revoked the refresh families and left the
// access tokens and 2fa_challenge tokens issued under the old password working.
func TestChangePassword_EndsTheSessionsAlreadyIssued(t *testing.T) {
	const current = "myCurrentP@ssw0rd"
	hash, _ := vaultcrypto.HashPassword(current)
	var invalidated []string
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", PasswordHash: hash}, nil
		},
		UpdatePasswordFn: func(context.Context, string, string) error { return nil },
		InvalidateSessionsFn: func(_ context.Context, id string) (time.Time, error) {
			invalidated = append(invalidated, id)
			return time.Time{}, nil
		},
	}
	change := func(h *PasswordHandler) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/user/password", jsonBody(t, map[string]string{
			"current_password": current, "new_password": "myNewP@ssw0rd!!!xyz",
		}))
		req.RemoteAddr = "127.0.0.1:9999"
		rec := httptest.NewRecorder()
		h.ChangePassword(rec, setAuthContext(req, "user-123"))
		return rec
	}

	if rec := change(newTestPasswordHandler(t, users, &mocks.MockPasswordHistoryRepo{})); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if len(invalidated) != 1 || invalidated[0] != "user-123" {
		t.Errorf("InvalidateSessions calls = %v, want [user-123]: the tokens signed under the old password are still honoured", invalidated)
	}

	// A revocation that could not be written is not reported as a success.
	users.InvalidateSessionsFn = func(context.Context, string) (time.Time, error) { return time.Time{}, errors.New("db down") }
	if rec := change(newTestPasswordHandler(t, users, &mocks.MockPasswordHistoryRepo{})); rec.Code == http.StatusOK {
		t.Error("the password change answered 200 although the outstanding sessions could not be ended")
	}
}
