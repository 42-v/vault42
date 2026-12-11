package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/tests/mocks"
)

// txUserRepo is a user repository that, like the PostgreSQL one, writes the
// password and deletes the federated links in one transaction.
type txUserRepo struct {
	*mocks.MockUserRepo
	combined func(ctx context.Context, id, hash string) error
}

func (r *txUserRepo) UpdatePasswordRemovingSocialLinks(ctx context.Context, id, hash string) error {
	return r.combined(ctx, id, hash)
}

const resetLinksToken = "reset-token-links-v3"

func resetLinksHandler(t *testing.T, users repository.UserRepository, history *mocks.MockPasswordHistoryRepo, social *mocks.MockSocialAccountRepo) *PasswordHandler {
	t.Helper()
	cacheKey := "reset:" + vaultcrypto.SHA256Hex(resetLinksToken)
	mockCache := &mocks.MockCache{
		GetAndDeleteFn: func(_ context.Context, key string) (string, error) {
			if key == cacheKey {
				return "user-123", nil
			}
			return "", cache.ErrNotFound
		},
		SetFn: func(context.Context, string, string, time.Duration) error { return nil },
		// 1.2.0 looks the token up before spending it with GetAndDelete.
		GetFn: func(_ context.Context, key string) (string, error) {
			if key == cacheKey {
				return "user-123", nil
			}
			return "", cache.ErrNotFound
		},
	}
	h := NewPasswordHandler(
		users, history, &mocks.MockRefreshTokenRepo{},
		&mocks.MockEmailSender{}, newTestAuditLogger(), mockCache,
		"https://vault.test", "TestVault", "", 15, nil, false,
	)
	h.SetSocialAccounts(social)
	return h
}

func resetWith(t *testing.T, h *PasswordHandler, password string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/auth/password/reset/confirm",
		jsonBody(t, map[string]string{"token": resetLinksToken, "password": password}))
	req.RemoteAddr = "127.0.0.1:9999"
	rec := httptest.NewRecorder()
	h.ResetConfirm(rec, req)
	return rec
}

// R6 V2-3. v2 deleted the federated links before updatePassword, which is also
// where the reuse and breach checks refuse a password, so a reset answered
// 400 password_recently_used with the password unchanged and every link
// already gone. A refusal now changes nothing.
func TestResetConfirm_ARefusedPasswordKeepsTheFederatedLinks(t *testing.T) {
	current := "theCurrentStrongP@ss1"
	previous := "aPreviousStrongP@ss2"
	currentHash, err := vaultcrypto.HashPassword(current, "")
	if err != nil {
		t.Fatal(err)
	}
	previousHash, err := vaultcrypto.HashPassword(previous, "")
	if err != nil {
		t.Fatal(err)
	}

	writes := 0
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", EmailVerified: true, PasswordHash: currentHash}, nil
		},
		UpdatePasswordFn: func(context.Context, string, string) error { writes++; return nil },
	}
	history := &mocks.MockPasswordHistoryRepo{
		GetRecentByUserFn: func(context.Context, string, int) ([]*model.PasswordHistory, error) {
			return []*model.PasswordHistory{{UserID: "user-123", PasswordHash: previousHash}}, nil
		},
	}
	unlinks := 0
	social := &mocks.MockSocialAccountRepo{
		DeleteAllForUserFn: func(context.Context, string) error { unlinks++; return nil },
	}

	for _, pw := range []string{current, previous} {
		rec := resetWith(t, resetLinksHandler(t, users, history, social), pw)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "password_recently_used") {
			t.Fatalf("reset with a reused password: %d %s, want 400 password_recently_used", rec.Code, rec.Body.String())
		}
	}
	if unlinks != 0 || writes != 0 {
		t.Fatalf("a refused reset deleted the federated links (%d) or wrote the password (%d)", unlinks, writes)
	}

	// The same reset with an acceptable password removes them.
	if rec := resetWith(t, resetLinksHandler(t, users, history, social), "aBrandNewStrongP@ss3"); rec.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body.String())
	}
	if unlinks != 1 || writes != 1 {
		t.Fatalf("a completed reset: unlinks=%d writes=%d, want 1 and 1", unlinks, writes)
	}
}

// With a repository that writes both in one transaction, the handler uses it
// and does not delete the links separately; a failed write leaves the links.
func TestResetConfirm_UsesTheOneTransactionWhenTheRepositoryHasIt(t *testing.T) {
	base := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", EmailVerified: true}, nil
		},
		UpdatePasswordFn: func(context.Context, string, string) error {
			return errors.New("UpdatePassword must not be called beside the transaction")
		},
	}
	separate := 0
	social := &mocks.MockSocialAccountRepo{
		DeleteAllForUserFn: func(context.Context, string) error { separate++; return nil },
	}

	for _, tc := range []struct {
		name     string
		err      error
		wantCode int
		wantBody string
	}{
		{"committed", nil, http.StatusOK, "password_reset"},
		{"links could not be removed", fmt.Errorf("%w: db down", repository.ErrSocialUnlinkFailed), http.StatusInternalServerError, "social_unlink_failed"},
		{"password write failed", errors.New("db down"), http.StatusInternalServerError, "internal_error"},
	} {
		calls := 0
		users := &txUserRepo{MockUserRepo: base, combined: func(context.Context, string, string) error { calls++; return tc.err }}
		rec := resetWith(t, resetLinksHandler(t, users, &mocks.MockPasswordHistoryRepo{}, social), "aBrandNewStrongP@ss4")
		if rec.Code != tc.wantCode || !strings.Contains(rec.Body.String(), tc.wantBody) {
			t.Errorf("%s: %d %s, want %d %s", tc.name, rec.Code, rec.Body.String(), tc.wantCode, tc.wantBody)
		}
		if calls != 1 {
			t.Errorf("%s: the one-transaction write ran %d times", tc.name, calls)
		}
	}
	if separate != 0 {
		t.Errorf("the links were also deleted outside the transaction (%d)", separate)
	}
}
