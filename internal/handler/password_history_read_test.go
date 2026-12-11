package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// The history read discarded its own error (`history, _ :=`), so a failed read
// was an empty history and every password passed the recently-used check. The
// check exists to refuse a password; one that cannot be performed must refuse
// too, on both routes that set a password.
func TestSetPassword_AFailedHistoryReadRefusesTheChange(t *testing.T) {
	const current = "correct horse battery staple"
	storedHash, err := vaultcrypto.HashPassword(current)
	if err != nil {
		t.Fatalf("precompute password hash: %v", err)
	}

	newUsers := func(written *bool) *mocks.MockUserRepo {
		return &mocks.MockUserRepo{
			GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
				return &model.User{ID: id, Email: "history@example.com", PasswordHash: storedHash}, nil
			},
			UpdatePasswordFn: func(context.Context, string, string) error {
				*written = true
				return nil
			},
		}
	}
	failingHistory := &mocks.MockPasswordHistoryRepo{
		GetRecentByUserFn: func(context.Context, string, int) ([]*model.PasswordHistory, error) {
			return nil, errors.New("password_history: connection reset")
		},
	}

	t.Run("change_password", func(t *testing.T) {
		written := false
		h := newTestPasswordHandler(t, newUsers(&written), failingHistory)

		req := httptest.NewRequest(http.MethodPost, "/user/password", jsonBody(t, map[string]string{
			"current_password": current, "new_password": "a passphrase whose history was never read",
		}))
		req = setAuthContext(req, "user-history")
		rec := httptest.NewRecorder()
		h.ChangePassword(rec, req)

		if written {
			t.Fatal("the password was changed although its history could not be read")
		}
		if rec.Code != http.StatusInternalServerError || acctErrorCode(t, rec) != "internal_error" {
			t.Fatalf("status = %d %s, want 500 internal_error", rec.Code, rec.Body.String())
		}
	})

	t.Run("reset_confirm", func(t *testing.T) {
		written := false
		c := &mocks.MockCache{
			GetFn:          func(context.Context, string) (string, error) { return "user-history", nil },
			GetAndDeleteFn: func(context.Context, string) (string, error) { return "user-history", nil },
		}
		h := NewPasswordHandler(
			newUsers(&written), failingHistory, &mocks.MockRefreshTokenRepo{}, &mocks.MockEmailSender{},
			newTestAuditLogger(), c, "https://vault.test", "TestVault", "", 15, nil, false,
		)

		req := httptest.NewRequest(http.MethodPost, "/auth/password/reset/confirm", jsonBody(t, map[string]string{
			"token": "a-live-reset-token", "password": "a passphrase whose history was never read",
		}))
		rec := httptest.NewRecorder()
		h.ResetConfirm(rec, req)

		if written {
			t.Fatal("a reset stored a password although its history could not be read")
		}
		if rec.Code != http.StatusInternalServerError || acctErrorCode(t, rec) != "internal_error" {
			t.Fatalf("status = %d %s, want 500 internal_error", rec.Code, rec.Body.String())
		}
	})
}
