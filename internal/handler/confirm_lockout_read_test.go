package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// The confirm lockout read discarded its error (`val, _ :=`), so a cache that
// failed the read reported "no failures recorded" and the 5-attempt lockout on
// POST /auth/confirm never applied. A missing key is ErrNotFound on every
// backend (cache conformance pins it); anything else means the lockout state
// is unknown, and the elevated window must not open on an unknown lockout.
func TestConfirmPassword_AFailedLockoutReadRefuses(t *testing.T) {
	const password = "correct horse battery staple"
	storedHash, err := vaultcrypto.HashPassword(password)
	if err != nil {
		t.Fatalf("precompute password hash: %v", err)
	}

	windowOpened := false
	c := &mocks.MockCache{
		GetFn: func(_ context.Context, key string) (string, error) {
			if strings.HasPrefix(key, "confirm_lockout:") {
				return "", errors.New("cache: read timeout")
			}
			return "", nil
		},
		SetFn: func(_ context.Context, key, _ string, _ time.Duration) error {
			if strings.HasPrefix(key, "confirm:") {
				windowOpened = true
			}
			return nil
		},
	}
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "confirm@example.com", PasswordHash: storedHash}, nil
		},
	}
	h := NewAuthHandler(acctAuthService(t, users, c), users, c, newTestAuditLogger(), "", false, nil)

	req := httptest.NewRequest(http.MethodPost, "/auth/confirm", jsonBody(t, map[string]string{
		"password": password,
	}))
	req = setAuthContext(req, "user-confirm")
	rec := httptest.NewRecorder()
	h.ConfirmPassword(rec, req)

	if windowOpened {
		t.Fatal("the elevated window opened although the lockout counter could not be read")
	}
	if rec.Code != http.StatusInternalServerError || acctErrorCode(t, rec) != "internal_error" {
		t.Fatalf("status = %d %s, want 500 internal_error", rec.Code, rec.Body.String())
	}
}
