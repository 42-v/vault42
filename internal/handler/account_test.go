package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/service"
	"github.com/42-v/vault42/tests/mocks"
)

func newTestAccountHandler(users *mocks.MockUserRepo) *AccountHandler {
	erasure := service.NewErasureService(
		users, &mocks.MockIdentityRepo{}, &mocks.MockBlobRepo{}, &mocks.MockDeviceRepo{},
		&mocks.MockSocialAccountRepo{}, &mocks.MockPasswordHistoryRepo{}, &mocks.MockRefreshTokenRepo{},
		&mocks.MockTOTPRepo{}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{},
		&mocks.MockAccountRecoveryRepo{}, newTestAuditLogger(), nil, nil,
	)
	return NewAccountHandler(erasure, users, newTestAuditLogger(), "", nil)
}

func TestAccountDelete_Success(t *testing.T) {
	hash, _ := vaultcrypto.HashPassword("correctP@ssw0rd!")
	scrubbed := false
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", PasswordHash: hash}, nil
		},
		SoftDeleteScrubFn: func(context.Context, string, string, repository.ErasureRecord) error {
			scrubbed = true
			return nil
		},
	}
	h := newTestAccountHandler(users)

	req := httptest.NewRequest(http.MethodDelete, "/user/account",
		jsonBody(t, map[string]string{"password": "correctP@ssw0rd!"}))
	req = setAuthContext(req, "user-123")
	rec := httptest.NewRecorder()

	h.Delete(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d; body: %s", rec.Code, rec.Body.String())
	}
	if !scrubbed {
		t.Error("expected account to be scrubbed/soft-deleted")
	}
}

func TestAccountDelete_Unauthenticated(t *testing.T) {
	h := newTestAccountHandler(&mocks.MockUserRepo{})

	req := httptest.NewRequest(http.MethodDelete, "/user/account",
		jsonBody(t, map[string]string{"password": "whatever"}))
	// No auth context set.
	rec := httptest.NewRecorder()

	h.Delete(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d; body: %s", rec.Code, rec.Body.String())
	}
}

func TestAccountDelete_WrongPassword(t *testing.T) {
	hash, _ := vaultcrypto.HashPassword("realP@ssw0rd!!!")
	scrubbed := false
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", PasswordHash: hash}, nil
		},
		SoftDeleteScrubFn: func(context.Context, string, string, repository.ErasureRecord) error {
			scrubbed = true
			return nil
		},
	}
	h := newTestAccountHandler(users)

	req := httptest.NewRequest(http.MethodDelete, "/user/account",
		jsonBody(t, map[string]string{"password": "wrongPassword999"}))
	req = setAuthContext(req, "user-123")
	rec := httptest.NewRecorder()

	h.Delete(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d; body: %s", rec.Code, rec.Body.String())
	}
	if scrubbed {
		t.Error("account must not be deleted on wrong password")
	}
}

func TestAccountDelete_MissingPassword(t *testing.T) {
	h := newTestAccountHandler(&mocks.MockUserRepo{})

	req := httptest.NewRequest(http.MethodDelete, "/user/account",
		jsonBody(t, map[string]string{}))
	req = setAuthContext(req, "user-123")
	rec := httptest.NewRecorder()

	h.Delete(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d; body: %s", rec.Code, rec.Body.String())
	}
}

// DELETE /user/account documents re-issuing the request as how an interrupted
// erasure is finished, and LiveAccount leaves the route unguarded for that reason.
// But the scrub clears password_hash first, so the password check could never pass
// on a tombstone and the promised re-run answered 401 with the data still there.
func TestAccountDelete_AnInterruptedErasureCanBeFinished(t *testing.T) {
	purged := false
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "deleted-user@deleted.invalid", Deleted: true}, nil
		},
	}
	devices := &mocks.MockDeviceRepo{
		DeleteAllForUserFn: func(context.Context, string) error {
			purged = true
			return nil
		},
	}
	erasure := service.NewErasureService(
		users, &mocks.MockIdentityRepo{}, &mocks.MockBlobRepo{}, devices,
		&mocks.MockSocialAccountRepo{}, &mocks.MockPasswordHistoryRepo{}, &mocks.MockRefreshTokenRepo{},
		&mocks.MockTOTPRepo{}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{},
		&mocks.MockAccountRecoveryRepo{}, newTestAuditLogger(), nil, nil,
	)
	h := NewAccountHandler(erasure, users, newTestAuditLogger(), "", nil)

	req := httptest.NewRequest(http.MethodDelete, "/user/account",
		jsonBody(t, map[string]string{"password": "correctP@ssw0rd!"}))
	req = setAuthContext(req, "user-123")
	rec := httptest.NewRecorder()
	h.Delete(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("re-running erasure on a tombstone = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if !purged {
		t.Error("the re-run never reached the erasure cascade, so what the first attempt left is still there")
	}
}
