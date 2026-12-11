package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// M-24: with write access to Redis, SET reset:<sha256(T)> <victim id> followed
// by POST /auth/password/reset/confirm {token: T} reset the victim's password
// (R3-TOPO near-miss 3, run). With the bound cache the planted entry reads as
// absent; a link the vault itself stored still works.
func TestResetConfirm_PlantedResetEntryIsRefused_M24(t *testing.T) {
	inner := cache.NewMemoryCache()
	defer inner.Close()
	c := cache.NewBound(inner, []byte("server-hmac-secret"))

	updated := ""
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "victim@example.com"}, nil
		},
		UpdatePasswordFn: func(_ context.Context, id, _ string) error { updated = id; return nil },
	}
	h := NewPasswordHandler(users, &mocks.MockPasswordHistoryRepo{}, &mocks.MockRefreshTokenRepo{},
		&mocks.MockEmailSender{}, newTestAuditLogger(), c, "https://vault.test", "TestVault", "", 15, nil, false)

	confirm := func(token string) int {
		body := jsonBody(t, map[string]string{"token": token, "password": "newStrongPassword123!"})
		req := httptest.NewRequest(http.MethodPost, "/auth/password/reset/confirm", body)
		req.RemoteAddr = "127.0.0.1:9999"
		rec := httptest.NewRecorder()
		h.ResetConfirm(rec, req)
		return rec.Code
	}

	const planted = "attacker-chosen-token"
	_ = inner.Set(context.Background(), "reset:"+vaultcrypto.SHA256Hex(planted), "victim-id", time.Hour)
	if code := confirm(planted); code == http.StatusOK || updated != "" {
		t.Fatalf("planted reset entry accepted: status %d, password written for %q", code, updated)
	}

	const genuine = "vault-issued-token"
	_ = c.Set(context.Background(), "reset:"+vaultcrypto.SHA256Hex(genuine), "victim-id", time.Hour)
	if code := confirm(genuine); code != http.StatusOK || updated != "victim-id" {
		t.Fatalf("sealed reset entry refused: status %d, updated %q", code, updated)
	}
}

// Same for an address verification link: verify:<sha256(T)> planted raw does
// not verify anything.
func TestVerifyEmail_PlantedVerifyEntryIsRefused_M24(t *testing.T) {
	inner := cache.NewMemoryCache()
	defer inner.Close()
	c := cache.NewBound(inner, []byte("server-hmac-secret"))

	verified := false
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "victim@example.com"}, nil
		},
		VerifyEmailFn: func(context.Context, string) error { verified = true; return nil },
	}
	h := NewAuthHandler(nil, users, c, nil, "", false, nil)

	const planted = "attacker-chosen-token"
	_ = inner.Set(context.Background(), "verify:"+vaultcrypto.SHA256Hex(planted), "victim-id", time.Hour)
	req := httptest.NewRequest(http.MethodGet, "/auth/verify-email?token="+planted, nil)
	rec := httptest.NewRecorder()
	h.VerifyEmail(rec, req)
	if rec.Code != http.StatusBadRequest || verified {
		t.Fatalf("planted verify entry: status %d, verified %v", rec.Code, verified)
	}
}
