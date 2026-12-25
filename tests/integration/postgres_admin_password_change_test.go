package integration_test

import (
	"context"
	"errors"
	"testing"

	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/repository/postgres"
)

// V42C-7. UpdatePassword is the write behind POST /admin/admins/me/password.
// It runs as vault_admin, the role the gateway connects as, and it is a
// compare-and-set on the old hash: of two changes that verified the same
// current password, only the first commits.
func TestPostgresAdminUserRepo_UpdatePasswordIsConditionalOnTheOldHash(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	applyRealGrants(t, adminPool)
	ctx := context.Background()

	repo := postgres.NewAdminUserRepo(&postgres.DB{Pool: adminRolePool(t, adminPool)})
	admin := makeAdmin("rotating", "viewer")
	if err := repo.Create(ctx, admin); err != nil {
		t.Fatalf("Create: %v", err)
	}
	old := admin.PasswordHash

	if err := repo.UpdatePassword(ctx, admin.ID, old, "new-hash-1"); err != nil {
		t.Fatalf("UpdatePassword as vault_admin: %v", err)
	}
	if err := repo.UpdatePassword(ctx, admin.ID, old, "new-hash-2"); !errors.Is(err, repository.ErrAdminPasswordStale) {
		t.Fatalf("second change on the same old hash = %v, want ErrAdminPasswordStale", err)
	}
	got, err := repo.GetByID(ctx, admin.ID)
	if err != nil || got == nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.PasswordHash != "new-hash-1" {
		t.Fatalf("password_hash = %q, want the first change's", got.PasswordHash)
	}
	if got.Username != "rotating" || got.Role != "viewer" {
		t.Fatalf("username or role changed: %q %q", got.Username, got.Role)
	}
	if err := repo.UpdatePassword(ctx, randomID(), "x", "y"); !errors.Is(err, repository.ErrAdminPasswordStale) {
		t.Fatalf("UpdatePassword on an absent account = %v, want ErrAdminPasswordStale", err)
	}
}

// V42C-20. The admin plane reserves a login attempt with IncrementFailedLogin
// before Argon2 and refunds it for a right credential; the refund never takes
// the counter below zero.
func TestPostgresAdminUserRepo_RefundLoginAttempt(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	applyRealGrants(t, adminPool)
	ctx := context.Background()

	repo := postgres.NewAdminUserRepo(&postgres.DB{Pool: adminRolePool(t, adminPool)})
	admin := makeAdmin("refunded", "viewer")
	if err := repo.Create(ctx, admin); err != nil {
		t.Fatalf("Create: %v", err)
	}
	for range 2 {
		if _, err := repo.IncrementFailedLogin(ctx, admin.ID); err != nil {
			t.Fatalf("IncrementFailedLogin: %v", err)
		}
	}
	for range 3 {
		if err := repo.RefundLoginAttempt(ctx, admin.ID); err != nil {
			t.Fatalf("RefundLoginAttempt as vault_admin: %v", err)
		}
	}
	got, err := repo.GetByID(ctx, admin.ID)
	if err != nil || got == nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.FailedLoginCount != 0 {
		t.Fatalf("failed_login_count = %d after two reservations and three refunds, want 0", got.FailedLoginCount)
	}
}
