package integration_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/repository/postgres"
)

// V42C-9. SetPendingTOTPSecret is the statement that decides whether a TOTP
// setup may still write: it must refuse an enrolled account and must leave
// username and role alone.
func TestPostgresAdminUserRepo_SetPendingTOTPSecretRefusesAnEnrolledAccount(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()

	repo := postgres.NewAdminUserRepo(&postgres.DB{Pool: pool})
	ctx := context.Background()

	admin := makeAdmin("enrolling", "viewer")
	if err := repo.Create(ctx, admin); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := repo.SetPendingTOTPSecret(ctx, admin.ID, "pending-secret"); err != nil {
		t.Fatalf("SetPendingTOTPSecret on an unenrolled account: %v", err)
	}

	// A verify whose secret has been replaced since does not enroll it.
	if err := repo.EnrollTOTP(ctx, admin.ID, "replaced-secret"); !errors.Is(err, repository.ErrTOTPAlreadyVerified) {
		t.Fatalf("EnrollTOTP for another secret = %v, want ErrTOTPAlreadyVerified", err)
	}
	// The owner's enrolment commits.
	if err := repo.EnrollTOTP(ctx, admin.ID, "pending-secret"); err != nil {
		t.Fatalf("EnrollTOTP: %v", err)
	}
	if err := repo.EnrollTOTP(ctx, admin.ID, "pending-secret"); !errors.Is(err, repository.ErrTOTPAlreadyVerified) {
		t.Fatalf("EnrollTOTP on an enrolled account = %v, want ErrTOTPAlreadyVerified", err)
	}

	// A setup that read the row before that commit now writes.
	if err := repo.SetPendingTOTPSecret(ctx, admin.ID, "intruder-secret"); !errors.Is(err, repository.ErrTOTPAlreadyVerified) {
		t.Fatalf("SetPendingTOTPSecret on an enrolled account = %v, want ErrTOTPAlreadyVerified", err)
	}
	after, _ := repo.GetByID(ctx, admin.ID)
	if !after.TOTPVerified || after.TOTPSecretEnc != "pending-secret" {
		t.Fatalf("enrolment undone: totp_verified=%v secret=%q", after.TOTPVerified, after.TOTPSecretEnc)
	}
	if after.Username != "enrolling" || after.Role != "viewer" {
		t.Fatalf("username or role changed: %q %q", after.Username, after.Role)
	}
	if err := repo.SetPendingTOTPSecret(ctx, randomID(), "x"); !errors.Is(err, repository.ErrTOTPAlreadyVerified) {
		t.Fatalf("SetPendingTOTPSecret on an absent account = %v, want ErrTOTPAlreadyVerified", err)
	}
}

// V42C-11. RotateSecret must not write to a revoked client and must not touch
// the active flag.
func TestPostgresClientRepo_RotateSecretRefusesARevokedClient(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()

	repo := postgres.NewClientRepo(&postgres.DB{Pool: pool})
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	c := &model.Client{
		ID: randomID(), Name: "rotate-race", SecretHash: "old-hash", Role: "frontend",
		Scopes: []string{"user:read"}, Active: true, CreatedAt: now, UpdatedAt: now,
	}
	if err := repo.Create(ctx, c); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := repo.RotateSecret(ctx, c.ID, "new-hash"); err != nil {
		t.Fatalf("RotateSecret on an active client: %v", err)
	}
	if err := repo.Deactivate(ctx, c.ID); err != nil {
		t.Fatalf("Deactivate: %v", err)
	}
	if err := repo.RotateSecret(ctx, c.ID, "after-revoke"); !errors.Is(err, repository.ErrClientInactive) {
		t.Fatalf("RotateSecret on a revoked client = %v, want ErrClientInactive", err)
	}
	got, _ := repo.GetByID(ctx, c.ID)
	if got.Active || got.SecretHash != "new-hash" {
		t.Fatalf("after revoke: active=%v secret=%q", got.Active, got.SecretHash)
	}
	if err := repo.RotateSecret(ctx, randomID(), "x"); !errors.Is(err, repository.ErrClientInactive) {
		t.Fatalf("RotateSecret on an absent client = %v, want ErrClientInactive", err)
	}
}
