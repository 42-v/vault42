package integration_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository/postgres"

	"github.com/42-v/vault42/internal/repository"
)

func TestPostgresUserImport(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()

	db := &postgres.DB{Pool: pool}
	repo := postgres.NewUserRepo(db)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Microsecond)
	legacy := randomID()
	u := &model.User{
		ID: randomID(), Email: "imported@legacy.test", DisplayName: "Imported",
		Locale: "en", Roles: []string{"moderator"}, Banned: true, BanReason: "spam",
		ImportedFrom: "legacy", LegacyID: legacy, CreatedAt: now, UpdatedAt: now,
	}

	t.Run("CreateImported sets import_pending + no password", func(t *testing.T) {
		if err := repo.CreateImported(ctx, u); err != nil {
			t.Fatalf("CreateImported: %v", err)
		}
		got, err := repo.GetByEmail(ctx, u.Email)
		if err != nil || got == nil {
			t.Fatalf("GetByEmail: %v / %v", got, err)
		}
		if !got.ImportPending {
			t.Error("imported account must be import_pending")
		}
		if got.PasswordHash != "" {
			t.Errorf("imported account must have no password, got %q", got.PasswordHash)
		}
		if !got.EmailVerified {
			t.Error("imported account email should be pre-verified")
		}
		if got.ImportedFrom != "legacy" || got.LegacyID != legacy {
			t.Errorf("import provenance lost: from=%q legacy=%q", got.ImportedFrom, got.LegacyID)
		}
		if !got.Banned || got.BanReason != "spam" {
			t.Error("imported account flags lost")
		}
	})

	t.Run("CreateImported is idempotent on email", func(t *testing.T) {
		dup := *u
		dup.ID = randomID()
		// Idempotent means the row is untouched, not that the caller is told it wrote
		// one: an import carrying on from a nil here wrote a consent row no user owned.
		if err := repo.CreateImported(ctx, &dup); !errors.Is(err, repository.ErrEmailAlreadyExists) {
			t.Fatalf("re-import = %v, want ErrEmailAlreadyExists", err)
		}
		got, _ := repo.GetByEmail(ctx, u.Email)
		if got.ID != u.ID {
			t.Error("idempotent re-import must not replace the original row")
		}
	})

	t.Run("ClearImportPending claims the account", func(t *testing.T) {
		if err := repo.ClearImportPending(ctx, u.ID); err != nil {
			t.Fatalf("ClearImportPending: %v", err)
		}
		got, _ := repo.GetByEmail(ctx, u.Email)
		if got.ImportPending {
			t.Error("import_pending should be cleared after claim")
		}
	})

	t.Run("CreateImported with nil roles stores an empty array", func(t *testing.T) {
		nilRoles := &model.User{
			ID: randomID(), Email: "imported-nil-roles@legacy.test", Locale: "en",
			ImportedFrom: "legacy", LegacyID: randomID(), CreatedAt: now, UpdatedAt: now,
		}
		if err := repo.CreateImported(ctx, nilRoles); err != nil {
			t.Fatalf("CreateImported: %v", err)
		}
		got, err := repo.GetByEmail(ctx, nilRoles.Email)
		if err != nil || got == nil {
			t.Fatalf("GetByEmail: %v / %v", got, err)
		}
		if len(got.Roles) != 0 {
			t.Errorf("Roles = %v, want empty", got.Roles)
		}
	})
}
