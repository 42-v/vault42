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

// CreateImported's ON CONFLICT DO NOTHING has to be visible to its caller: a
// statement that succeeded with no row, reported as success, is how an admin import
// came to write a consent row under an id no user row owns.
func TestCreateImportedReportsTheConflictItSwallowed(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()
	repo := postgres.NewUserRepo(&postgres.DB{Pool: pool})
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	first := &model.User{ID: randomID(), Email: "racer@example.com", CreatedAt: now, UpdatedAt: now, Locale: "en"}
	if err := repo.CreateImported(ctx, first); err != nil {
		t.Fatalf("first import: %v", err)
	}

	second := &model.User{ID: randomID(), Email: "racer@example.com", CreatedAt: now, UpdatedAt: now, Locale: "en"}
	if err := repo.CreateImported(ctx, second); !errors.Is(err, repository.ErrEmailAlreadyExists) {
		t.Errorf("second import of one address = %v, want ErrEmailAlreadyExists", err)
	}

	got, err := repo.GetByEmail(ctx, "racer@example.com")
	if err != nil {
		t.Fatalf("GetByEmail: %v", err)
	}
	if got == nil || got.ID != first.ID {
		t.Errorf("the conflict changed the row: got %+v, want id %s", got, first.ID)
	}
}
