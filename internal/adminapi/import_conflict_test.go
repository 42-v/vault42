package adminapi

import (
	"context"
	"testing"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/service"
	"github.com/42-v/vault42/tests/mocks"
)

// GetByEmail runs first and CreateImported's ON CONFLICT DO NOTHING is what closes
// the race behind it, against a registration or a parallel batch. Nothing read the
// row count, so a lost race came back as "imported", and the consent row was then
// written under an id no user row owns.
func TestImportUsers_LostRaceIsSkippedAndWritesNoConsent(t *testing.T) {
	var upserts int
	identityRepo := &mocks.MockIdentityRepo{
		UpsertFn: func(context.Context, *model.IdentityProfile) error {
			upserts++
			return nil
		},
	}
	h := &Handler{
		users: &mocks.MockUserRepo{
			GetByEmailFn: func(context.Context, string) (*model.User, error) { return nil, nil },
			CreateImportedFn: func(context.Context, *model.User) error {
				return repository.ErrEmailAlreadyExists
			},
		},
		identity: service.NewIdentityService(identityRepo, make([]byte, 32), []byte("test-hmac-secret")),
	}

	rec, out := doImport(t, h, `{"source":"beon3","users":[{"email":"racer@example.com","marketing_emails":true}]}`)

	if rec.Code != 200 {
		t.Fatalf("status = %d (%s)", rec.Code, rec.Body.String())
	}
	if out["imported"] != float64(0) {
		t.Errorf("imported = %v, want 0: nothing was created", out["imported"])
	}
	results, _ := out["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("results = %v, want one row", out["results"])
	}
	if row, _ := results[0].(map[string]any); row["status"] != "skipped" {
		t.Errorf("row = %v, want status skipped", row)
	}
	if upserts != 0 {
		t.Errorf("wrote %d consent rows for a user id that does not exist", upserts)
	}
}
