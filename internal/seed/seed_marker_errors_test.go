package seed

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// The seeded-admin marker is what keeps a revoked seeded admin revoked
// (V42C-6). A marker that cannot be recorded is an error on both branches that
// record it: the admin that already exists and the admin just created.
func TestSeedAdmin_AnUnrecordableMarkerIsAnError(t *testing.T) {
	ctx := context.Background()
	markers := &mocks.MockAdminConfigRepo{
		GetFn: func(context.Context, string) (string, error) { return "", nil },
		ClaimIfAbsentFn: func(context.Context, string, string) (string, error) {
			return "", errors.New("admin_config down")
		},
	}
	seed := AdminSeed{Username: "ops", Password: "a-seed-password-long-enough", Role: "super_admin"}

	existing := &seedAdminRepo{
		getByUsername: func(context.Context, string) (*model.AdminUser, error) {
			return &model.AdminUser{ID: "a-1", Username: "ops"}, nil
		},
	}
	if err := seedAdmin(ctx, seed, existing, markers, ""); err == nil || !strings.Contains(err.Error(), "record seeded admin marker") {
		t.Fatalf("existing admin: err = %v, want the marker failure", err)
	}

	created := false
	fresh := &seedAdminRepo{
		getByUsername: func(context.Context, string) (*model.AdminUser, error) { return nil, nil },
		create:        func(context.Context, *model.AdminUser) error { created = true; return nil },
	}
	if err := seedAdmin(ctx, seed, fresh, markers, ""); err == nil || !strings.Contains(err.Error(), "record seeded admin marker") {
		t.Fatalf("new admin: err = %v, want the marker failure", err)
	}
	if !created {
		t.Fatal("the marker failure was reported before the admin was created; the admin must exist first")
	}
}
