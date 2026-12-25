package seed

import (
	"context"
	"errors"
	"testing"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// mapAdminConfig is auth.admin_config as a map, with ClaimIfAbsent's
// first-writer-wins semantics.
func mapAdminConfig(rows map[string]string) *mocks.MockAdminConfigRepo {
	return &mocks.MockAdminConfigRepo{
		GetFn: func(_ context.Context, key string) (string, error) { return rows[key], nil },
		ClaimIfAbsentFn: func(_ context.Context, key, value string) (string, error) {
			if v, ok := rows[key]; ok {
				return v, nil
			}
			rows[key] = value
			return value, nil
		},
	}
}

// The admin gateway applies the seed file on every boot and matches by
// username, and revoking an admin deletes its row. A revoked seeded admin used
// to be created again at the next restart, at its seeded role, with the seed
// file's password and no TOTP (V42C-6). It must stay revoked; a username the
// seed file has never created must still be created.
func TestRunAdmins_RevokedSeededAdminStaysRevoked(t *testing.T) {
	ctx := context.Background()
	const password = "seed-file-password-1"
	table := map[string]*model.AdminUser{}
	repo := &seedAdminRepo{
		getByUsername: func(_ context.Context, name string) (*model.AdminUser, error) {
			for _, a := range table {
				if a.Username == name {
					return a, nil
				}
			}
			return nil, nil
		},
		create: func(_ context.Context, a *model.AdminUser) error { table[a.ID] = a; return nil },
		list: func(context.Context) ([]*model.AdminUser, error) {
			out := make([]*model.AdminUser, 0, len(table))
			for _, a := range table {
				out = append(out, a)
			}
			return out, nil
		},
	}
	markers := mapAdminConfig(map[string]string{})
	sf := &File{Admins: []AdminSeed{
		{Username: "root", Password: "another-seed-password", Role: "super_admin"},
		{Username: "ops", Password: password, Role: "super_admin"},
	}}
	if err := validate(sf); err != nil {
		t.Fatal(err)
	}
	find := func(name string) *model.AdminUser {
		for _, a := range table {
			if a.Username == name {
				return a
			}
		}
		return nil
	}

	// Boot 1 creates both.
	if err := RunAdmins(ctx, sf, repo, markers, ""); err != nil {
		t.Fatal(err)
	}
	ops := find("ops")
	if ops == nil || find("root") == nil {
		t.Fatal("boot 1 did not create both seeded admins")
	}

	// "ops" is revoked: POST /admin/admins/{id}/revoke is a DELETE.
	delete(table, ops.ID)

	// Boot 2, same seed file, plus a username it has never created.
	sf.Admins = append(sf.Admins, AdminSeed{Username: "newcomer", Password: "a-third-seed-password", Role: "viewer"})
	if err := RunAdmins(ctx, sf, repo, markers, ""); err != nil {
		t.Fatal(err)
	}
	if back := find("ops"); back != nil {
		ok, _ := vaultcrypto.VerifyPassword(password, back.PasswordHash, "")
		t.Fatalf("the revoked admin came back at the next boot: role=%s totp_verified=%v seed password verifies=%v",
			back.Role, back.TOTPVerified, ok)
	}
	if find("newcomer") == nil {
		t.Fatal("a username the seed file had never created was not created")
	}
	if len(table) != 2 {
		t.Fatalf("admin rows = %d, want 2 (root, newcomer)", len(table))
	}
}

// An admin seeded before the marker existed has no marker. The first boot that
// finds the account records one, so revoking it after the upgrade holds too.
func TestRunAdmins_ExistingSeededAdminIsMarkedOnBoot(t *testing.T) {
	ctx := context.Background()
	rows := map[string]string{}
	markers := mapAdminConfig(rows)
	sf := &File{Admins: []AdminSeed{{Username: "ops", Password: "seed-file-password-1", Role: "operator"}}}
	present := true
	repo := &seedAdminRepo{
		getByUsername: func(context.Context, string) (*model.AdminUser, error) {
			if present {
				return &model.AdminUser{ID: "a1", Username: "ops"}, nil
			}
			return nil, nil
		},
		create: func(context.Context, *model.AdminUser) error { t.Fatal("recreated a revoked admin"); return nil },
	}
	if err := RunAdmins(ctx, sf, repo, markers, ""); err != nil {
		t.Fatal(err)
	}
	if rows[seededAdminKey("ops")] == "" {
		t.Fatal("no marker recorded for an existing seeded admin")
	}
	present = false
	if err := RunAdmins(ctx, sf, repo, markers, ""); err != nil {
		t.Fatal(err)
	}
}

// When the marker cannot be read, a revoked admin cannot be told from a new
// seed entry, so nothing is created.
func TestRunAdmins_UnreadableMarkerCreatesNothing(t *testing.T) {
	markers := &mocks.MockAdminConfigRepo{GetFn: func(context.Context, string) (string, error) {
		return "", errors.New("db")
	}}
	repo := &seedAdminRepo{
		getByUsername: func(context.Context, string) (*model.AdminUser, error) { return nil, nil },
		create: func(context.Context, *model.AdminUser) error {
			t.Fatal("created without reading the marker")
			return nil
		},
	}
	sf := &File{Admins: []AdminSeed{{Username: "ops", Password: "seed-file-password-1", Role: "operator"}}}
	if err := RunAdmins(context.Background(), sf, repo, markers, ""); err == nil {
		t.Fatal("expected the marker read error to propagate")
	}
}
