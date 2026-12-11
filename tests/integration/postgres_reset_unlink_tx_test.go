package integration_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/repository/postgres"
)

// R6 V2-3. A completed password reset removes every federated link, and the
// link removal and the password write are one transaction under the
// application role's real grants: either both land or neither does.
func TestResetPasswordAndLinkRemovalAreOneTransaction(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()
	applyRealGrants(t, adminPool)
	ownerDB := &postgres.DB{Pool: adminPool}
	appDB := &postgres.DB{Pool: appRolePool(t, adminPool)}
	users := postgres.NewUserRepo(appDB)
	social := postgres.NewSocialAccountRepo(appDB)
	const newHash = "$argon2id$v=19$m=47104,t=1,p=1$c2Vjb25k$resethash"

	link := func(t *testing.T, userID, sub string) {
		t.Helper()
		id, err := vaultcrypto.RandomUUID()
		if err != nil {
			t.Fatal(err)
		}
		if err := social.Create(ctx, &model.SocialAccount{ID: id, UserID: userID, Provider: "google", ProviderUserID: sub}); err != nil {
			t.Fatalf("seed link: %v", err)
		}
	}
	links := func(t *testing.T, userID string) int {
		t.Helper()
		l, err := social.ListByUser(ctx, userID)
		if err != nil {
			t.Fatalf("ListByUser: %v", err)
		}
		return len(l)
	}

	t.Run("both land", func(t *testing.T) {
		u := seedAccountStateUser(t, ctx, ownerDB, "reset-tx-ok@test.com")
		link(t, u.ID, "sub-ok-1")
		link(t, u.ID, "sub-ok-2")
		if err := users.UpdatePasswordRemovingSocialLinks(ctx, u.ID, newHash); err != nil {
			t.Fatalf("UpdatePasswordRemovingSocialLinks: %v", err)
		}
		got, err := users.GetByID(ctx, u.ID)
		if err != nil || got.PasswordHash != newHash {
			t.Fatalf("password not written: %v %v", got, err)
		}
		if n := links(t, u.ID); n != 0 {
			t.Fatalf("%d links left after the reset", n)
		}
	})

	t.Run("an erased row writes nothing and keeps the links", func(t *testing.T) {
		u := seedAccountStateUser(t, ctx, ownerDB, "reset-tx-erased@test.com")
		link(t, u.ID, "sub-erased-1")
		if _, err := adminPool.Exec(ctx, `UPDATE auth.users SET deleted = TRUE WHERE id = $1`, u.ID); err != nil {
			t.Fatalf("tombstone: %v", err)
		}
		err := users.UpdatePasswordRemovingSocialLinks(ctx, u.ID, newHash)
		if !errors.Is(err, repository.ErrUserNotUpdatable) {
			t.Fatalf("err = %v, want ErrUserNotUpdatable", err)
		}
		if n := links(t, u.ID); n != 1 {
			t.Fatalf("the failed password write still removed the links (left %d, want 1)", n)
		}
	})

	// A statement the database refuses, at each step, leaves both the password
	// and the links as they were, and the error says which step it was.
	if _, err := adminPool.Exec(ctx, `CREATE FUNCTION auth.test_refuse() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by test'; END $$`); err != nil {
		t.Fatalf("create refusing function: %v", err)
	}
	for _, tc := range []struct {
		name, trigger, table string
		check                func(error) bool
	}{
		{
			name:    "link removal refused",
			trigger: `CREATE TRIGGER test_refuse BEFORE DELETE ON auth.social_accounts FOR EACH STATEMENT EXECUTE FUNCTION auth.test_refuse()`,
			table:   "auth.social_accounts",
			check:   func(err error) bool { return errors.Is(err, repository.ErrSocialUnlinkFailed) },
		},
		{
			name:    "password write refused",
			trigger: `CREATE TRIGGER test_refuse BEFORE UPDATE OF password_hash ON auth.users FOR EACH STATEMENT EXECUTE FUNCTION auth.test_refuse()`,
			table:   "auth.users",
			check: func(err error) bool {
				return err != nil && strings.HasPrefix(err.Error(), "update password: ") &&
					!errors.Is(err, repository.ErrSocialUnlinkFailed) && !errors.Is(err, repository.ErrUserNotUpdatable)
			},
		},
		{
			name: "commit refused",
			trigger: `CREATE CONSTRAINT TRIGGER test_refuse AFTER UPDATE ON auth.users
				DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION auth.test_refuse()`,
			table: "auth.users",
			check: func(err error) bool { return err != nil && strings.HasPrefix(err.Error(), "update password: commit: ") },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := seedAccountStateUser(t, ctx, ownerDB, "reset-tx-"+strings.ReplaceAll(tc.name, " ", "-")+"@test.com")
			link(t, u.ID, "sub-"+u.ID)
			if _, err := adminPool.Exec(ctx, tc.trigger); err != nil {
				t.Fatalf("install trigger: %v", err)
			}
			t.Cleanup(func() { _, _ = adminPool.Exec(ctx, `DROP TRIGGER test_refuse ON `+tc.table) })

			err := postgres.NewUserRepo(ownerDB).UpdatePasswordRemovingSocialLinks(ctx, u.ID, newHash)

			if !tc.check(err) {
				t.Fatalf("err = %v", err)
			}
			if got, _ := users.GetByID(ctx, u.ID); got == nil || got.PasswordHash == newHash {
				t.Fatalf("the refused reset still wrote the password: %+v", got)
			}
			if n := links(t, u.ID); n != 1 {
				t.Fatalf("the refused reset still removed the links (left %d, want 1)", n)
			}
		})
	}
}
