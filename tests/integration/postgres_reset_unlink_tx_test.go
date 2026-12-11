package integration_test

import (
	"context"
	"errors"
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
}
