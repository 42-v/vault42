package integration_test

import (
	"context"
	"sync"
	"testing"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository/postgres"
)

// R5-AUTH-4 against the real row lock, as vault_app: replacing a pending
// registration's password and verifying the address through a link minted for
// the earlier password are mutually exclusive. Whichever commits first wins;
// the other changes nothing. The account never ends up verified with a
// password the link's recipient did not choose.
//
// The link's digest is keyed and checked in Go (service.VerifyEmailForLink),
// which then hands the repository the hash it checked; the statement is
// conditional on that hash, so that is what is passed here.
func TestPendingReplacementAndVerificationAreMutuallyExclusive(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()
	applyRealGrants(t, adminPool)
	ownerDB := &postgres.DB{Pool: adminPool}
	app := postgres.NewUserRepo(&postgres.DB{Pool: appRolePool(t, adminPool)})

	const second = "$argon2id$v=19$m=47104,t=1,p=1$c2Vjb25k$secondhash"
	read := func(t *testing.T, id string) *model.User {
		t.Helper()
		u, err := app.GetByID(ctx, id)
		if err != nil || u == nil {
			t.Fatalf("GetByID: %v %v", u, err)
		}
		return u
	}

	t.Run("verification first", func(t *testing.T) {
		u := seedAccountStateUser(t, ctx, ownerDB, "race-verify-first@test.com")
		if ok, err := app.VerifyEmailForPassword(ctx, u.ID, u.PasswordHash); err != nil || !ok {
			t.Fatalf("verify with the link's own password: ok=%v err=%v", ok, err)
		}
		if ok, err := app.ReplacePendingPassword(ctx, u.ID, second); err != nil || ok {
			t.Fatalf("a verified account's password was replaced by a registration: ok=%v err=%v", ok, err)
		}
		if got := read(t, u.ID); !got.EmailVerified || got.PasswordHash != u.PasswordHash {
			t.Fatalf("want verified with the first password, got verified=%v hash=%q", got.EmailVerified, got.PasswordHash)
		}
	})

	t.Run("replacement first", func(t *testing.T) {
		u := seedAccountStateUser(t, ctx, ownerDB, "race-replace-first@test.com")
		if ok, err := app.ReplacePendingPassword(ctx, u.ID, second); err != nil || !ok {
			t.Fatalf("replace pending: ok=%v err=%v", ok, err)
		}
		if ok, err := app.VerifyEmailForPassword(ctx, u.ID, u.PasswordHash); err != nil || ok {
			t.Fatalf("the earlier link verified the replaced password: ok=%v err=%v", ok, err)
		}
		if got := read(t, u.ID); got.EmailVerified {
			t.Fatal("the account was verified with a password the link's recipient never chose")
		}
	})

	t.Run("concurrently", func(t *testing.T) {
		for i := range 40 {
			u := seedAccountStateUser(t, ctx, ownerDB, "race-concurrent-"+randomID()+"@test.com")
			var wg sync.WaitGroup
			var replaced, verified bool
			wg.Add(2)
			go func() { defer wg.Done(); replaced, _ = app.ReplacePendingPassword(ctx, u.ID, second) }()
			go func() {
				defer wg.Done()
				verified, _ = app.VerifyEmailForPassword(ctx, u.ID, u.PasswordHash)
			}()
			wg.Wait()
			got := read(t, u.ID)
			if replaced == verified || (got.EmailVerified && got.PasswordHash == second) {
				t.Fatalf("round %d: replaced=%v verified=%v row verified=%v second-password=%v",
					i, replaced, verified, got.EmailVerified, got.PasswordHash == second)
			}
		}
	})
}
