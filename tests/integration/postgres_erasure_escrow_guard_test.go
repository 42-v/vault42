package integration_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/internal/repository/postgres"
)

// testEscrow is an escrow record for an erasure under test. The payload is
// opaque to the database, so any bytes do. Since migration 052 the tombstone
// needs one unless the operator has switched escrow off.
func testEscrow() *model.AccountRecovery {
	id := randomID()
	return &model.AccountRecovery{
		ID:        id,
		Pseudonym: "test-pseudonym-" + id,
		Payload:   []byte("sealed"),
		DeletedAt: time.Now(),
		DeletedBy: "self",
		Reason:    "test",
	}
}

// testErasure is the record the integration tests erase an account with: a
// self-initiated erasure carrying an escrow.
func testErasure() repository.ErasureRecord {
	return repository.ErasureRecord{DeletedBy: "self", Reason: "test", Escrow: testEscrow()}
}

// TestM14AppRoleCannotEraseWithoutEscrow is the regression test for M-14 /
// DATA-1: the app roles could tombstone any account with no escrow record, and
// the account was gone with no recoverable copy. Since 046 the only entry point
// is the 7-argument auth.erase_user_identity(), which writes the escrow, the
// audit row and the tombstone together; since 052 it refuses a NULL escrow
// unless auth.erasure_policy.escrow_required is FALSE, and records each escrow
// it writes in auth.erasure_escrow_claims for cmd/recover (M-15).
func TestM14AppRoleCannotEraseWithoutEscrow(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	applyRealGrants(t, adminPool)
	ctx := context.Background()

	seed := postgres.NewUserRepo(&postgres.DB{Pool: adminPool})
	newUser := func() *model.User {
		u := makeUser("m14-" + randomID() + "@example.com")
		if err := seed.Create(ctx, u); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		return u
	}
	stillLive := func(t *testing.T, u *model.User) {
		t.Helper()
		got, err := seed.GetByID(ctx, u.ID)
		if err != nil {
			t.Fatalf("GetByID: %v", err)
		}
		if got.Deleted || got.Email != u.Email {
			t.Fatalf("account was erased: deleted=%v email=%q", got.Deleted, got.Email)
		}
	}
	claimOf := func(t *testing.T, escrowID string) string {
		t.Helper()
		var owner string
		if err := adminPool.QueryRow(ctx, `SELECT user_id::text FROM auth.erasure_escrow_claims WHERE escrow_id = $1`, escrowID).Scan(&owner); err != nil {
			return ""
		}
		return owner
	}

	for _, role := range []string{"vault_app", "vault_admin"} {
		t.Run(role, func(t *testing.T) {
			pool := appRolePool(t, adminPool)
			if role == "vault_admin" {
				pool = adminRolePool(t, adminPool)
			}
			db := &postgres.DB{Pool: pool}
			users := postgres.NewUserRepo(db)

			t.Run("the 2-argument function is gone", func(t *testing.T) {
				u := newUser()
				if _, err := pool.Exec(ctx, `SELECT auth.erase_user_identity($1, $2)`, u.ID, "deleted-"+u.ID+"@x.invalid"); err == nil {
					t.Fatal("the unaudited 2-argument erase_user_identity is still callable")
				}
				stillLive(t, u)
			})

			t.Run("no escrow is refused while escrow is required", func(t *testing.T) {
				u := newUser()
				err := users.SoftDeleteScrub(ctx, u.ID, "deleted-"+u.ID+"@deleted.invalid", repository.ErasureRecord{DeletedBy: "self", Reason: "test"})
				if err == nil || !strings.Contains(err.Error(), "no escrow record") {
					t.Fatalf("want refusal, got %v", err)
				}
				stillLive(t, u)
			})

			t.Run("a direct call with a NULL escrow is refused", func(t *testing.T) {
				u := newUser()
				_, err := pool.Exec(ctx, `SELECT auth.erase_user_identity($1, $2, 'self', '', NULL, NULL, NULL)`, u.ID, "deleted-"+u.ID+"@x.invalid")
				if err == nil || !strings.Contains(err.Error(), "no escrow record") {
					t.Fatalf("want refusal, got %v", err)
				}
				stillLive(t, u)
			})

			t.Run("writer cannot backdate inserted_at", func(t *testing.T) {
				id := randomID()
				if _, err := pool.Exec(ctx, `INSERT INTO auth.account_recovery (id, pseudonym, payload, deleted_at) VALUES ($1, 'p', 'x', now())`, id); err != nil {
					t.Fatalf("insert: %v", err)
				}
				var fresh bool
				if err := adminPool.QueryRow(ctx, `SELECT inserted_at > now() - interval '1 minute' FROM auth.account_recovery WHERE id = $1`, id).Scan(&fresh); err != nil || !fresh {
					t.Fatalf("inserted_at not stamped by the database: fresh=%v err=%v", fresh, err)
				}
				if owner := claimOf(t, id); owner != "" {
					t.Fatalf("a directly inserted escrow row has a claim naming %s", owner)
				}
			})

			t.Run("an erasure writes its escrow and the claim naming the account", func(t *testing.T) {
				u := newUser()
				rec := testErasure()
				tomb := "deleted-" + u.ID + "@deleted.invalid"
				if err := users.SoftDeleteScrub(ctx, u.ID, tomb, rec); err != nil {
					t.Fatalf("legitimate erasure refused: %v", err)
				}
				got, _ := seed.GetByID(ctx, u.ID)
				if got == nil || !got.Deleted || got.Email != tomb {
					t.Fatalf("not tombstoned: %+v", got)
				}
				if owner := claimOf(t, rec.Escrow.ID); owner != u.ID {
					t.Fatalf("claim for escrow %s names %q, want %s", rec.Escrow.ID, owner, u.ID)
				}

				v := newUser()
				reused := repository.ErasureRecord{DeletedBy: "self", Reason: "test", Escrow: rec.Escrow}
				if err := users.SoftDeleteScrub(ctx, v.ID, "deleted-"+v.ID+"@deleted.invalid", reused); err == nil {
					t.Fatal("an escrow id already written was accepted for a second account")
				}
				stillLive(t, v)
			})

			t.Run("already-deleted account is left alone", func(t *testing.T) {
				u := newUser()
				if err := users.SoftDeleteScrub(ctx, u.ID, "deleted-"+u.ID+"@deleted.invalid", testErasure()); err != nil {
					t.Fatal(err)
				}
				second := testErasure()
				if err := users.SoftDeleteScrub(ctx, u.ID, "deleted-"+u.ID+"@other.invalid", second); err != nil {
					t.Fatalf("second call on a tombstone: %v", err)
				}
				got, _ := seed.GetByID(ctx, u.ID)
				if got.Email != "deleted-"+u.ID+"@deleted.invalid" {
					t.Fatalf("second erasure rewrote a tombstone: email=%q", got.Email)
				}
				if owner := claimOf(t, second.Escrow.ID); owner != "" {
					t.Fatalf("second erasure of a tombstone wrote a claim naming %s", owner)
				}
			})

			t.Run("app role cannot switch the policy off", func(t *testing.T) {
				_, err := pool.Exec(ctx, `UPDATE auth.erasure_policy SET escrow_required = FALSE`)
				if !permissionDenied(err) {
					t.Fatalf("want permission denied, got %v", err)
				}
				_, err = pool.Exec(ctx, `INSERT INTO auth.erasure_escrow_claims (escrow_id, user_id) VALUES ($1, $1)`, randomID())
				if !permissionDenied(err) {
					t.Fatalf("claims table writable: %v", err)
				}
			})
		})
	}

	t.Run("operator opt-out allows NULL escrow", func(t *testing.T) {
		if _, err := adminPool.Exec(ctx, `UPDATE auth.erasure_policy SET escrow_required = FALSE`); err != nil {
			t.Fatal(err)
		}
		defer adminPool.Exec(ctx, `UPDATE auth.erasure_policy SET escrow_required = TRUE`)
		u := newUser()
		users := postgres.NewUserRepo(&postgres.DB{Pool: appRolePool(t, adminPool)})
		if err := users.SoftDeleteScrub(ctx, u.ID, "deleted-"+u.ID+"@deleted.invalid", repository.ErasureRecord{DeletedBy: "self", Reason: "test"}); err != nil {
			t.Fatalf("opt-out erasure refused: %v", err)
		}
	})
}
