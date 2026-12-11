package integration_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository/postgres"
)

// appendTestEscrow writes one escrow row through db (whatever role it is
// connected as) and returns its id, the ticket migration 050 makes the
// tombstone ask for. The payload is opaque to the database, so any bytes do.
func appendTestEscrow(t *testing.T, db *postgres.DB) string {
	t.Helper()
	id := randomID()
	if err := postgres.NewAccountRecoveryRepo(db).Append(context.Background(), &model.AccountRecovery{
		ID:        id,
		Pseudonym: "test-pseudonym-" + id,
		Payload:   []byte("sealed"),
		DeletedAt: time.Now(),
		DeletedBy: "test",
		Reason:    "test",
	}); err != nil {
		t.Fatalf("append escrow: %v", err)
	}
	return id
}

// TestM14AppRoleCannotEraseWithoutEscrow is the regression test for M-14 /
// DATA-1: vault_app executed auth.erase_user_identity() on any account, with no
// escrow record, and the account was gone with no recoverable copy. After
// migration 050 the bare function is not executable by the app roles, and the
// escrowed entry point refuses a missing, stale, spent or NULL escrow id.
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

	for _, role := range []string{"vault_app", "vault_admin"} {
		t.Run(role, func(t *testing.T) {
			pool := appRolePool(t, adminPool)
			if role == "vault_admin" {
				pool = adminRolePool(t, adminPool)
			}
			db := &postgres.DB{Pool: pool}
			users := postgres.NewUserRepo(db)

			t.Run("bare erase_user_identity is not executable", func(t *testing.T) {
				u := newUser()
				_, err := pool.Exec(ctx, `SELECT auth.erase_user_identity($1, $2)`, u.ID, "deleted-"+u.ID+"@x.invalid")
				if !permissionDenied(err) {
					t.Fatalf("want permission denied, got %v", err)
				}
				stillLive(t, u)
			})

			t.Run("no escrow id is refused while escrow is required", func(t *testing.T) {
				u := newUser()
				err := users.SoftDeleteScrub(ctx, u.ID, "deleted-"+u.ID+"@deleted.invalid", "")
				if err == nil || !strings.Contains(err.Error(), "no escrow record") {
					t.Fatalf("want refusal, got %v", err)
				}
				stillLive(t, u)
			})

			t.Run("unknown escrow id is refused", func(t *testing.T) {
				u := newUser()
				err := users.SoftDeleteScrub(ctx, u.ID, "deleted-"+u.ID+"@deleted.invalid", randomID())
				if err == nil || !strings.Contains(err.Error(), "missing or not fresh") {
					t.Fatalf("want refusal, got %v", err)
				}
				stillLive(t, u)
			})

			t.Run("stale escrow is refused", func(t *testing.T) {
				u := newUser()
				id := appendTestEscrow(t, db)
				if _, err := adminPool.Exec(ctx, `ALTER TABLE auth.account_recovery DISABLE TRIGGER account_recovery_no_update`); err != nil {
					t.Fatal(err)
				}
				_, err := adminPool.Exec(ctx, `UPDATE auth.account_recovery SET inserted_at = now() - interval '1 hour' WHERE id = $1`, id)
				if _, e2 := adminPool.Exec(ctx, `ALTER TABLE auth.account_recovery ENABLE TRIGGER account_recovery_no_update`); e2 != nil {
					t.Fatal(e2)
				}
				if err != nil {
					t.Fatal(err)
				}
				err = users.SoftDeleteScrub(ctx, u.ID, "deleted-"+u.ID+"@deleted.invalid", id)
				if err == nil || !strings.Contains(err.Error(), "missing or not fresh") {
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
			})

			t.Run("fresh escrow erases once, and is spent", func(t *testing.T) {
				u := newUser()
				id := appendTestEscrow(t, db)
				tomb := "deleted-" + u.ID + "@deleted.invalid"
				if err := users.SoftDeleteScrub(ctx, u.ID, tomb, id); err != nil {
					t.Fatalf("legitimate erasure refused: %v", err)
				}
				got, _ := seed.GetByID(ctx, u.ID)
				if got == nil || !got.Deleted || got.Email != tomb {
					t.Fatalf("not tombstoned: %+v", got)
				}
				v := newUser()
				err := users.SoftDeleteScrub(ctx, v.ID, "deleted-"+v.ID+"@deleted.invalid", id)
				if err == nil || !strings.Contains(err.Error(), "already spent") {
					t.Fatalf("spent escrow accepted again: %v", err)
				}
				stillLive(t, v)
			})

			t.Run("already-deleted account is left alone", func(t *testing.T) {
				u := newUser()
				if err := users.SoftDeleteScrub(ctx, u.ID, "deleted-"+u.ID+"@deleted.invalid", appendTestEscrow(t, db)); err != nil {
					t.Fatal(err)
				}
				var ok bool
				if err := pool.QueryRow(ctx, `SELECT auth.erase_user_identity_escrowed($1, $2, $3)`, u.ID, "deleted-"+u.ID+"@other.invalid", appendTestEscrow(t, db)).Scan(&ok); err != nil {
					t.Fatal(err)
				}
				got, _ := seed.GetByID(ctx, u.ID)
				if ok || got.Email != "deleted-"+u.ID+"@deleted.invalid" {
					t.Fatalf("second erasure rewrote a tombstone: ok=%v email=%q", ok, got.Email)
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
		if err := users.SoftDeleteScrub(ctx, u.ID, "deleted-"+u.ID+"@deleted.invalid", ""); err != nil {
			t.Fatalf("opt-out erasure refused: %v", err)
		}
	})
}
