package integration_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/repository/postgres"
	"github.com/42-v/vault42/internal/revocation"
)

// R5-AUTH-5 / migration 051: revoke-all is one row, not a lock on every
// account. It must reach every account's lookup, must not wait for a row lock
// a login holds on auth.users, and must leave a later per-account stamp alone.
func TestRevokeAllIsOneRowAndReachesEveryAccount(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()
	applyRealGrants(t, adminPool)
	ownerDB := &postgres.DB{Pool: adminPool}
	app := postgres.NewUserRepo(&postgres.DB{Pool: appRolePool(t, adminPool)})
	gateway := postgres.NewUserRepo(&postgres.DB{Pool: adminRolePool(t, adminPool)})

	u := seedAccountStateUser(t, ctx, ownerDB, "global-epoch@test.com")
	if got, _ := app.GetByID(ctx, u.ID); got == nil || got.SessionsValidAfter != nil {
		t.Fatalf("before any revoke-all the account reads a stamp: %+v", got)
	}

	// A login in flight holds this account's row.
	tx, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM auth.users WHERE id = $1 FOR UPDATE`, u.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	issued := time.Now().Add(-2 * time.Second)
	go func() { done <- gateway.InvalidateAllSessions(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("vault_admin revoke-all: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("revoke-all waited on a row lock held on auth.users")
	}
	_ = tx.Rollback(ctx)

	got, err := app.GetByID(ctx, u.ID)
	if err != nil || got == nil || got.SessionsValidAfter == nil {
		t.Fatalf("after revoke-all the account reads no stamp: %+v %v", got, err)
	}
	if revocation.StateOf(got).Admits(issued, time.Now()) == nil {
		t.Fatal("a token issued before revoke-all is still admitted")
	}
	if err := app.InvalidateAllSessions(ctx); err != nil {
		t.Fatalf("vault_app (the CLI) cannot say now: %v", err)
	}
	// The value is the server's, not the writer's.
	var future time.Time
	if err := appRolePool(t, adminPool).QueryRow(ctx,
		`UPDATE auth.global_session_epoch SET valid_after = '2999-01-01' RETURNING valid_after`).Scan(&future); err != nil {
		t.Fatalf("update: %v", err)
	}
	if future.Year() > time.Now().Year()+1 {
		t.Fatalf("a writer chose the fleet-wide stamp: %v", future)
	}
}

// Revoke-all with the epoch row missing has revoked nothing, and says so; a
// per-account stamp for an account that is not there is no error and no instant.
func TestSessionStampsWithNothingToStamp(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()
	users := postgres.NewUserRepo(&postgres.DB{Pool: adminPool})

	at, err := users.InvalidateSessions(ctx, "00000000-0000-0000-0000-00000000dead")
	if err != nil || !at.IsZero() {
		t.Fatalf("InvalidateSessions(unknown) = %v, %v; want the zero time and no error", at, err)
	}

	if _, err := adminPool.Exec(ctx, `DELETE FROM auth.global_session_epoch`); err != nil {
		t.Fatalf("remove the epoch row: %v", err)
	}
	if err := users.InvalidateAllSessions(ctx); err == nil || !strings.Contains(err.Error(), "has no row") {
		t.Fatalf("InvalidateAllSessions without its row = %v; want the missing row reported", err)
	}
}
