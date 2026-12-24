package integration_test

// Migrations 050 and 054, under the roles the services connect as.
//
// 001 grants vault_app INSERT and UPDATE on the whole of auth.admin_config,
// because the main binary writes admin_token_hash and claims the cross-plane
// HMAC fingerprint there. The grant could not tell those rows from the two the
// product keeps for itself, so a statement reaching the database as vault_app
// could overwrite hmac_secret_fingerprint (every later boot of either plane
// then exits on a fingerprint mismatch) or plant or blank
// first_admin_bootstrapped_at (EnsureFirstAdmin's once-only marker).
//
// Like the 023 and 047 tests, these run against the real roles with the real
// grants.

import (
	"context"
	"testing"

	"github.com/42-v/vault42/internal/repository/postgres"
)

func TestTheApplicationRoleCannotRewriteTheBootKeysOfAdminConfig(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	applyRealGrants(t, adminPool)
	appPool := appRolePool(t, adminPool)
	gatewayPool := adminRolePool(t, adminPool)
	app := postgres.NewAdminConfigRepo(&postgres.DB{Pool: appPool})
	gateway := postgres.NewAdminConfigRepo(&postgres.DB{Pool: gatewayPool})

	const (
		fingerprint = "hmac_secret_fingerprint"
		marker      = "first_admin_bootstrapped_at"
	)

	// What the main binary does on its first boot, and on every boot after it:
	// ClaimIfAbsent. The second call is the self-assignment the trigger has to
	// let through, or the vault would refuse to start against its own row.
	t.Run("the application role can still claim the fingerprint and re-read its claim", func(t *testing.T) {
		got, err := app.ClaimIfAbsent(ctx, fingerprint, "fp-original")
		if err != nil || got != "fp-original" {
			t.Fatalf("first claim as vault_app: got %q, err %v", got, err)
		}
		got, err = app.ClaimIfAbsent(ctx, fingerprint, "fp-other")
		if err != nil || got != "fp-original" {
			t.Fatalf("second claim as vault_app must return the incumbent: got %q, err %v", got, err)
		}
	})

	t.Run("the application role cannot overwrite the fingerprint", func(t *testing.T) {
		if err := app.Set(ctx, fingerprint, "fp-forged"); !refusedWith(err, "boot key denied") {
			t.Fatalf("vault_app rewrote %s: err = %v.\nEvery restart of either plane would then "+
				"exit on a fingerprint mismatch.", fingerprint, err)
		}
		if _, err := appPool.Exec(ctx,
			`UPDATE auth.admin_config SET key = 'renamed-away' WHERE key = $1`, fingerprint); !refusedWith(err, "boot key denied") {
			t.Fatalf("vault_app renamed %s away: err = %v", fingerprint, err)
		}
		if got, _ := gateway.Get(ctx, fingerprint); got != "fp-original" {
			t.Fatalf("%s = %q after the refused writes, want fp-original", fingerprint, got)
		}
	})

	t.Run("the application role can neither plant nor rewrite the bootstrap marker", func(t *testing.T) {
		if err := app.Set(ctx, marker, "2026-01-01T00:00:00Z"); !refusedWith(err, "boot key denied") {
			t.Fatalf("vault_app planted %s on a fresh database: err = %v.\nEnsureFirstAdmin "+
				"would then refuse to bootstrap.", marker, err)
		}
		if err := app.Set(ctx, "ops.renamable", "x"); err != nil {
			t.Fatalf("vault_app can no longer write an ordinary key: %v", err)
		}
		if _, err := appPool.Exec(ctx,
			`UPDATE auth.admin_config SET key = $1 WHERE key = 'ops.renamable'`, marker); !refusedWith(err, "boot key denied") {
			t.Fatalf("vault_app renamed a row onto %s: err = %v", marker, err)
		}

		// The admin plane writes it, as EnsureFirstAdmin does.
		if err := gateway.Set(ctx, marker, "2026-02-02T00:00:00Z"); err != nil {
			t.Fatalf("vault_admin can no longer write %s: %v", marker, err)
		}
		if err := app.Set(ctx, marker, ""); !refusedWith(err, "boot key denied") {
			t.Fatalf("vault_app blanked %s: err = %v", marker, err)
		}
		if got, _ := gateway.Get(ctx, marker); got != "2026-02-02T00:00:00Z" {
			t.Fatalf("%s = %q after the refused write", marker, got)
		}
	})

	// Migration 054. A marker that vault_app could blank or rename away brought a
	// revoked seeded admin back at the next gateway restart (V42C-6).
	t.Run("the application role can neither plant nor rewrite a seeded-admin marker", func(t *testing.T) {
		const seeded = "seed_admin_created:0f1e2d"
		if err := app.Set(ctx, seeded, "2026-01-01T00:00:00Z"); !refusedWith(err, "boot key denied") {
			t.Fatalf("vault_app planted %s: err = %v", seeded, err)
		}
		got, err := gateway.ClaimIfAbsent(ctx, seeded, "2026-02-02T00:00:00Z")
		if err != nil || got != "2026-02-02T00:00:00Z" {
			t.Fatalf("vault_admin can no longer claim %s: got %q, err %v", seeded, got, err)
		}
		if err := app.Set(ctx, seeded, ""); !refusedWith(err, "boot key denied") {
			t.Fatalf("vault_app blanked %s: err = %v", seeded, err)
		}
		if _, err := appPool.Exec(ctx,
			`UPDATE auth.admin_config SET key = 'renamed-seed' WHERE key = $1`, seeded); !refusedWith(err, "boot key denied") {
			t.Fatalf("vault_app renamed %s away: err = %v", seeded, err)
		}
		if got, _ := gateway.Get(ctx, seeded); got != "2026-02-02T00:00:00Z" {
			t.Fatalf("%s = %q after the refused writes", seeded, got)
		}
	})

	t.Run("rows the guard does not cover are unchanged for the application role", func(t *testing.T) {
		if err := app.Set(ctx, "admin_token_hash", "hash-1"); err != nil {
			t.Fatalf("vault_app can no longer write admin_token_hash (rotate-admin-token): %v", err)
		}
		if err := app.Set(ctx, "admin_token_hash", "hash-2"); err != nil {
			t.Fatalf("vault_app can no longer rotate admin_token_hash: %v", err)
		}
	})

	t.Run("the admin plane may repair the fingerprint", func(t *testing.T) {
		if err := gateway.Set(ctx, fingerprint, "fp-repaired"); err != nil {
			t.Fatalf("vault_admin can no longer repair %s: %v", fingerprint, err)
		}
	})
}
