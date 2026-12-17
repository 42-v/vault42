package integration_test

// V42C-12. 026's two SECURITY DEFINER tombstone trigger functions were
// executable by PUBLIC, so an application role could attach
// auth.record_signing_key_tombstone() to a temporary table of its own and
// write a permanent tombstone for any kid. Migration 053 revokes EXECUTE from
// PUBLIC. This asserts, on a real PostgreSQL with every migration applied and
// the real grants, that the app roles can no longer use either function, and
// that the triggers 026 hung on auth.signing_keys still fire for vault_app's
// own INSERT and DELETE (a trigger firing checks no EXECUTE privilege).

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

var tombstoneFunctions = []string{
	"auth.record_signing_key_tombstone()",
	"auth.deny_tombstoned_signing_kid_insert()",
}

func TestTombstoneFunctionsAreNotCallableByTheAppRoles(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	applyRealGrants(t, adminPool)
	appPool := appRolePool(t, adminPool)
	gwPool := adminRolePool(t, adminPool)

	for _, role := range []string{"vault_app", "vault_admin"} {
		for _, fn := range tombstoneFunctions {
			var can bool
			if err := adminPool.QueryRow(ctx,
				`SELECT has_function_privilege($1, $2, 'EXECUTE')`, role, fn).Scan(&can); err != nil {
				t.Fatalf("has_function_privilege(%s, %s): %v", role, fn, err)
			}
			if can {
				t.Errorf("%s holds EXECUTE on %s; 053 revokes it from PUBLIC", role, fn)
			}
		}
	}

	// The attack from the review, as each role, on one connection (a temporary
	// table lives in its session). CREATE TRIGGER must fail on the function's
	// privilege, and no tombstone may appear.
	plant := func(t *testing.T, pool *pgxpool.Pool, kid string) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE planted (kid TEXT, status TEXT)`); err != nil {
			t.Fatalf("CREATE TEMP TABLE (the premise: PUBLIC holds TEMP): %v", err)
		}
		_, err = tx.Exec(ctx, `CREATE TRIGGER planted_tombstone AFTER DELETE ON planted
			FOR EACH ROW EXECUTE FUNCTION auth.record_signing_key_tombstone()`)
		if err == nil {
			_, _ = tx.Exec(ctx, `INSERT INTO planted VALUES ($1, 'retired')`, kid)
			_, _ = tx.Exec(ctx, `DELETE FROM planted`)
			_ = tx.Commit(ctx)
			t.Errorf("an app role attached the tombstone function to its own table")
		} else if !strings.Contains(err.Error(), "permission denied for function") {
			t.Errorf("CREATE TRIGGER failed for another reason than the function's privilege: %v", err)
		}
		var n int
		if err := adminPool.QueryRow(ctx,
			`SELECT count(*) FROM auth.signing_key_tombstones WHERE kid = $1`, kid).Scan(&n); err != nil {
			t.Fatalf("count tombstones: %v", err)
		}
		if n != 0 {
			t.Errorf("a tombstone for %q was written outside a DELETE on auth.signing_keys", kid)
		}
	}
	t.Run("vault_app cannot attach the function to its own table", func(t *testing.T) {
		plant(t, appPool, "aaaaaaaa-planted1")
	})
	t.Run("vault_admin cannot attach the function to its own table", func(t *testing.T) {
		plant(t, gwPool, "aaaaaaaa-planted2")
	})

	t.Run("vault_app cannot call either function directly", func(t *testing.T) {
		for _, fn := range tombstoneFunctions {
			_, err := appPool.Exec(ctx, `SELECT `+fn)
			if err == nil || !strings.Contains(err.Error(), "permission denied for function") {
				t.Errorf("SELECT %s as vault_app: err = %v, want permission denied", fn, err)
			}
		}
	})

	// Control: the operations that fire the two triggers still work as
	// vault_app. Rotate INSERTs (the guard fires), CleanupExpired DELETEs a
	// reaped row (the record function fires and writes the tombstone), and a
	// re-insert of that kid is still refused by the guard.
	t.Run("control: the triggers still fire for vault_app's INSERT and DELETE", func(t *testing.T) {
		truncateSigningKeys(t, adminPool)
		ks := newKeyStore(t, appPool, -time.Minute, 0x68)
		defer ks.Stop()

		reaped, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate as vault_app: %v", err)
		}
		if _, err := ks.Rotate(ctx); err != nil {
			t.Fatalf("Rotate (retiring %q) as vault_app: %v", reaped, err)
		}
		if n, err := ks.CleanupExpired(ctx); err != nil || n != 1 {
			t.Fatalf("CleanupExpired as vault_app = (%d, %v), want (1, nil)", n, err)
		}
		var status string
		if err := adminPool.QueryRow(ctx,
			`SELECT last_status FROM auth.signing_key_tombstones WHERE kid = $1`, reaped).Scan(&status); err != nil {
			t.Fatalf("the reap as vault_app wrote no tombstone for %q: %v", reaped, err)
		}
		_, err = appPool.Exec(ctx, `
			INSERT INTO auth.signing_keys (kid, private_key, public_key, algorithm, status, created_at, expires_at)
			VALUES ($1, $2, $3, 'RS256', 'retired', NOW(), NOW() + INTERVAL '1 hour')`,
			reaped, []byte("x"), []byte("x"))
		if err == nil || !strings.Contains(err.Error(), "is tombstoned") {
			t.Errorf("re-inserting a tombstoned kid as vault_app: err = %v, want 026's guard", err)
		}
	})
}
