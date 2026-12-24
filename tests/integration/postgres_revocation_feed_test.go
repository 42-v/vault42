package integration_test

import (
	"context"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/repository/postgres"
)

// GET /revocations reads the instants the account gate reads, as vault_app, on
// a real PostgreSQL: a signed-out account, an erased one (whose erasure writes
// no sessions_valid_after) and a revoke-all.
func TestRevocationFeedListsWhoseTokensStoppedCounting(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()
	applyRealGrants(t, adminPool)
	appPool := appRolePool(t, adminPool)
	feed := postgres.NewRevocationFeedRepo(&postgres.DB{Pool: appPool})
	users := postgres.NewUserRepo(&postgres.DB{Pool: appPool})

	const (
		signedOut = "11111111-0000-4000-8000-000000000001"
		untouched = "22222222-0000-4000-8000-000000000002"
		erased    = "33333333-0000-4000-8000-000000000003"
		longAgo   = "44444444-0000-4000-8000-000000000004"
	)
	for _, id := range []string{signedOut, untouched, erased, longAgo} {
		if _, err := adminPool.Exec(ctx, `INSERT INTO auth.users (id, email) VALUES ($1, $2)`, id, id+"@example.com"); err != nil {
			t.Fatalf("insert user: %v", err)
		}
	}
	list := func(window time.Duration, after string, limit int) map[string]time.Time {
		t.Helper()
		page, err := feed.ListRevoked(ctx, window, after, limit)
		if err != nil {
			t.Fatalf("ListRevoked as vault_app: %v", err)
		}
		if time.Since(page.AsOf).Abs() > time.Minute {
			t.Errorf("as_of = %v", page.AsOf)
		}
		got := map[string]time.Time{}
		for _, s := range page.Subjects {
			got[s.UserID] = s.ValidAfter
		}
		return got
	}
	if got := list(time.Hour, "", 10); len(got) != 0 {
		t.Fatalf("a fresh database lists %v", got)
	}

	stamp, err := users.InvalidateSessions(ctx, signedOut)
	if err != nil {
		t.Fatal(err)
	}
	var erasedAt time.Time
	if err := adminPool.QueryRow(ctx,
		`UPDATE auth.users SET deleted = TRUE, deleted_at = clock_timestamp() WHERE id = $1 RETURNING deleted_at`, erased).Scan(&erasedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := adminPool.Exec(ctx,
		`UPDATE auth.users SET deleted = TRUE, deleted_at = now() - interval '2 hours' WHERE id = $1`, longAgo); err != nil {
		t.Fatal(err)
	}

	got := list(time.Hour, "", 10)
	if len(got) != 2 {
		t.Fatalf("feed = %v, want the signed-out and the erased account only", got)
	}
	if !got[signedOut].Equal(stamp) {
		t.Errorf("signed-out before = %v, want the stamp %v", got[signedOut], stamp)
	}
	if !got[erased].After(erasedAt) || got[erased].Sub(erasedAt) > time.Second {
		t.Errorf("erased before = %v, want the second after %v", got[erased], erasedAt)
	}

	if got := list(time.Hour, "", 1); len(got) != 1 || got[signedOut].IsZero() {
		t.Errorf("first page of one = %v", got)
	}
	if got := list(time.Hour, signedOut, 1); len(got) != 1 || got[erased].IsZero() {
		t.Errorf("second page of one = %v", got)
	}

	if err := users.InvalidateAllSessions(ctx); err != nil {
		t.Fatal(err)
	}
	page, err := feed.ListRevoked(ctx, time.Hour, "", 10)
	if err != nil || page.AllBefore == nil {
		t.Fatalf("after revoke-all: all_before = %v, err %v", page.AllBefore, err)
	}
}
