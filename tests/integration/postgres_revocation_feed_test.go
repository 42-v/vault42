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
	if !got[erased].After(erasedAt) {
		t.Errorf("erased before = %v, want later than %v", got[erased], erasedAt)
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

// vault42 refuses every token of a banned, disabled, locked or erased account,
// whatever its iat. The feed gave only the instant of the ban, so a token whose
// iat was not earlier -- a login that was in flight across the second, or an
// application clock ahead of the database's -- was refused here and honored by
// a relying party until it expired.
func TestRevocationFeedCoversEveryTokenOfARefusedAccount(t *testing.T) {
	adminPool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()
	applyRealGrants(t, adminPool)
	appPool := appRolePool(t, adminPool)
	feed := postgres.NewRevocationFeedRepo(&postgres.DB{Pool: appPool})

	const signedOut, unlocked = "signed out", "lock ended"
	// Lock and ban stamp the account as well; an erasure does not.
	cases := []struct{ name, id, set string }{
		{"banned", "11111111-0000-4000-8000-000000000001", "banned = TRUE, sessions_valid_after = now()"},
		{"disabled", "22222222-0000-4000-8000-000000000002", "disabled = TRUE, sessions_valid_after = now()"},
		{"locked", "33333333-0000-4000-8000-000000000003", "locked_until = now() + interval '1 hour', sessions_valid_after = now()"},
		{"erased", "44444444-0000-4000-8000-000000000004", "deleted = TRUE, deleted_at = now()"},
		{signedOut, "55555555-0000-4000-8000-000000000005", "sessions_valid_after = now()"},
		{unlocked, "66666666-0000-4000-8000-000000000006", "locked_until = now() + interval '1 second', sessions_valid_after = now()"},
	}
	for _, c := range cases {
		if _, err := adminPool.Exec(ctx, `INSERT INTO auth.users (id, email) VALUES ($1, $2)`, c.id, c.id+"@example.com"); err != nil {
			t.Fatalf("insert user: %v", err)
		}
		if _, err := adminPool.Exec(ctx, `UPDATE auth.users SET `+c.set+` WHERE id = $1`, c.id); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	time.Sleep(2100 * time.Millisecond)

	page, err := feed.ListRevoked(ctx, time.Hour, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]time.Time{}
	for _, s := range page.Subjects {
		before[s.UserID] = s.ValidAfter
	}
	for _, c := range cases {
		covered := before[c.id].After(page.AsOf)
		// These two may sign in again, so a token issued since must count.
		wantCovered := c.name != signedOut && c.name != unlocked
		if before[c.id].IsZero() || covered != wantCovered {
			t.Errorf("%s: before = %v at %v, covers a token issued now = %v, want %v",
				c.name, before[c.id], page.AsOf, covered, wantCovered)
		}
	}
}
