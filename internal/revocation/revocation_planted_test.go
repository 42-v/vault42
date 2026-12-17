package revocation

import (
	"context"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	"github.com/42-v/vault42/internal/model"
)

// V42C-21: whoever could write the cache backend could plant
// acctstate:<sub> = "1|1000|0|0" (exists, nothing else) for a banned account,
// or clientactive:<id> = "1" for a revoked client, and the cached lookups took
// it as the truth until CacheTTL ran out, again and again. Under cache.NewBound
// both families are sealed, so a planted (or pre-upgrade, unsealed) entry is a
// miss and the lookup reads the row.
func TestCachedLookupsRefuseEntriesPlantedInTheCacheBackend(t *testing.T) {
	ctx := context.Background()
	inner := cache.NewMemoryCache()
	t.Cleanup(func() { _ = inner.Close() })
	bound := cache.NewBound(inner, []byte("server-hmac-secret-0123456789abcdef"))

	t.Run("acctstate", func(t *testing.T) {
		banned := &stubUsers{user: &model.User{ID: "u-1", Banned: true}}
		plantedState := AccountState{Exists: true}.encode()
		if err := inner.Set(ctx, accountKeyPrefix+"u-1", plantedState, time.Minute); err != nil {
			t.Fatal(err)
		}
		s, err := CachedAccount(bound, FreshAccount(banned))(ctx, "u-1")
		if err != nil {
			t.Fatal(err)
		}
		if !s.Banned || banned.reads != 1 {
			t.Fatalf("a planted acctstate entry decided the request: banned=%v, row reads=%d; "+
				"want the row's ban, read once", s.Banned, banned.reads)
		}
		// The entry the lookup wrote back is sealed and is a hit next time.
		if s, err := CachedAccount(bound, FreshAccount(banned))(ctx, "u-1"); err != nil || !s.Banned || banned.reads != 1 {
			t.Fatalf("sealed entry: banned=%v err=%v row reads=%d; want a cache hit", s.Banned, err, banned.reads)
		}
	})

	t.Run("clientactive", func(t *testing.T) {
		revoked := &stubClients{client: &model.Client{ID: "c-1", Active: false}}
		if err := inner.Set(ctx, clientKeyPrefix+"c-1", "1", time.Minute); err != nil {
			t.Fatal(err)
		}
		active, err := CachedClient(bound, FreshClient(revoked))(ctx, "c-1")
		if err != nil {
			t.Fatal(err)
		}
		if active || revoked.reads != 1 {
			t.Fatalf("a planted clientactive entry decided the request: active=%v, row reads=%d; "+
				"want the row's revocation, read once", active, revoked.reads)
		}
		if active, err := CachedClient(bound, FreshClient(revoked))(ctx, "c-1"); err != nil || active || revoked.reads != 1 {
			t.Fatalf("sealed entry: active=%v err=%v row reads=%d; want a cache hit", active, err, revoked.reads)
		}
	})
}
