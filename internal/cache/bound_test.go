package cache

import (
	"context"
	"errors"
	"testing"
	"time"
)

// M-24: write access to Redis was enough to reset any password (plant
// reset:<sha256(T)> = victim id), verify any address (verify:) or pass step-up
// (confirm:<sub> = own jti). Under NewBound those values carry an HMAC over key
// and value, and anything planted, copied or written without it reads as absent.
func TestM24BoundCacheRefusesPlantedEntries(t *testing.T) {
	ctx := context.Background()
	inner := NewMemoryCache()
	defer inner.Close()
	c := NewBound(inner, []byte("server-hmac-secret-0123456789abcdef"))

	for _, key := range []string{"reset:abc", "verify:abc", "confirm:user-1", "oauth_link:abc", "acctstate:user-1", "clientactive:client-1"} {
		t.Run(key, func(t *testing.T) {
			// Planted raw, as an attacker with Redis write (or the previous
			// version during a rolling upgrade) would leave it.
			if err := inner.Set(ctx, key, "victim-id", time.Minute); err != nil {
				t.Fatal(err)
			}
			if v, err := c.Get(ctx, key); !errors.Is(err, ErrNotFound) {
				t.Fatalf("planted %s read back as %q, %v", key, v, err)
			}
			if v, err := c.GetAndDelete(ctx, key); !errors.Is(err, ErrNotFound) {
				t.Fatalf("planted %s consumed as %q, %v", key, v, err)
			}

			// A forged tag is refused too.
			_ = inner.Set(ctx, key, "victim-id"+boundTag+"00", time.Minute)
			if _, err := c.Get(ctx, key); !errors.Is(err, ErrNotFound) {
				t.Fatalf("forged tag accepted: %v", err)
			}

			// Written through the wrapper, it round-trips.
			if err := c.Set(ctx, key, "user-1|digest", time.Minute); err != nil {
				t.Fatal(err)
			}
			if v, err := c.Get(ctx, key); err != nil || v != "user-1|digest" {
				t.Fatalf("sealed %s read back as %q, %v", key, v, err)
			}

			// A genuine sealed value copied under another key of the family is
			// refused: the MAC covers the key.
			raw, _ := inner.Get(ctx, key)
			other := key + "x"
			_ = inner.Set(ctx, other, raw, time.Minute)
			if _, err := c.Get(ctx, other); !errors.Is(err, ErrNotFound) {
				t.Fatalf("value moved from %s to %s accepted: %v", key, other, err)
			}

			// Another server secret does not open it.
			if _, err := NewBound(inner, []byte("another-secret")).Get(ctx, key); !errors.Is(err, ErrNotFound) {
				t.Fatalf("opened under another secret: %v", err)
			}
			if v, err := c.GetAndDelete(ctx, key); err != nil || v != "user-1|digest" {
				t.Fatalf("GetAndDelete = %q, %v", v, err)
			}
		})
	}

	t.Run("SetIfNotExists seals", func(t *testing.T) {
		if ok, err := c.SetIfNotExists(ctx, "confirm:u2", "jti", time.Minute); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if v, err := c.Get(ctx, "confirm:u2"); err != nil || v != "jti" {
			t.Fatalf("%q %v", v, err)
		}
	})

	t.Run("other keys pass through", func(t *testing.T) {
		_ = inner.Set(ctx, "rl:login:1.2.3.4", "7", time.Minute)
		if v, err := c.Get(ctx, "rl:login:1.2.3.4"); err != nil || v != "7" {
			t.Fatalf("%q %v", v, err)
		}
		_ = c.Set(ctx, "pwreset_user:u1", "hash", time.Minute)
		if v, _ := inner.Get(ctx, "pwreset_user:u1"); v != "hash" {
			t.Fatalf("unbound key was sealed: %q", v)
		}
	})
}
