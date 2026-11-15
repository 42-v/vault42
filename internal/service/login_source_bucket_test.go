package service

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	"github.com/42-v/vault42/tests/mocks"
)

func TestSourceLockoutKeyCountsAnIPv6Subnet64AsOneSource(t *testing.T) {
	const uid = "11111111-1111-1111-1111-111111111111"
	if a, b := sourceLockoutKey(uid, "2001:db8:1:3::1", 0), sourceLockoutKey(uid, "2001:db8:1:3::2", 0); a != b {
		t.Errorf("two addresses in one /64 are two sources: %q and %q", a, b)
	}
	if a, b := sourceLockoutKey(uid, "2001:db8:1:3::1", 2), sourceLockoutKey(uid, "2001:db8:1:3::2", 2); a != b {
		t.Errorf("a later generation lost the mask: %q and %q", a, b)
	}
	// Byte for byte: every IPv4 counter in the fleet is alive under this shape.
	if got := sourceLockoutKey(uid, "203.0.113.7", 0); got != "lockout:"+uid+"|203.0.113.7" {
		t.Errorf("IPv4 generation-zero key moved: %q", got)
	}
}

func TestAccountLocksToOneIPv6SubnetAfterTheOrdinaryThreshold(t *testing.T) {
	svc, _ := newMockAuthService(t)
	mc := cache.NewMemoryCache()
	defer mc.Close()
	svc.cache = mc

	const uid = "11111111-1111-1111-1111-111111111111"
	ctx := context.Background()
	for i := range lockoutThreshold {
		svc.recordFailedAttempt(ctx, uid, "2001:db8:1:3::"+string(rune('a'+i)))
	}
	if !svc.isAccountLocked(ctx, uid, "2001:db8:1:3::ffff") {
		t.Errorf("%d failures from one /64 did not lock that /64", lockoutThreshold)
	}
	if svc.isAccountLocked(ctx, uid, "2001:db8:9:9::1") {
		t.Error("another /64 was locked by them, which is a lockout anyone can aim at the owner")
	}
}

func TestIPLockoutCountsAnIPv6Subnet64AsOneSource(t *testing.T) {
	svc, _ := newMockAuthService(t)
	mc := cache.NewMemoryCache()
	defer mc.Close()
	svc.cache = mc

	ctx := context.Background()
	for range ipLockoutThreshold {
		svc.recordFailedIP(ctx, "2001:db8:1:3::a")
	}
	if !svc.isIPLocked(ctx, "2001:db8:1:3::b") {
		t.Error("the IP lockout did not reach the rest of the /64")
	}
}

type failingCounterCache struct{ cache.Cache }

func (failingCounterCache) Get(context.Context, string) (string, error) {
	return "", errors.New("redis: i/o timeout")
}

func (failingCounterCache) Increment(context.Context, string, time.Duration) (int64, error) {
	return 0, errors.New("redis: i/o timeout")
}

// isIPLocked's comment says it falls back to the database, and it only did when
// the cache was nil: a cache that was present and failing answered "not locked".
func TestIPLockoutFallsBackToTheDatabaseWhenTheCacheFails(t *testing.T) {
	svc, _ := newMockAuthService(t)
	mc := cache.NewMemoryCache()
	defer mc.Close()
	svc.cache = failingCounterCache{mc}

	var recorded atomic.Int32
	svc.SetRateLimitRepo(&mocks.MockRateLimitRepo{
		GetFn: func(context.Context, string, time.Time) (int, error) { return ipLockoutThreshold, nil },
		IncrementFn: func(context.Context, string, time.Time) (int, error) {
			recorded.Add(1)
			return 1, nil
		},
	})

	ctx := context.Background()
	if !svc.isIPLocked(ctx, "6.6.6.6") {
		t.Error("the database says locked and a cache error answered not locked")
	}
	svc.recordFailedIP(ctx, "6.6.6.6")
	if recorded.Load() != 1 {
		t.Errorf("a failed cache increment wrote %d rows to the fallback, want 1: the count is lost", recorded.Load())
	}
}
