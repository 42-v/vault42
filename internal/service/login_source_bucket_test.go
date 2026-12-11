package service

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/honeypot"
	"github.com/42-v/vault42/internal/model"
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

// The trap's refresh cookie has to be unreadable from a real login's. It claimed
// the full TTL where a real login is clamped to the inactivity window, and even
// unclamped it was exact where a real one has lost a truncated second. Either
// tells a trap account from a real one in one response.
func TestATrapCookieMatchesARealLoginAcrossEveryLifetimeBound(t *testing.T) {
	svc, o := newMockAuthService(t)
	const password = "correct horse battery staple"
	hash, err := vaultcrypto.HashPassword(password, "")
	if err != nil {
		t.Fatal(err)
	}
	o.userRepo.GetByEmailFn = func(_ context.Context, e string) (*model.User, error) {
		if e == "real@example.com" {
			return &model.User{
				ID: "11111111-1111-1111-1111-111111111111", Email: e,
				PasswordHash: hash, EmailVerified: true, Roles: []string{"user"},
			}, nil
		}
		return nil, nil
	}
	svc.SetHoneypotAlerter(honeypot.NewAlerter("", []string{"trap@example.com"}, nil))
	svc.tokenSvc.refreshTokenTTL = 7 * 24 * time.Hour
	svc.tokenSvc.rememberMeTTL = 30 * 24 * time.Hour

	for _, tc := range []struct {
		name     string
		inactive time.Duration
		lifetime time.Duration
		remember bool
	}{
		{"inactivity clamp", time.Hour, 720 * time.Hour, false},
		{"inactivity clamp, remember me", time.Hour, 720 * time.Hour, true},
		{"no inactivity clamp", 0, 720 * time.Hour, false},
		{"no inactivity clamp, remember me", 0, 720 * time.Hour, true},
		{"absolute lifetime clamp", 0, 2 * time.Hour, true},
		{"both, the smaller wins", 3 * time.Hour, 2 * time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc.tokenSvc.SetInactivityTimeout(tc.inactive)
			svc.tokenSvc.SetMaxSessionLifetime(tc.lifetime)
			ctx := context.Background()
			genuine, err := svc.Login(ctx, LoginInput{Email: "real@example.com", Password: password, RememberMe: tc.remember}, "198.51.100.1", "UA")
			if err != nil {
				t.Fatal(err)
			}
			trap, err := svc.Login(ctx, LoginInput{Email: "trap@example.com", Password: "x", RememberMe: tc.remember}, "198.51.100.2", "UA")
			if err != nil {
				t.Fatal(err)
			}
			if delta := genuine.CookieMaxAge - trap.CookieMaxAge; delta < -1 || delta > 1 {
				t.Errorf("real Max-Age=%d trap Max-Age=%d: the difference is read off one response",
					genuine.CookieMaxAge, trap.CookieMaxAge)
			}
		})
	}
}

// A device row carries an IP and a User-Agent, so writing one before the account
// state is read put personal data back onto a row erasure had just scrubbed, for
// a completion that was then refused anyway.
func TestARefusedSecondFactorWritesNoDeviceRow(t *testing.T) {
	future := time.Now().Add(time.Hour)
	for _, tc := range []struct {
		name string
		user model.User
	}{
		{"erased", model.User{Deleted: true}},
		{"banned", model.User{Banned: true}},
		{"disabled", model.User{Disabled: true}},
		{"locked", model.User{LockedUntil: &future}},
		{"forced reset", model.User{MustResetPassword: true}},
		{"unclaimed import", model.User{ImportPending: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var created atomic.Int32
			svc, o := newMockAuthService(t)
			o.deviceRepo.CreateFn = func(context.Context, *model.Device) error {
				created.Add(1)
				return nil
			}
			u := tc.user
			o.userRepo.GetByIDFn = func(_ context.Context, id string) (*model.User, error) {
				c := u
				c.ID = id
				return &c, nil
			}
			if _, err := svc.CompleteMFALogin(context.Background(), "u-1", "fp", "9.9.9.9", "UA", "", MFACompletion{}); err == nil {
				t.Fatal("the completion was not refused, so this proves nothing")
			}
			if n := created.Load(); n != 0 {
				t.Errorf("a refused completion wrote %d device rows holding an IP and a User-Agent", n)
			}
		})
	}
}
