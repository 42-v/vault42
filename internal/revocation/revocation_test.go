package revocation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	"github.com/42-v/vault42/internal/model"
)

type stubUsers struct {
	user        *model.User
	err         error
	reads       int
	invalidated []string
	invalidErr  error
	validAfter  time.Time
}

func (s *stubUsers) GetByID(_ context.Context, _ string) (*model.User, error) {
	s.reads++
	return s.user, s.err
}

func (s *stubUsers) InvalidateSessions(_ context.Context, id string) (time.Time, error) {
	if s.invalidErr != nil {
		return time.Time{}, s.invalidErr
	}
	s.invalidated = append(s.invalidated, id)
	return s.validAfter, nil
}

// brokenCache fails every call, the way a Redis outage does.
type brokenCache struct{ cache.Cache }

func (brokenCache) Get(context.Context, string) (string, error) { return "", errors.New("down") }
func (brokenCache) Set(context.Context, string, string, time.Duration) error {
	return errors.New("down")
}
func (brokenCache) Delete(context.Context, string) error { return errors.New("down") }

func newCache(t *testing.T) cache.Cache {
	t.Helper()
	c := cache.NewMemoryCache()
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestAdmitsRefusesEveryStateThatEndsAToken(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	issued := now.Add(-time.Minute)
	live := AccountState{Exists: true}

	cases := []struct {
		name  string
		state AccountState
		want  error
	}{
		{"live account", live, nil},
		{"not an account (a client-credentials subject)", AccountState{}, ErrUnknownSubject},
		{"erased", AccountState{Exists: true, Deleted: true}, ErrErased},
		{"banned", AccountState{Exists: true, Banned: true}, ErrBanned},
		{"disabled", AccountState{Exists: true, Disabled: true}, ErrDisabled},
		{"locked by an operator", AccountState{Exists: true, LockedUntil: now.Add(time.Hour)}, ErrLocked},
		{"a lock that has run out", AccountState{Exists: true, LockedUntil: now.Add(-time.Second)}, nil},
		{"signed out after the token was issued", AccountState{Exists: true, SessionsValidAfter: issued.Add(time.Second)}, ErrSessionEnded},
		{"signed out before the token was issued", AccountState{Exists: true, SessionsValidAfter: issued.Add(-time.Second)}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.state.Admits(issued, now); !errors.Is(got, tc.want) {
				t.Errorf("Admits = %v, want %v", got, tc.want)
			}
		})
	}
}

// The comparison is in whole seconds because iat is, and the revocation's own
// second is refused whole: 048 stamps the start of the NEXT second, so a token
// minted at any point in the second of the sign-out predates the stamp. A
// session that is refreshed on a timer must not be able to straddle it.
func TestSessionEndedRefusesTheWholeSecondOfTheRevocation(t *testing.T) {
	// Revoked somewhere inside second ...000; the row holds ...001.
	stamp := time.Unix(1_800_000_001, 0)
	s := StateOf(&model.User{ID: "u", SessionsValidAfter: &stamp})

	if !s.SessionEnded(time.Unix(1_800_000_000, 0)) {
		t.Error("a token minted in the second of the revocation was admitted; a token refreshed just before the sign-out outlives it")
	}
	if s.SessionEnded(time.Unix(1_800_000_001, 0)) {
		t.Error("a token minted in the second after the revocation was refused; a login after signing out would be dead on arrival")
	}
	if !s.SessionEnded(time.Time{}) {
		t.Error("a token with no iat was admitted against a revoked account")
	}
	if (AccountState{Exists: true}).SessionEnded(time.Time{}) {
		t.Error("an account that never revoked anything refused a token")
	}
}

// EndSessions does not answer until the clock has passed the stamp, so the
// login that follows it is issued a token the stamp admits. It gives up when
// the request does, and never waits longer than maxSettle.
func TestEndSessionsWaitsOutTheRevocationSecond(t *testing.T) {
	ctx := context.Background()

	stamp := time.Now().Add(300 * time.Millisecond)
	if err := EndSessions(ctx, &stubUsers{validAfter: stamp}, nil, "u-1"); err != nil {
		t.Fatalf("EndSessions: %v", err)
	}
	if now := time.Now(); now.Before(stamp) {
		t.Errorf("EndSessions returned %v before the stamp; a token issued now would be refused for its whole life", stamp.Sub(now))
	}

	start := time.Now()
	if err := EndSessions(ctx, &stubUsers{validAfter: time.Now().Add(-time.Hour)}, nil, "u-1"); err != nil {
		t.Fatalf("EndSessions: %v", err)
	}
	if err := EndSessions(ctx, &stubUsers{}, nil, "u-1"); err != nil { // no such account
		t.Fatalf("EndSessions: %v", err)
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Errorf("EndSessions waited %v with nothing to wait for", d)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	start = time.Now()
	if err := EndSessions(canceled, &stubUsers{validAfter: time.Now().Add(time.Minute)}, nil, "u-1"); err != nil {
		t.Fatalf("EndSessions: %v", err)
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Errorf("EndSessions kept a canceled request waiting %v", d)
	}

	// A database clock far ahead of this one costs the bound, not the gap.
	start = time.Now()
	if err := EndSessions(ctx, &stubUsers{validAfter: time.Now().Add(time.Hour)}, nil, "u-1"); err != nil {
		t.Fatalf("EndSessions: %v", err)
	}
	if d := time.Since(start); d < maxSettle || d > maxSettle+500*time.Millisecond {
		t.Errorf("EndSessions waited %v against a stamp an hour ahead, want %v", d, maxSettle)
	}
}

func TestAccountStateSurvivesTheCacheEncoding(t *testing.T) {
	states := []AccountState{
		{},
		{Exists: true},
		{Exists: true, Deleted: true},
		{Exists: true, Banned: true, Disabled: true},
		{Exists: true, LockedUntil: time.Unix(1_800_000_100, 0), SessionsValidAfter: time.Unix(1_800_000_000, 0)},
	}
	for _, s := range states {
		got, ok := decodeAccountState(s.encode())
		if !ok || got != s {
			t.Errorf("decode(encode(%+v)) = %+v, %v", s, got, ok)
		}
	}
	// A cached lock must never end before the stored one.
	locked := AccountState{Exists: true, LockedUntil: time.Unix(1_800_000_100, 1), SessionsValidAfter: time.Unix(1_800_000_000, 1)}
	got, _ := decodeAccountState(locked.encode())
	if got.LockedUntil.Before(locked.LockedUntil) {
		t.Errorf("cached lock ends at %v, before the stored %v", got.LockedUntil, locked.LockedUntil)
	}
	if got.SessionsValidAfter.Before(locked.SessionsValidAfter) {
		t.Errorf("cached revocation is %v, earlier than the stored %v", got.SessionsValidAfter, locked.SessionsValidAfter)
	}
	for _, junk := range []string{"", "1", "2|1000|0|0", "1|10x0|0|0", "1|1000|-1|0", "1|1000|0|abc", "1|1000|0", "1|100|0|0"} {
		if _, ok := decodeAccountState(junk); ok {
			t.Errorf("decodeAccountState(%q) was accepted; an entry it does not understand must be a miss", junk)
		}
	}
}

func TestCachedAccountReadsTheRowOncePerEntry(t *testing.T) {
	c := newCache(t)
	users := &stubUsers{user: &model.User{ID: "u-1", Banned: true}}
	lookup := CachedAccount(c, FreshAccount(users))

	for i := 0; i < 3; i++ {
		s, err := lookup(context.Background(), "u-1")
		if err != nil || !s.Banned || !s.Exists {
			t.Fatalf("lookup %d = %+v, %v", i, s, err)
		}
	}
	if users.reads != 1 {
		t.Errorf("three lookups read the row %d times, want 1", users.reads)
	}

	// A subject that is not an account is cached too.
	none := &stubUsers{}
	lookup = CachedAccount(c, FreshAccount(none))
	for i := 0; i < 2; i++ {
		if s, err := lookup(context.Background(), "client-1"); err != nil || s.Exists {
			t.Fatalf("lookup = %+v, %v", s, err)
		}
	}
	if none.reads != 1 {
		t.Errorf("an unknown subject was read %d times, want 1", none.reads)
	}
}

// The failure modes all land on the row: a cache that is down costs a read and
// changes no answer, an entry that does not decode is a miss, and a database
// error is an error rather than a verdict.
func TestCachedAccountFailsTowardsTheRow(t *testing.T) {
	ctx := context.Background()

	users := &stubUsers{user: &model.User{ID: "u-1", Banned: true}}
	lookup := CachedAccount(brokenCache{}, FreshAccount(users))
	for i := 0; i < 2; i++ {
		if s, err := lookup(ctx, "u-1"); err != nil || !s.Banned {
			t.Fatalf("with the cache down, lookup = %+v, %v; want the row's answer", s, err)
		}
	}
	if users.reads != 2 {
		t.Errorf("with the cache down the row was read %d times, want 2", users.reads)
	}

	c := newCache(t)
	_ = c.Set(ctx, accountKeyPrefix+"u-1", "garbage", time.Minute)
	if s, err := CachedAccount(c, FreshAccount(users))(ctx, "u-1"); err != nil || !s.Banned {
		t.Errorf("an undecodable entry decided the request: %+v, %v", s, err)
	}

	failing := &stubUsers{err: errors.New("db down")}
	if _, err := CachedAccount(newCache(t), FreshAccount(failing))(ctx, "u-2"); err == nil {
		t.Error("a database error was reported as a state; the caller would act on a guess")
	}
	if _, err := CachedAccount(nil, FreshAccount(failing))(ctx, "u-2"); err == nil {
		t.Error("with no cache, a database error was swallowed")
	}
}

func TestEndSessionsStampsTheRowAndClearsTheCache(t *testing.T) {
	ctx := context.Background()
	c := newCache(t)
	_ = c.Set(ctx, accountKeyPrefix+"u-1", AccountState{Exists: true}.encode(), time.Minute)
	_ = c.Set(ctx, confirmKeyPrefix+"u-1", "jti", time.Minute)
	_ = c.Set(ctx, confirmKeyPrefix+"u-2", "jti", time.Minute)

	users := &stubUsers{}
	if err := EndSessions(ctx, users, c, "u-1"); err != nil {
		t.Fatalf("EndSessions: %v", err)
	}
	if len(users.invalidated) != 1 || users.invalidated[0] != "u-1" {
		t.Errorf("InvalidateSessions calls = %v, want [u-1]", users.invalidated)
	}
	for _, key := range []string{accountKeyPrefix + "u-1", confirmKeyPrefix + "u-1"} {
		if ok, _ := c.Exists(ctx, key); ok {
			t.Errorf("%s survived EndSessions", key)
		}
	}
	if ok, _ := c.Exists(ctx, confirmKeyPrefix+"u-2"); !ok {
		t.Error("another account's step-up window was closed")
	}

	// A stamp that failed is reported, and a nil or failing cache is not.
	if err := EndSessions(ctx, &stubUsers{invalidErr: errors.New("db down")}, c, "u-1"); err == nil {
		t.Error("EndSessions reported success without writing the revocation")
	}
	if err := EndSessions(ctx, &stubUsers{}, nil, "u-1"); err != nil {
		t.Errorf("EndSessions with no cache: %v", err)
	}
	if err := EndSessions(ctx, &stubUsers{}, brokenCache{}, "u-1"); err != nil {
		t.Errorf("EndSessions with the cache down: %v", err)
	}
}

type stubClients struct {
	client *model.Client
	err    error
	reads  int
}

func (s *stubClients) GetByID(_ context.Context, _ string) (*model.Client, error) {
	s.reads++
	return s.client, s.err
}

func TestClientLookups(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		client *model.Client
		want   bool
	}{
		{"active", &model.Client{ID: "c", Active: true}, true},
		{"revoked", &model.Client{ID: "c", Active: false}, false},
		{"deleted", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clients := &stubClients{client: tc.client}
			lookup := CachedClient(newCache(t), FreshClient(clients))
			for i := 0; i < 3; i++ {
				got, err := lookup(ctx, "c")
				if err != nil || got != tc.want {
					t.Fatalf("lookup = %v, %v; want %v", got, err, tc.want)
				}
			}
			if clients.reads != 1 {
				t.Errorf("three lookups read the row %d times, want 1", clients.reads)
			}
		})
	}

	down := &stubClients{client: &model.Client{ID: "c", Active: true}}
	if got, err := CachedClient(brokenCache{}, FreshClient(down))(ctx, "c"); err != nil || !got {
		t.Errorf("with the cache down, lookup = %v, %v; want the row's answer", got, err)
	}
	if _, err := CachedClient(newCache(t), FreshClient(&stubClients{err: errors.New("db down")}))(ctx, "c"); err == nil {
		t.Error("a database error was reported as a verdict")
	}

	// With no cache every lookup reads the row.
	uncached := &stubClients{client: &model.Client{ID: "c", Active: true}}
	lookup := CachedClient(nil, FreshClient(uncached))
	for i := 0; i < 2; i++ {
		if got, err := lookup(ctx, "c"); err != nil || !got {
			t.Fatalf("uncached lookup = %v, %v; want the row's answer", got, err)
		}
	}
	if uncached.reads != 2 {
		t.Errorf("two uncached lookups read the row %d times, want 2", uncached.reads)
	}
}
