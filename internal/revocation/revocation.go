// Package revocation answers the one question a signed token cannot answer about
// itself: whether the account or client it names is still allowed to use it.
//
// middleware.Auth validates signature, issuer, audience and type and never
// reads the database. That is deliberate, and docs/security.md AR-5 accepts
// what follows from it for ROLES: a claim may be one token lifetime out of
// date. What followed from it for everything else was never accepted and was
// not small. Logout, sign-out-everywhere, a password change, a password reset,
// an operator's ban or lock and a client's revocation all ended the refresh
// rows the database holds and left the access token, the 2fa_challenge token
// and the step-up window working for as long as their signatures did.
//
// The record is the row: auth.users carries deleted, banned, disabled,
// locked_until and sessions_valid_after (migration 046), and auth.clients
// carries active. This package reads them on behalf of the middleware, puts a
// short-lived cache entry in front of the read so that the cost is one cache
// GET per request rather than one query, and removes that entry when the web
// server itself changes the answer.
package revocation

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/42-v/vault42/internal/cache"
	"github.com/42-v/vault42/internal/model"
)

// CacheTTL is how long a cached answer may be served, and therefore the longest
// a revocation made where this process cannot see it takes to reach a route
// that reads through the cache.
//
// The web server's own actions do not wait for it: EndSessions and Forget
// delete the entry, so a logout or a password change is seen by every replica
// sharing the cache on the next request. The admin gateway is the case the TTL
// is for. It imports no cache, so a ban, a lock or a client revocation made
// there is seen when the entry expires. Ten seconds is the trade: against a
// 900-second token it removes 99% of the window that was open, and it keeps an
// account's row to at most one read per ten seconds however hard its tokens are
// used. Routes that should not wait even that long are wired with the uncached
// lookup instead; see internal/server.
//
// The in-memory cache backend is per-process, so with it a deletion reaches
// only the replica that made it and the others follow within the TTL.
const CacheTTL = 10 * time.Second

const (
	accountKeyPrefix = "acctstate:"
	clientKeyPrefix  = "clientactive:"
	// confirmKeyPrefix is the step-up window POST /auth/confirm opens
	// (internal/handler/auth.go) and middleware.Confirmed reads.
	confirmKeyPrefix = "confirm:"
)

// The reasons Admits refuses a token. The middleware answers all of them the
// same way; they are distinct so that a test, or a log line, can say which.
var (
	ErrUnknownSubject = errors.New("revocation: subject is not an account")
	ErrErased         = errors.New("revocation: account erased")
	ErrBanned         = errors.New("revocation: account banned")
	ErrDisabled       = errors.New("revocation: account disabled")
	ErrLocked         = errors.New("revocation: account locked")
	ErrSessionEnded   = errors.New("revocation: token issued before the account's sessions were ended")
)

// AccountState is what the access path needs to know about a token's subject.
// The zero value is "no such account".
type AccountState struct {
	Exists   bool
	Deleted  bool
	Banned   bool
	Disabled bool
	// LockedUntil is the end of an operator's lock, zero when there is none.
	// The web server's own failed-login lockout lives in the cache and never
	// writes this column (migration 029), so a wrong password typed by a
	// stranger cannot end anybody's session through it.
	LockedUntil time.Time
	// SessionsValidAfter is the instant before which no token is honoured,
	// zero when nothing has been revoked. See SessionEnded.
	SessionsValidAfter time.Time
}

// StateOf reduces a user row to its AccountState. A nil row is no account.
func StateOf(u *model.User) AccountState {
	if u == nil {
		return AccountState{}
	}
	s := AccountState{Exists: true, Deleted: u.Deleted, Banned: u.Banned, Disabled: u.Disabled}
	if u.LockedUntil != nil {
		s.LockedUntil = *u.LockedUntil
	}
	if u.SessionsValidAfter != nil {
		s.SessionsValidAfter = *u.SessionsValidAfter
	}
	return s
}

// SessionEnded reports whether a token issued at issuedAt predates the
// account's revocation instant.
//
// A JWT's iat is a whole number of seconds, so the comparison cannot be finer
// than that, and the second in which a revocation lands goes to one side whole.
// It goes to the refused side. Anything holding a session can mint a fresh
// access token whenever it likes, so "the tokens of that second survive" is not
// a rounding error, it is a token that outlives the sign-out for whoever
// refreshes on a timer. Migration 046 therefore stamps the START OF THE NEXT
// second, and a token is refused when its iat is earlier: every token minted in
// the revocation's own second, before it or after it.
//
// "After it" is the price, and EndSessions is where it is paid.
//
// A token with no iat predates everything. Every token this server signs
// carries one, so that case is a token something else made.
func (s AccountState) SessionEnded(issuedAt time.Time) bool {
	if s.SessionsValidAfter.IsZero() {
		return false
	}
	return issuedAt.IsZero() || issuedAt.Before(s.SessionsValidAfter)
}

// Admits decides whether a token issued at issuedAt may still act for the
// account, and returns the reason when it may not.
func (s AccountState) Admits(issuedAt, now time.Time) error {
	switch {
	case !s.Exists:
		return ErrUnknownSubject
	case s.Deleted:
		return ErrErased
	case s.Banned:
		return ErrBanned
	case s.Disabled:
		return ErrDisabled
	case now.Before(s.LockedUntil):
		return ErrLocked
	case s.SessionEnded(issuedAt):
		return ErrSessionEnded
	}
	return nil
}

// encode renders a state as a cache value: a version, a flag per boolean, and
// the two instants in Unix seconds, both rounded up so that a cached lock never
// ends earlier than the stored one and a cached revocation never admits a token
// the stored one refuses. (046 stores whole seconds, so for the revocation the
// rounding changes nothing unless a row was written some other way.)
func (s AccountState) encode() string {
	flag := func(b bool) byte {
		if b {
			return '1'
		}
		return '0'
	}
	var locked, valid int64
	if !s.LockedUntil.IsZero() {
		locked = s.LockedUntil.Add(time.Second - time.Nanosecond).Unix()
	}
	if !s.SessionsValidAfter.IsZero() {
		valid = s.SessionsValidAfter.Add(time.Second - time.Nanosecond).Unix()
	}
	flags := []byte{flag(s.Exists), flag(s.Deleted), flag(s.Banned), flag(s.Disabled)}
	return "1|" + string(flags) + "|" + strconv.FormatInt(locked, 10) + "|" + strconv.FormatInt(valid, 10)
}

// decodeAccountState is the inverse of encode. Anything it does not recognise
// is reported as such and treated by the caller as a miss, so an entry written
// by another version, or damaged, costs a read rather than deciding a request.
func decodeAccountState(v string) (AccountState, bool) {
	parts := strings.Split(v, "|")
	if len(parts) != 4 || parts[0] != "1" || len(parts[1]) != 4 {
		return AccountState{}, false
	}
	for _, c := range parts[1] {
		if c != '0' && c != '1' {
			return AccountState{}, false
		}
	}
	locked, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || locked < 0 {
		return AccountState{}, false
	}
	valid, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || valid < 0 {
		return AccountState{}, false
	}
	s := AccountState{
		Exists:   parts[1][0] == '1',
		Deleted:  parts[1][1] == '1',
		Banned:   parts[1][2] == '1',
		Disabled: parts[1][3] == '1',
	}
	if locked != 0 {
		s.LockedUntil = time.Unix(locked, 0)
	}
	if valid != 0 {
		s.SessionsValidAfter = time.Unix(valid, 0)
	}
	return s, true
}

// AccountLookup resolves a subject to its AccountState. An error means the
// state could not be determined, which is not the same as a state that refuses:
// callers fail closed on it.
type AccountLookup func(ctx context.Context, userID string) (AccountState, error)

// UserReader is the one method of repository.UserRepository a lookup needs.
type UserReader interface {
	GetByID(ctx context.Context, id string) (*model.User, error)
}

// FreshAccount reads the row on every call. Use it directly on a route where a
// revocation made by the admin gateway must not wait for CacheTTL, and whose
// request volume is bounded by something else: the second-factor verify routes,
// the step-up routes, the account-destroying ones.
func FreshAccount(users UserReader) AccountLookup {
	return func(ctx context.Context, userID string) (AccountState, error) {
		u, err := users.GetByID(ctx, userID)
		if err != nil {
			return AccountState{}, err
		}
		return StateOf(u), nil
	}
}

// CachedAccount puts the cache in front of fresh.
//
// Its failure modes all land on the row. A miss, an entry that does not
// decode, and a cache that errors are the same event here: read the database
// and answer from that. A cache outage therefore costs a query per request and
// changes no decision, which is the right way round for a control whose whole
// job is to refuse; and an error from the database is returned as an error, so
// the caller refuses rather than guesses.
//
// A subject that is not an account is cached like any other answer. The key is
// the subject of a token this server signed, so the entries are bounded by the
// tokens outstanding, and a client-credentials token replayed at the user
// routes costs one read per TTL rather than one per request.
func CachedAccount(c cache.Cache, fresh AccountLookup) AccountLookup {
	if c == nil {
		return fresh
	}
	return func(ctx context.Context, userID string) (AccountState, error) {
		key := accountKeyPrefix + userID
		if v, err := c.Get(ctx, key); err == nil {
			if s, ok := decodeAccountState(v); ok {
				return s, nil
			}
		}
		s, err := fresh(ctx, userID)
		if err != nil {
			return AccountState{}, err
		}
		c.Set(ctx, key, s.encode(), CacheTTL) // #nosec G104 -- best-effort; a failed write only means the next request reads the row again
		return s, nil
	}
}

// Forget drops what the cache holds about an account's standing: the cached
// AccountState, and the step-up window.
//
// The step-up window goes with it because it is the same statement. A window
// opened by POST /auth/confirm is bound to the access token that opened it, and
// every caller of this function has just ended that token; leaving the key
// behind is how a copied token kept passing the step-up gate after its owner
// had signed out everywhere.
//
// Best-effort, like every other cache invalidation in this tree: the row was
// written first and is what decides, and an entry that could not be deleted
// expires within CacheTTL.
func Forget(ctx context.Context, c cache.Cache, userID string) {
	if c == nil {
		return
	}
	c.Delete(ctx, accountKeyPrefix+userID) // #nosec G104 -- best-effort invalidation; the entry expires within CacheTTL
	c.Delete(ctx, confirmKeyPrefix+userID) // #nosec G104 -- best-effort invalidation; the token the window is bound to is already refused
}

// SessionInvalidator is the one method of repository.UserRepository EndSessions
// needs.
type SessionInvalidator interface {
	InvalidateSessions(ctx context.Context, id string) (time.Time, error)
}

// maxSettle bounds how long EndSessions waits for the clock to pass the stamp.
// The stamp is the start of the database's next second, so the wait is under a
// second when the two clocks agree; the bound is for when they do not, so that
// a database clock running ahead costs a logout two seconds rather than hanging
// it.
const maxSettle = 2 * time.Second

// EndSessions makes every access and 2fa_challenge token already issued to the
// account stop working, and closes its step-up window.
//
// It is the half of "sign this account out" that revoking refresh tokens never
// did, and belongs beside every RevokeAllForUser that means it. The stamp is
// written to the row first and its error is returned: a caller that reports
// success must have ended the sessions. The cache is told afterwards, so an
// entry written before the stamp is gone. A request that read the row an
// instant before the stamp and caches its answer an instant after is the race
// that remains, and CacheTTL is its bound.
//
// It then waits until this process's clock has reached the stamp, which is the
// start of the next second (see SessionEnded), so at most about a second. The
// wait is what makes the strict comparison livable: a token is refused when its
// iat is earlier than the stamp, so a login made in the remainder of the
// revocation's second would be issued a token that is refused for its whole
// life. Nobody can act on a logout or a password change before the request
// that performs it has answered, so holding the answer until the second has
// turned means the token that follows is always on the right side of it. The
// admin gateway's lock, ban and forced reset do not come through here and do
// not wait: none of them is followed by a login.
//
// A cancelled request stops waiting. The revocation has been written by then.
func EndSessions(ctx context.Context, users SessionInvalidator, c cache.Cache, userID string) error {
	validAfter, err := users.InvalidateSessions(ctx, userID)
	if err != nil {
		return err
	}
	Forget(ctx, c, userID)
	if wait := min(time.Until(validAfter), maxSettle); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	return nil
}

// ClientLookup reports whether a client id names a client that exists and is
// active. An error means it could not be determined; callers fail closed.
type ClientLookup func(ctx context.Context, clientID string) (bool, error)

// ClientReader is the one method of repository.ClientRepository a lookup needs.
type ClientReader interface {
	GetByID(ctx context.Context, id string) (*model.Client, error)
}

// FreshClient reads the client row on every call.
func FreshClient(clients ClientReader) ClientLookup {
	return func(ctx context.Context, clientID string) (bool, error) {
		cl, err := clients.GetByID(ctx, clientID)
		if err != nil {
			return false, err
		}
		return cl != nil && cl.Active, nil
	}
}

// CachedClient puts the cache in front of fresh, with CachedAccount's failure
// modes: anything but a clean hit reads the row.
//
// Nothing deletes these entries. A client is revoked or deleted by the admin
// gateway or the CLI, neither of which shares this process's cache, so CacheTTL
// is the whole of the delay, in both directions.
func CachedClient(c cache.Cache, fresh ClientLookup) ClientLookup {
	if c == nil {
		return fresh
	}
	return func(ctx context.Context, clientID string) (bool, error) {
		key := clientKeyPrefix + clientID
		if v, err := c.Get(ctx, key); err == nil && (v == "1" || v == "0") {
			return v == "1", nil
		}
		active, err := fresh(ctx, clientID)
		if err != nil {
			return false, err
		}
		v := "0"
		if active {
			v = "1"
		}
		c.Set(ctx, key, v, CacheTTL) // #nosec G104 -- best-effort; a failed write only means the next request reads the row again
		return active, nil
	}
}
