package cache

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// BoundPrefixes are the cache key families whose value is an authority, not a
// hint (M-24). Whoever can write Redis could otherwise
//
//   - plant reset:<sha256(T)> = <victim id> and reset the victim's password with
//     a token T of their own choosing (both writers: the reset request and the
//     import claim);
//   - plant verify:<sha256(T)> = <id>|<digest> and verify any address;
//   - plant confirm:<sub> = <their own jti> and pass the step-up gate;
//   - plant oauth_link:<sha256(T)> = a pending link naming the victim's account,
//     their own provider identity and a browser cookie of their choosing, and
//     attach that identity to the account by opening the confirm URL with T;
//   - plant acctstate:<sub> = an account state with no ban, lock, disable or
//     revocation, and keep a banned user's live access token working on every
//     route that reads the cached state, until the token expires (V42C-21);
//   - plant clientactive:<client> = "1" and keep a revoked client's token
//     minting or unwrapping until it expires (V42C-21).
//
// The keys are plain SHA-256 of a bearer token, or a user id, so the key names
// were never a secret. The value is now sealed instead: an HMAC under the
// server's HMAC secret over the key and the value, checked on every read. A
// planted entry, or a genuine value copied under another key, reads as absent.
//
// The reverse pointers beside them (pwreset_user:, verify_user:) are left as
// they are: they only name an entry to delete or refuse, so a planted one can
// deny a link (as deleting any key can) but grant nothing.
//
// Entries written by a version without this wrapper read as absent too, so a
// reset or verification link, or a step-up window, opened just before a rolling
// upgrade has to be requested again. All four are short-lived (one hour, one
// day, five minutes, fifteen minutes). An unsealed acctstate: or clientactive:
// entry left by an older version is a miss, and the reader goes to the row, as
// it does for any entry it cannot decode.
var BoundPrefixes = []string{"reset:", "verify:", "confirm:", "oauth_link:", "acctstate:", "clientactive:"}

// boundTag separates the value from its MAC. The MAC is read from the last
// occurrence, so a value that contains it (a provider's subject inside an
// oauth_link: record could) still opens: what follows the last tag is always
// the hex MAC seal appended.
const boundTag = "#cb1:"

// boundCache seals values under BoundPrefixes and refuses unsealed ones.
type boundCache struct {
	Cache
	secret []byte
}

// NewBound wraps inner so that every value under BoundPrefixes is bound to its
// key with an HMAC under secret. Every other key passes through untouched.
func NewBound(inner Cache, secret []byte) Cache {
	return &boundCache{Cache: inner, secret: append([]byte(nil), secret...)}
}

func isBound(key string) bool {
	for _, p := range BoundPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

func (b *boundCache) mac(key, value string) string {
	m := hmac.New(sha256.New, b.secret)
	m.Write([]byte("vault42 cache binding v1\x00"))
	m.Write([]byte(key))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))
}

func (b *boundCache) seal(key, value string) string {
	if !isBound(key) {
		return value
	}
	return value + boundTag + b.mac(key, value)
}

// open returns the value a sealed entry carries, or ErrNotFound for anything
// this process did not seal under this key.
func (b *boundCache) open(key, stored string, err error) (string, error) {
	if err != nil || !isBound(key) {
		return stored, err
	}
	i := strings.LastIndex(stored, boundTag)
	if i < 0 {
		return "", ErrNotFound
	}
	value, got := stored[:i], stored[i+len(boundTag):]
	if !hmac.Equal([]byte(got), []byte(b.mac(key, value))) {
		return "", ErrNotFound
	}
	return value, nil
}

func (b *boundCache) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	return b.Cache.Set(ctx, key, b.seal(key, value), ttl)
}

func (b *boundCache) SetIfNotExists(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	return b.Cache.SetIfNotExists(ctx, key, b.seal(key, value), ttl)
}

func (b *boundCache) Get(ctx context.Context, key string) (string, error) {
	v, err := b.Cache.Get(ctx, key)
	return b.open(key, v, err)
}

func (b *boundCache) GetAndDelete(ctx context.Context, key string) (string, error) {
	v, err := b.Cache.GetAndDelete(ctx, key)
	return b.open(key, v, err)
}
