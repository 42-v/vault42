package integration_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/keystore"
)

// masterKey returns a fresh 32-byte AES-256 master key. Each KeyStore gets its
// own copy: Stop() zeroes the slice in place, so a shared array would silently
// break every other store in the test.
func masterKey(fill byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = fill
	}
	return k
}

// newKeyStore builds a KeyStore over the integration Postgres pool.
func newKeyStore(t *testing.T, pool *pgxpool.Pool, retention time.Duration, fill byte) *keystore.KeyStore {
	t.Helper()
	ks, err := keystore.New(pool, masterKey(fill), retention)
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	return ks
}

// TestKeyStoreLifecycle walks a signing key through the whole DB-backed
// lifecycle: bootstrap, rotate, revoke, list, and expiry cleanup.
func TestKeyStoreLifecycle(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	t.Run("EnsureKey generates when the table is empty", func(t *testing.T) {
		ks := newKeyStore(t, pool, time.Hour, 0x01)
		defer ks.Stop()

		if err := ks.EnsureKey(ctx, nil); err != nil {
			t.Fatalf("EnsureKey: %v", err)
		}
		key, kid := ks.ActiveKey()
		if key == nil || kid == "" {
			t.Fatalf("EnsureKey left no active key (key=%v kid=%q)", key, kid)
		}
		if got := ks.AllPublicKeys(); len(got) != 1 || got[kid] == nil {
			t.Fatalf("AllPublicKeys = %v, want exactly the active kid %q", got, kid)
		}

		// EnsureKey is idempotent: a second call must not rotate.
		if err := ks.EnsureKey(ctx, nil); err != nil {
			t.Fatalf("EnsureKey (second call): %v", err)
		}
		if _, kid2 := ks.ActiveKey(); kid2 != kid {
			t.Errorf("EnsureKey rotated an existing key: kid %q -> %q", kid, kid2)
		}
	})

	t.Run("Rotate retires the old key but keeps it in JWKS", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x02)
		defer ks.Stop()

		oldKID, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate (initial): %v", err)
		}
		newKID, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		if oldKID == newKID {
			t.Fatalf("Rotate reused kid %q", newKID)
		}

		if _, kid := ks.ActiveKey(); kid != newKID {
			t.Errorf("ActiveKey = %q, want the freshly rotated %q", kid, newKID)
		}
		// The retired key must stay published so tokens it signed still verify
		// until the retention period lapses.
		pubs := ks.AllPublicKeys()
		if pubs[oldKID] == nil {
			t.Error("retired key dropped from JWKS before its retention period elapsed")
		}
		if pubs[newKID] == nil {
			t.Error("active key missing from JWKS")
		}

		keys, err := ks.ListKeys(ctx)
		if err != nil {
			t.Fatalf("ListKeys: %v", err)
		}
		status := map[string]string{}
		for _, k := range keys {
			status[k.KID] = k.Status
		}
		if status[newKID] != "active" || status[oldKID] != "retired" {
			t.Errorf("ListKeys status = %v, want %q active and %q retired", status, newKID, oldKID)
		}
	})

	t.Run("Revoke removes the key from JWKS", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x03)
		defer ks.Stop()

		doomed, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		if _, err := ks.Rotate(ctx); err != nil {
			t.Fatalf("Rotate (replacement): %v", err)
		}
		if err := ks.Revoke(ctx, doomed); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if pubs := ks.AllPublicKeys(); pubs[doomed] != nil {
			t.Error("revoked key still served from JWKS")
		}
	})

	t.Run("Revoke reports unknown and already-revoked kids", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x04)
		defer ks.Stop()

		if err := ks.Revoke(ctx, "kid-that-does-not-exist"); err == nil {
			t.Error("Revoke(unknown kid) = nil, want error")
		}

		kid, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		if err := ks.Revoke(ctx, kid); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if err := ks.Revoke(ctx, kid); err == nil {
			t.Error("Revoke(already revoked) = nil, want error")
		}
	})

	t.Run("CleanupExpired deletes only lapsed retired keys", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		// A negative retention period back-dates expires_at, so the key the next
		// Import retires is already past its expiry.
		ks := newKeyStore(t, pool, -time.Minute, 0x05)
		defer ks.Stop()

		if _, err := ks.Rotate(ctx); err != nil {
			t.Fatalf("Rotate (initial): %v", err)
		}
		activeKID, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}

		n, err := ks.CleanupExpired(ctx)
		if err != nil {
			t.Fatalf("CleanupExpired: %v", err)
		}
		if n != 1 {
			t.Errorf("CleanupExpired deleted %d keys, want 1", n)
		}

		keys, err := ks.ListKeys(ctx)
		if err != nil {
			t.Fatalf("ListKeys: %v", err)
		}
		if len(keys) != 1 || keys[0].KID != activeKID {
			t.Errorf("after cleanup ListKeys = %v, want only the active kid %q", keys, activeKID)
		}
	})
}

// TestKeyStoreImport covers Import's explicit-key path and the OnKeyChange
// notification that multi-pod refresh relies on.
func TestKeyStoreImport(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	t.Run("EnsureKey imports the supplied key", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x11)
		defer ks.Stop()

		key, err := vaultcrypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
		want := vaultcrypto.KIDFromPublicKey(&key.PublicKey)

		if err := ks.EnsureKey(ctx, key); err != nil {
			t.Fatalf("EnsureKey: %v", err)
		}
		got, kid := ks.ActiveKey()
		if kid != want {
			t.Errorf("active kid = %q, want %q", kid, want)
		}
		if got == nil || got.N.Cmp(key.N) != 0 {
			t.Error("active key is not the imported key (round-trip through AES-256-GCM failed)")
		}
	})

	t.Run("Import is idempotent for the same key", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x12)
		defer ks.Stop()

		key, err := vaultcrypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
		first, err := ks.Import(ctx, key)
		if err != nil {
			t.Fatalf("Import: %v", err)
		}
		second, err := ks.Import(ctx, key)
		if err != nil {
			t.Fatalf("Import (repeat): %v", err)
		}
		if first != second {
			t.Fatalf("kid changed across re-import: %q -> %q", first, second)
		}
		keys, err := ks.ListKeys(ctx)
		if err != nil {
			t.Fatalf("ListKeys: %v", err)
		}
		if len(keys) != 1 {
			t.Errorf("re-importing the same key produced %d rows, want 1", len(keys))
		}
		if _, kid := ks.ActiveKey(); kid != first {
			t.Errorf("re-imported key is not active: %q", kid)
		}
	})

	t.Run("OnKeyChange fires when the active kid changes", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x13)
		defer ks.Stop()

		type change struct {
			kid  string
			pubs int
		}
		var seen []change
		ks.SetOnKeyChange(func(_ *rsa.PrivateKey, kid string, all map[string]*rsa.PublicKey) {
			seen = append(seen, change{kid: kid, pubs: len(all)})
		})

		kid1, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		// A Refresh that finds the same active kid must NOT re-notify.
		if err := ks.Refresh(ctx); err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		kid2, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}

		if len(seen) != 2 {
			t.Fatalf("OnKeyChange fired %d times (%v), want 2 — once per active-kid change", len(seen), seen)
		}
		if seen[0].kid != kid1 || seen[1].kid != kid2 {
			t.Errorf("OnKeyChange kids = %v, want [%q %q]", seen, kid1, kid2)
		}
		if seen[1].pubs != 2 {
			t.Errorf("second OnKeyChange saw %d public keys, want 2 (active + retired)", seen[1].pubs)
		}
	})
}

// TestKeyStoreRevocationIsTerminal pins what revocation means. A key is revoked
// because its private material leaked, so it must never be signing again, and
// the deployment must never keep signing with it after the fact.
func TestKeyStoreRevocationIsTerminal(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	// The kid is a hash of the modulus, so re-importing the same PEM always
	// lands on the existing row. With SIGNING_KEY_FILE still mounted (the state
	// the chart leaves behind after a file-to-DB migration), the restart that
	// follows a revocation would otherwise upsert the leaked key back to active.
	t.Run("re-import cannot resurrect a revoked key", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x31)
		defer ks.Stop()

		key, err := vaultcrypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
		kid, err := ks.Import(ctx, key)
		if err != nil {
			t.Fatalf("Import: %v", err)
		}
		if err := ks.Revoke(ctx, kid); err != nil {
			t.Fatalf("Revoke: %v", err)
		}

		if _, err := ks.Import(ctx, key); !errors.Is(err, keystore.ErrRevokedKey) {
			t.Fatalf("Import(revoked key) err = %v, want ErrRevokedKey", err)
		}
		// The restart itself: SIGNING_KEY_FILE is still mounted, so EnsureKey
		// finds no active key and reaches for the revoked PEM. It must refuse
		// loudly, naming the kid, rather than boot on a leaked key.
		err = ks.EnsureKey(ctx, key)
		if !errors.Is(err, keystore.ErrRevokedKey) {
			t.Fatalf("EnsureKey(revoked key) err = %v, want ErrRevokedKey", err)
		}
		if !strings.Contains(err.Error(), kid) {
			t.Errorf("EnsureKey error %q does not name the offending kid %q", err, kid)
		}

		keys, err := ks.ListKeys(ctx)
		if err != nil {
			t.Fatalf("ListKeys: %v", err)
		}
		if len(keys) != 1 || keys[0].Status != "revoked" {
			t.Fatalf("after refused imports ListKeys = %v, want one revoked row", keys)
		}
		if pubs := ks.AllPublicKeys(); pubs[kid] != nil {
			t.Error("revoked key returned to JWKS")
		}
	})

	// A rotation away from a revoked kid is the sanctioned recovery, and it must
	// still work: only the revoked row is frozen, not the table.
	t.Run("rotation after revocation still works", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x32)
		defer ks.Stop()

		leaked, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		if err := ks.Revoke(ctx, leaked); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		fresh, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate (recovery): %v", err)
		}
		if key, kid := ks.ActiveKey(); key == nil || kid != fresh {
			t.Fatalf("ActiveKey = (%v, %q), want the fresh kid %q", key, kid, fresh)
		}
	})

	// Revoking the only active key leaves nothing to sign with. AuthDynamic has
	// already dropped that kid from verification, so a signer left holding it
	// mints tokens that fail on arrival. The loss must reach the subscriber.
	t.Run("revoking the sole active key propagates a nil signing key", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x33)
		defer ks.Stop()

		type change struct {
			kid    string
			hasKey bool
		}
		var seen []change
		ks.SetOnKeyChange(func(k *rsa.PrivateKey, kid string, _ map[string]*rsa.PublicKey) {
			seen = append(seen, change{kid: kid, hasKey: k != nil})
		})

		kid, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		if err := ks.Revoke(ctx, kid); err != nil {
			t.Fatalf("Revoke: %v", err)
		}

		if len(seen) != 2 {
			t.Fatalf("OnKeyChange fired %d times (%v), want 2 — the revocation never reached the signer", len(seen), seen)
		}
		if seen[1].hasKey || seen[1].kid != "" {
			t.Errorf("revocation notified %+v, want an empty kid and no key", seen[1])
		}
		if key, active := ks.ActiveKey(); key != nil || active != "" {
			t.Errorf("ActiveKey = (%v, %q) after revoking the only key", key, active)
		}
	})
}

// TestKeyStoreRefreshResilience covers Refresh's error and skip branches: a
// wrong master key must fail closed, and an unusable public key must not take
// the whole JWKS down with it.
func TestKeyStoreRefreshResilience(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()

	t.Run("wrong master key fails closed", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		writer := newKeyStore(t, pool, time.Hour, 0x21)
		defer writer.Stop()
		if _, err := writer.Rotate(ctx); err != nil {
			t.Fatalf("Rotate: %v", err)
		}

		// Same rows, different master key: the AES-256-GCM tag must not verify.
		reader := newKeyStore(t, pool, time.Hour, 0x22)
		defer reader.Stop()
		if err := reader.Refresh(ctx); err == nil {
			t.Fatal("Refresh with the wrong master key succeeded, want decrypt failure")
		}
		if key, _ := reader.ActiveKey(); key != nil {
			t.Error("a failed Refresh published an active key")
		}
	})

	t.Run("undecodable retired key is skipped, not fatal", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x23)
		defer ks.Stop()

		goodKID, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		insertRetiredKey(t, pool, "kid-garbage-pub", []byte("not-a-public-key"))

		// A non-RSA (ed25519) key parses as PKIX but is not an *rsa.PublicKey.
		edPub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		edDER, err := x509.MarshalPKIXPublicKey(edPub)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}
		insertRetiredKey(t, pool, "kid-ed25519", edDER)

		if err := ks.Refresh(ctx); err != nil {
			t.Fatalf("Refresh must skip unusable keys, got: %v", err)
		}
		pubs := ks.AllPublicKeys()
		if pubs[goodKID] == nil {
			t.Error("usable key dropped from JWKS")
		}
		if _, ok := pubs["kid-garbage-pub"]; ok {
			t.Error("undecodable public key published to JWKS")
		}
		if _, ok := pubs["kid-ed25519"]; ok {
			t.Error("non-RSA public key published to JWKS")
		}
	})

	// auth.signing_keys is writable by vault_app, so a row in the table proves
	// only that someone could issue SQL. A row this vault cannot open is not its
	// key and must not be published, whatever the row claims; a row it can open
	// but whose public_key column was swapped is the same attack with the
	// ciphertext left genuine, which decryption alone waves through.
	t.Run("a retired key this vault cannot open is skipped, not published", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x26)
		defer ks.Stop()

		goodKID, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}

		foreign, err := vaultcrypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
		foreignPub, err := x509.MarshalPKIXPublicKey(&foreign.PublicKey)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}
		// Nothing seals this row, so the private_key column is junk and the
		// public key parses. The kid is the one derived from that public key,
		// so the decrypt is the only thing that can reject it.
		foreignKID := vaultcrypto.KIDFromPublicKey(&foreign.PublicKey)
		insertRetiredKey(t, pool, foreignKID, foreignPub)

		// Sealed by this vault under its own master key, then paired with a
		// public key it does not match, under that public key's kid.
		mine, err := vaultcrypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
		stranger, err := vaultcrypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
		strangerPub, err := x509.MarshalPKIXPublicKey(&stranger.PublicKey)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}
		swappedKID := vaultcrypto.KIDFromPublicKey(&stranger.PublicKey)
		insertSealedKey(t, pool, swappedKID, mine, masterKey(0x26), strangerPub, "retired")

		if err := ks.Refresh(ctx); err != nil {
			t.Fatalf("Refresh must skip keys it cannot open, got: %v", err)
		}
		pubs := ks.AllPublicKeys()
		if pubs[goodKID] == nil {
			t.Error("the vault's own key was dropped along with the rows it rejected")
		}
		if pubs[foreignKID] != nil {
			t.Error("a key sealed by nobody is published as a verification key")
		}
		if pubs[swappedKID] != nil {
			t.Error("a row whose public key is not the public half of its private key is published")
		}
	})

	t.Run("active key whose public key is not its own fails closed", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x27)
		defer ks.Stop()

		mine, err := vaultcrypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
		other, err := vaultcrypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
		otherPub, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}
		// Under the kid of the public key it carries, so the kid check passes
		// and the public-half comparison is what refuses it.
		insertSealedKey(t, pool, vaultcrypto.KIDFromPublicKey(&other.PublicKey), mine, masterKey(0x27), otherPub, "active")

		// Skipping this row instead would leave the process signing with a key
		// that is absent from its own JWKS.
		err = ks.Refresh(ctx)
		if err == nil {
			t.Fatal("Refresh accepted an active key whose published public key is somebody else's")
		}
		if !strings.Contains(err.Error(), "is not the public half") {
			t.Errorf("Refresh error = %q, want it to name the mismatch", err)
		}
		if key, _ := ks.ActiveKey(); key != nil {
			t.Error("a failed Refresh published an active key")
		}
	})

	t.Run("active key that decrypts but does not parse fails closed", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x25)
		defer ks.Stop()

		// The private key decrypts under the store's master key, but the
		// plaintext is not a PKCS#8 PEM: the failure must surface at parse,
		// after decrypt already succeeded.
		rsaKey, err := vaultcrypto.GenerateRSAKeyPair()
		if err != nil {
			t.Fatalf("GenerateRSAKeyPair: %v", err)
		}
		pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}
		kid := vaultcrypto.KIDFromPublicKey(&rsaKey.PublicKey)
		encPriv, err := vaultcrypto.Encrypt([]byte("not a pem"), masterKey(0x25), []byte(kid))
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		_, err = pool.Exec(ctx, `
			INSERT INTO auth.signing_keys (kid, private_key, public_key, algorithm, status, created_at)
			VALUES ($1, $2, $3, 'RS256', 'active', NOW())
		`, kid, encPriv, pubDER)
		if err != nil {
			t.Fatalf("insert active key: %v", err)
		}

		err = ks.Refresh(ctx)
		if err == nil {
			t.Fatal("Refresh accepted an active key whose plaintext is not a signing key")
		}
		if !strings.Contains(err.Error(), "parse key") {
			t.Errorf("Refresh error = %q, want it to surface the parse failure", err)
		}
		if key, _ := ks.ActiveKey(); key != nil {
			t.Error("a failed Refresh published an active key")
		}
	})

	t.Run("AllPublicKeys returns a copy", func(t *testing.T) {
		truncateSigningKeys(t, pool)
		ks := newKeyStore(t, pool, time.Hour, 0x24)
		defer ks.Stop()
		kid, err := ks.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}

		got := ks.KeyProvider()()
		delete(got, kid)
		if ks.AllPublicKeys()[kid] == nil {
			t.Error("mutating the returned map corrupted the KeyStore's JWKS")
		}
	})
}

// TestKeyStoreRefreshLoop verifies the background loop picks up a key another
// pod wrote, and that Stop terminates it.
func TestKeyStoreRefreshLoop(t *testing.T) {
	pool, _, cleanup := setupPostgres(t)
	defer cleanup()
	ctx := context.Background()
	truncateSigningKeys(t, pool)

	// writer plays the pod that rotates; follower plays every other pod.
	writer := newKeyStore(t, pool, time.Hour, 0x31)
	defer writer.Stop()
	follower := newKeyStore(t, pool, time.Hour, 0x31)

	changed := make(chan string, 4)
	follower.SetOnKeyChange(func(_ *rsa.PrivateKey, kid string, _ map[string]*rsa.PublicKey) {
		changed <- kid
	})
	follower.StartRefreshLoop(ctx, 20*time.Millisecond)

	kid, err := writer.Rotate(ctx)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}

	select {
	case got := <-changed:
		if got != kid {
			t.Errorf("refresh loop picked up kid %q, want %q", got, kid)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("refresh loop never observed the key written by another pod")
	}

	follower.Stop()

	// After Stop the loop is gone and the master key is zeroed, so a further
	// Refresh can no longer decrypt.
	if err := follower.Refresh(ctx); err == nil {
		t.Error("Refresh succeeded after Stop zeroed the master key")
	}
}

// truncateSigningKeys clears the signing key table between subtests so each one
// starts from a known-empty state.
func truncateSigningKeys(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `TRUNCATE auth.signing_keys`); err != nil {
		t.Fatalf("truncate signing_keys: %v", err)
	}
}

// insertRetiredKey writes a retired row directly, bypassing Import, so Refresh
// meets a row no master key ever sealed: the private_key bytes are junk, which
// is precisely what a row written by anything but this vault looks like.
func insertRetiredKey(t *testing.T, pool *pgxpool.Pool, kid string, pubDER []byte) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `
		INSERT INTO auth.signing_keys (kid, private_key, public_key, algorithm, status, created_at, expires_at)
		VALUES ($1, $2, $3, 'RS256', 'retired', NOW(), NOW() + INTERVAL '1 hour')
	`, kid, []byte("unused"), pubDER)
	if err != nil {
		t.Fatalf("insert retired key %s: %v", kid, err)
	}
}

// insertSealedKey writes the row Import would have written for priv, except
// that public_key is supplied separately, so a test can pair a genuine
// ciphertext with a public key that does not belong to it.
func insertSealedKey(t *testing.T, pool *pgxpool.Pool, kid string, priv *rsa.PrivateKey, master, pubDER []byte, status string) {
	t.Helper()
	privPEM, err := vaultcrypto.MarshalSigningKeyPEM(priv)
	if err != nil {
		t.Fatalf("MarshalSigningKeyPEM: %v", err)
	}
	encPriv, err := vaultcrypto.Encrypt(privPEM, master, []byte(kid))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	// The active key never expires; a retired one has to be inside its retention
	// window or Refresh's WHERE drops it before any of this is exercised.
	_, err = pool.Exec(context.Background(), `
		INSERT INTO auth.signing_keys (kid, private_key, public_key, algorithm, status, created_at, expires_at)
		VALUES ($1, $2, $3, 'RS256', $4, NOW(),
			CASE WHEN $4 = 'active' THEN NULL ELSE NOW() + INTERVAL '1 hour' END)
	`, kid, encPriv, pubDER, status)
	if err != nil {
		t.Fatalf("insert sealed key %s: %v", kid, err)
	}
}
