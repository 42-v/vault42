package service

import (
	"context"
	"errors"
	"testing"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// Two stored Argon2id strings standing in for two passwords set on one account.
const (
	digestTestStored      = "$argon2id$v=19$m=47104,t=1,p=1$Zmlyc3Q$firststoredvalue"
	digestTestReplacement = "$argon2id$v=19$m=47104,t=1,p=1$c2Vjb25k$secondstoredvalue"
)

var (
	digestTestKey   = []byte("0123456789abcdef0123456789abcdef")
	digestTestOther = []byte("fedcba9876543210fedcba9876543210")
)

// The digest a verification link carries is a pure function of the key and the
// stored hash: the same pair gives the same value on every pod and every call,
// and a different hash or a different key gives a different one.
func TestPasswordDigest_IsStableAndDiffersPerHashAndPerKey(t *testing.T) {
	a := PasswordDigest(digestTestKey, digestTestStored)
	if a != PasswordDigest(digestTestKey, digestTestStored) {
		t.Fatal("the digest of one hash under one key changed between calls")
	}
	if len(a) != 64 {
		t.Errorf("digest %q is %d characters, want 64 hex (HMAC-SHA-256)", a, len(a))
	}
	if a == PasswordDigest(digestTestKey, digestTestReplacement) {
		t.Error("two different password hashes gave the same digest; a replaced password would still verify")
	}
	if a == PasswordDigest(digestTestOther, digestTestStored) {
		t.Error("the digest does not depend on the key; it is computable without the server's secret")
	}
}

// The digest used to be the unkeyed SHA-256 of the stored hash. It is not any
// more, so the cache holds nothing that a copy of the hash alone can reproduce,
// and a link minted by the earlier construction does not verify.
func TestPasswordDigest_IsNotTheUnkeyedHash(t *testing.T) {
	unkeyed := vaultcrypto.SHA256Hex(digestTestStored)
	if PasswordDigest(digestTestKey, digestTestStored) == unkeyed {
		t.Fatal("the digest is the unkeyed SHA-256 of the stored hash")
	}
	if VerificationDigestMatches(digestTestKey, digestTestStored, unkeyed) {
		t.Error("a digest in the earlier unkeyed form was accepted; links minted before the change must fail closed")
	}
}

func TestVerificationDigestMatches(t *testing.T) {
	d := PasswordDigest(digestTestKey, digestTestStored)
	for name, tc := range map[string]struct {
		key    []byte
		stored string
		digest string
		want   bool
	}{
		"own hash, own key":   {digestTestKey, digestTestStored, d, true},
		"replaced hash":       {digestTestKey, digestTestReplacement, d, false},
		"other key":           {digestTestOther, digestTestStored, d, false},
		"empty digest":        {digestTestKey, digestTestStored, "", false},
		"truncated digest":    {digestTestKey, digestTestStored, d[:32], false},
		"no password on file": {digestTestKey, "", d, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := VerificationDigestMatches(tc.key, tc.stored, tc.digest); got != tc.want {
				t.Errorf("VerificationDigestMatches = %v, want %v", got, tc.want)
			}
		})
	}
}

// The verification path reads the row, checks the link's digest against it,
// and only then asks the repository to verify, conditional on the exact hash
// it checked. A digest that does not match never reaches the update.
func TestVerifyEmailForLink(t *testing.T) {
	for name, tc := range map[string]struct {
		user      *model.User
		getErr    error
		digestOf  string // the stored hash the link was minted for
		repoSays  bool
		want      bool
		wantErr   bool
		updatedAs string // the hash handed to VerifyEmailForPassword; "" for not reached
	}{
		"current password": {
			user: &model.User{ID: "u-1", PasswordHash: digestTestStored}, digestOf: digestTestStored,
			repoSays: true, want: true, updatedAs: digestTestStored,
		},
		"password replaced before the click": {
			user: &model.User{ID: "u-1", PasswordHash: digestTestReplacement}, digestOf: digestTestStored,
		},
		"password replaced between the check and the update": {
			user: &model.User{ID: "u-1", PasswordHash: digestTestStored}, digestOf: digestTestStored,
			repoSays: false, want: false, updatedAs: digestTestStored,
		},
		"account gone": {digestOf: digestTestStored},
		"account unreadable": {
			getErr: errors.New("db down"), digestOf: digestTestStored, wantErr: true,
		},
		"account without a password": {
			user: &model.User{ID: "u-1"}, digestOf: "", repoSays: true, want: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var updated []string
			svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
				o.userRepo = &mocks.MockUserRepo{
					GetByIDFn: func(context.Context, string) (*model.User, error) { return tc.user, tc.getErr },
					VerifyEmailForPasswordFn: func(_ context.Context, _ string, stored string) (bool, error) {
						updated = append(updated, stored)
						return tc.repoSays, nil
					},
				}
			})
			svc.hmacSecret = digestTestKey

			ok, err := svc.VerifyEmailForLink(context.Background(), "u-1", PasswordDigest(digestTestKey, tc.digestOf))
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if ok != tc.want {
				t.Errorf("verified = %v, want %v", ok, tc.want)
			}
			reached := tc.updatedAs != "" || (tc.user != nil && tc.user.PasswordHash == "" && tc.digestOf == "")
			if reached {
				if len(updated) != 1 || updated[0] != tc.updatedAs {
					t.Errorf("update was handed %q, want exactly [%q]", updated, tc.updatedAs)
				}
			} else if len(updated) != 0 {
				t.Errorf("a link whose digest does not match reached the update with %q", updated)
			}
		})
	}
}
