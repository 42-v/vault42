package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
)

// R6 V2-9. The deferred verification mailer read the row when it ran, so a
// replacement registration that committed before registrant A's goroutine
// bound A's link to the replacement's password. The link is now bound to the
// hash A's own registration wrote.
func TestRegister_VerificationLinkIsBoundToTheRegistrationsOwnPassword(t *testing.T) {
	mc, store := newMapCache()
	const replacementHash = "$argon2id$v=19$m=47104,t=1,p=1$c2Vjb25k$replacement"
	var written string
	sent := make(chan struct{}, 1)
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.cache = mc
		o.userRepo.GetByEmailFn = func(context.Context, string) (*model.User, error) { return nil, nil }
		o.userRepo.CreateFn = func(_ context.Context, u *model.User) error { written = u.PasswordHash; return nil }
		// What the row holds by the time the mailer runs: another
		// registration's password.
		o.userRepo.GetByIDFn = func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "owner@example.com", PasswordHash: replacementHash}, nil
		}
		o.emailSender.SendFn = func(context.Context, string, string, string, string) error {
			sent <- struct{}{}
			return nil
		}
	})
	res, err := svc.Register(context.Background(), RegisterInput{
		Email: "owner@example.com", Password: "the-owners-own-long-password", DisplayName: "Owner",
	}, "203.0.113.7")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("no verification mail was sent")
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	var link string
	for k, v := range store.m {
		if strings.HasPrefix(k, "verify:") {
			link = v
		}
	}
	userID, digest := ParseVerificationLinkValue(link)
	if userID != res.UserID || written == "" {
		t.Fatalf("link value %q, user %q, written hash %q", link, res.UserID, written)
	}
	if digest != PasswordDigest(svc.hmacSecret, written) {
		t.Fatalf("the link is bound to digest %s, want the registration's own password (%s); the replacement's is %s",
			digest, PasswordDigest(svc.hmacSecret, written), PasswordDigest(svc.hmacSecret, replacementHash))
	}
	// The check the verification path runs agrees: the link matches the hash
	// the registration wrote and not the one that replaced it.
	if !VerificationDigestMatches(svc.hmacSecret, written, digest) {
		t.Error("the link's digest does not match the registration's own password hash")
	}
	if VerificationDigestMatches(svc.hmacSecret, replacementHash, digest) {
		t.Error("the link's digest matches the replacement's password hash")
	}
}
