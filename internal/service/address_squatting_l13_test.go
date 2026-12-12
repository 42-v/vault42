package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
)

// L-13 / AUTH-3 / R3-BLIND near-miss 1: address squatting. Somebody registers
// an address they do not own and never verifies it. Once that registration's
// link had expired, the owner's own registration was answered 201 and dropped
// (no mail, password discarded), so the owner could never register their own
// address. The D-9 fix (replacePendingRegistration) closes it: registering over
// a never-verified, never-signed-in row replaces it and mails a fresh link,
// whenever the squatter registered and whether or not their link is still live.
// This pins that for the expired-link case the finding names.
func TestRegister_SquattedAddressWithAnExpiredLinkIsStillTheOwners_L13(t *testing.T) {
	mc, store := newMapCache() // no verify: entry: the squatter's link has expired
	var mu sync.Mutex
	var storedHash string
	var mailedTo []string
	squatted := &model.User{
		ID: "squatted-1", Email: "owner@example.com", DisplayName: "Squatter",
		CreatedAt: time.Now().Add(-30 * 24 * time.Hour),
	}
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.cache = mc
		o.userRepo.GetByEmailFn = func(_ context.Context, _ string) (*model.User, error) {
			return squatted, nil
		}
		o.userRepo.ReplacePendingPasswordFn = func(_ context.Context, id, hash string) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			if id == squatted.ID {
				storedHash = hash
			}
			return true, nil
		}
		o.emailSender.SendFn = func(_ context.Context, to, _, _, _ string) error {
			mu.Lock()
			defer mu.Unlock()
			mailedTo = append(mailedTo, to)
			return nil
		}
	})

	res, err := svc.Register(context.Background(), RegisterInput{
		Email: "owner@example.com", Password: "the-owners-own-long-password", DisplayName: "Owner",
	}, "203.0.113.7")
	if err != nil {
		t.Fatalf("the owner's registration over a squatted address was refused: %v", err)
	}
	if res == nil || res.UserID != squatted.ID {
		t.Fatalf("want the squatted row handed to the owner's registration, got %+v", res)
	}
	mu.Lock()
	hash := storedHash
	mu.Unlock()
	if hash == "" {
		t.Fatal("the owner's password was discarded: the squatter's password is still on the row")
	}
	if ok, _ := vaultcrypto.VerifyPassword("the-owners-own-long-password", hash); !ok {
		t.Fatal("the row's password is not the owner's")
	}

	// A fresh link reaches the owner's mailbox (mailed off the request path).
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(mailedTo)
		mu.Unlock()
		if n > 0 && len(store.keysWithPrefix("verify:")) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no fresh verification link: mails=%v verify keys=%v", mailedTo, store.keysWithPrefix("verify:"))
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if mailedTo[0] != "owner@example.com" {
		t.Fatalf("verification mailed to %q", mailedTo[0])
	}
}

// replacingService is a service whose address belongs to a pending row the
// next registration replaces. edit adjusts the options before it is built.
func replacingService(t *testing.T, edit func(*mockAuthOpts)) *AuthService {
	t.Helper()
	pending := &model.User{ID: "squatted-1", Email: "owner@example.com", CreatedAt: time.Now().Add(-time.Hour)}
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.userRepo.GetByEmailFn = func(context.Context, string) (*model.User, error) { return pending, nil }
		o.userRepo.ReplacePendingPasswordFn = func(context.Context, string, string) (bool, error) { return true, nil }
		edit(o)
	})
	return svc
}

func registerOwner(svc *AuthService) (*RegisterResult, error) {
	return svc.Register(context.Background(), RegisterInput{
		Email: "owner@example.com", Password: "the-owners-own-long-password",
	}, "203.0.113.7")
}

// A replacement that could not be written is the registration's error, not the
// taken-address answer that a lost race gets.
func TestRegister_AFailedReplacementOfAPendingRowIsTheError(t *testing.T) {
	dbDown := errors.New("database unavailable")
	updated := false
	svc := replacingService(t, func(o *mockAuthOpts) {
		o.userRepo.ReplacePendingPasswordFn = func(context.Context, string, string) (bool, error) { return false, dbDown }
		o.userRepo.UpdateFn = func(context.Context, *model.User) error {
			updated = true
			return nil
		}
	})

	res, err := registerOwner(svc)

	if !errors.Is(err, dbDown) || res != nil {
		t.Fatalf("Register = %+v, %v; want the replacement's error", res, err)
	}
	if updated {
		t.Error("the profile fields were rewritten although the password was not replaced")
	}
}

// Once the password is replaced the registration stands. The profile fields and
// the history around it are best effort: a failure in any of them is logged and
// the registration still succeeds.
func TestRegister_AReplacedPendingRowSurvivesItsBestEffortWrites(t *testing.T) {
	failing := errors.New("write refused")
	for name, tc := range map[string]struct {
		edit func(*testing.T, *mockAuthOpts, *atomic.Bool)
		log  string
	}{
		"profile update": {
			edit: func(_ *testing.T, o *mockAuthOpts, _ *atomic.Bool) {
				o.userRepo.UpdateFn = func(context.Context, *model.User) error { return failing }
			},
			log: "auth: failed to replace pending profile fields for squatted-1: write refused",
		},
		"history delete": {
			edit: func(_ *testing.T, o *mockAuthOpts, _ *atomic.Bool) {
				o.pwHistory.DeleteAllForUserFn = func(context.Context, string) error { return failing }
			},
			log: "auth: failed to clear password history for squatted-1: write refused",
		},
		"history insert": {
			edit: func(_ *testing.T, o *mockAuthOpts, _ *atomic.Bool) {
				o.pwHistory.CreateFn = func(context.Context, *model.PasswordHistory) error { return failing }
			},
			log: "auth: failed to store password history: write refused",
		},
		"history ID": {
			edit: func(t *testing.T, o *mockAuthOpts, created *atomic.Bool) {
				// The entropy source fails from the moment the password is
				// replaced, which is after the hash and before the history ID.
				o.userRepo.ReplacePendingPasswordFn = func(context.Context, string, string) (bool, error) {
					serviceRandUse(t, iotest.ErrReader(errors.New("entropy source exhausted")))
					return true, nil
				}
				o.pwHistory.CreateFn = func(context.Context, *model.PasswordHistory) error {
					created.Store(true)
					return nil
				}
			},
			log: "auth: failed to generate a history ID for the replaced registration",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var created atomic.Bool
			logs := captureServiceLog(t)
			svc := replacingService(t, func(o *mockAuthOpts) { tc.edit(t, o, &created) })

			res, err := registerOwner(svc)

			if err != nil || res == nil || res.UserID != "squatted-1" {
				t.Fatalf("Register = %+v, %v; want the replaced row", res, err)
			}
			if !strings.Contains(logs.String(), tc.log) {
				t.Errorf("log does not carry %q: %q", tc.log, logs.String())
			}
			if created.Load() {
				t.Error("a history row was written without an ID")
			}
		})
	}
}

// With no cache there is no verification link to retire, and nothing to do.
func TestRetireVerificationToken_WithoutACacheDoesNothing(t *testing.T) {
	RetireVerificationToken(context.Background(), nil, "user-1")
}

// SendSignupVerification mails a link to the address, records it as the
// account's current one, and carries the return path.
func TestSendSignupVerification_MailsTheLinkAndRecordsIt(t *testing.T) {
	mc, store := newMapCache()
	mailed := make(chan string, 1)
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.cache = mc
		o.emailSender.SendFn = func(_ context.Context, to, _, body, _ string) error {
			mailed <- to + "\n" + body
			return nil
		}
	})

	svc.SendSignupVerification(context.Background(), "new@example.com", "user-9", "/welcome")

	select {
	case got := <-mailed:
		if !strings.HasPrefix(got, "new@example.com\n") || !strings.Contains(got, "/verify-email?token=") ||
			!strings.Contains(got, "redirect=%2Fwelcome") {
			t.Fatalf("mail: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no verification mail")
	}
	if len(store.keysWithPrefix("verify:")) != 1 || len(store.keysWithPrefix("verify_user:user-9")) != 1 {
		t.Fatalf("link not recorded: %v", store.keysWithPrefix("verify"))
	}
}

// A link the account cannot track is not sent: the stored token is deleted,
// nothing is mailed, and the failure is logged.
func TestSendSignupVerification_AnUntrackableLinkIsNotSent(t *testing.T) {
	mc, store := newMapCache()
	set := mc.SetFn
	mc.SetFn = func(ctx context.Context, key, value string, ttl time.Duration) error {
		if strings.HasPrefix(key, "verify_user:") {
			return errors.New("cache full")
		}
		return set(ctx, key, value, ttl)
	}
	var sent atomic.Int32
	reasons := make(chan any, 4)
	logs := captureServiceLog(t)
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.cache = mc
		o.emailSender.SendFn = func(context.Context, string, string, string, string) error {
			sent.Add(1)
			return nil
		}
		o.auditRepo.InsertFn = func(_ context.Context, e *model.AuditEntry) error {
			if e.Metadata["action"] == "verification_email_not_sent" {
				reasons <- e.Metadata["reason"]
			}
			return nil
		}
	})

	svc.SendSignupVerification(context.Background(), "new@example.com", "user-9", "")

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "auth: failed to track verification token: cache full") {
		if time.Now().After(deadline) {
			t.Fatalf("the failure was not logged: %q", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if keys := store.keysWithPrefix("verify:"); len(keys) != 0 {
		t.Errorf("the untracked token was left in the cache: %v", keys)
	}
	if n := sent.Load(); n != 0 {
		t.Errorf("mailed %d link(s) nothing can retire", n)
	}
	select {
	case reason := <-reasons:
		if reason != "token_store_failed" {
			t.Errorf("the unsent mail is audited with reason %v", reason)
		}
	case <-time.After(5 * time.Second):
		t.Error("the unsent mail was not audited")
	}
}
