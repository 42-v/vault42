package service

import (
	"context"
	"sync"
	"testing"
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
