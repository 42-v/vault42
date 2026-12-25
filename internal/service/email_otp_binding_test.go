package service

import (
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/tests/mocks"
)

// V42C-5. The stored value used to be an HMAC of the code alone, so it named
// neither the account nor the challenge, and email_otp: is not a bound cache
// family: anyone with read and write on the cache backend could copy the value
// minted for a code mailed to their own account over another account's entry
// and complete that account's second factor with their own code. The MAC now
// covers the key.
func TestVerifyEmailOTPRefusesAValueCopiedFromAnotherAccount(t *testing.T) {
	key, _ := vaultcrypto.GenerateRSAKeyPair()
	kid, _ := vaultcrypto.RandomUUID()
	tokenSvc := NewTokenService(key, kid, "https://vault.test", "https://vault.test",
		15*time.Minute, 24*time.Hour, 30*24*time.Hour)
	hmacSecret := []byte("server-hmac-secret-attacker-lacks")

	// Production wiring (cmd/vault/main.go:215): NewBound over the backend.
	backend := cache.NewMemoryCache()
	t.Cleanup(func() { backend.Close() })
	bound := cache.NewBound(backend, hmacSecret)

	var attackerMail string
	mail := &mocks.MockEmailSender{SendFn: func(_ context.Context, to, _, html, _ string) error {
		if to == "attacker@example.com" {
			attackerMail = html
		}
		return nil
	}}
	// Same model as newEmailOTPAuthService: MFA required, no stronger factor.
	mfaSvc := NewMFAService(&mocks.MockTOTPRepo{}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{}, true)
	svc := NewAuthService(
		&mocks.MockUserRepo{}, &mocks.MockRefreshTokenRepo{},
		&mocks.MockDeviceRepo{}, &mocks.MockPasswordHistoryRepo{},
		tokenSvc, mfaSvc, audit.NewLogger(&mocks.MockAuditRepo{}, 0), NewHIBPClient(),
		bound, mail, "https://vault.test", "TestVault",
		"", 15, false, hmacSecret,
	)
	ctx := context.Background()

	// 1. The attacker signs in to their OWN account and is mailed a code.
	if err := svc.SendEmailOTP(ctx, "attacker-id", "attacker@example.com", "attacker-challenge"); err != nil {
		t.Fatalf("SendEmailOTP (attacker): %v", err)
	}
	m := regexp.MustCompile(`monospace">(\d{6})<`).FindStringSubmatch(attackerMail)
	if m == nil {
		t.Fatalf("could not read the code out of the attacker's own mail: %q", attackerMail)
	}
	code := m[1]

	// 2. The victim's first factor is known to the attacker, so a challenge for
	//    the victim exists and the victim was mailed a code the attacker cannot read.
	if err := svc.SendEmailOTP(ctx, "victim-id", "victim@example.com", "victim-challenge"); err != nil {
		t.Fatalf("SendEmailOTP (victim): %v", err)
	}

	// 3. With read and write on the cache backend, copy the attacker's own stored
	//    value over the victim's entry. No secret is needed to do this.
	own, err := backend.Get(ctx, "email_otp:attacker-id:attacker-challenge")
	if err != nil {
		t.Fatalf("read own entry: %v", err)
	}
	if err := backend.Set(ctx, "email_otp:victim-id:victim-challenge", own, 5*time.Minute); err != nil {
		t.Fatal(err)
	}

	// 4. The attacker's own code does not complete the victim's second factor.
	if err := svc.VerifyEmailOTP(ctx, "victim-id", "victim-challenge", code); err == nil {
		t.Fatalf("the code mailed to the attacker (%s) was accepted as the victim's e-mail OTP after one cache copy", code)
	}

	// Control: the same code still completes the challenge it was mailed for.
	if err := svc.VerifyEmailOTP(ctx, "attacker-id", "attacker-challenge", code); err != nil {
		t.Fatalf("the attacker's own code was refused on its own challenge: %v", err)
	}
}
