package service

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/42-v/vault42/internal/audit"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/repository"
	"github.com/42-v/vault42/tests/mocks"
)

func testErasureUser() *model.User {
	return &model.User{
		ID:          "user-1",
		Email:       "user@example.com",
		DisplayName: "Test User",
		Roles:       []string{"user"},
	}
}

// erasureMocks bundles the mock repos so a test can assert on what was called.
type erasureMocks struct {
	users       *mocks.MockUserRepo
	identity    *mocks.MockIdentityRepo
	blobs       *mocks.MockBlobRepo
	devices     *mocks.MockDeviceRepo
	social      *mocks.MockSocialAccountRepo
	pwHistory   *mocks.MockPasswordHistoryRepo
	tokens      *mocks.MockRefreshTokenRepo
	totp        *mocks.MockTOTPRepo
	webauthn    *mocks.MockWebAuthnRepo
	backupCodes *mocks.MockBackupCodeRepo
	recovery    *mocks.MockAccountRecoveryRepo
}

func newErasureService(t *testing.T, pub *rsa.PublicKey, m *erasureMocks) *ErasureService {
	t.Helper()
	if m.users.GetByIDFn == nil {
		m.users.GetByIDFn = func(context.Context, string) (*model.User, error) {
			return testErasureUser(), nil
		}
	}
	return NewErasureService(
		m.users, m.identity, m.blobs, m.devices, m.social, m.pwHistory,
		m.tokens, m.totp, m.webauthn, m.backupCodes,
		m.recovery, audit.NewLogger(&mocks.MockAuditRepo{}, 0),
		pub, testHMAC,
	)
}

func newErasureMocks() *erasureMocks {
	return &erasureMocks{
		users:       &mocks.MockUserRepo{},
		identity:    &mocks.MockIdentityRepo{},
		blobs:       &mocks.MockBlobRepo{},
		devices:     &mocks.MockDeviceRepo{},
		social:      &mocks.MockSocialAccountRepo{},
		pwHistory:   &mocks.MockPasswordHistoryRepo{},
		tokens:      &mocks.MockRefreshTokenRepo{},
		totp:        &mocks.MockTOTPRepo{},
		webauthn:    &mocks.MockWebAuthnRepo{},
		backupCodes: &mocks.MockBackupCodeRepo{},
		recovery:    &mocks.MockAccountRecoveryRepo{},
	}
}

// Art. 17 requires the MFA authenticators to go with the account. They hang off
// user_id with ON DELETE CASCADE, but erasure soft-deletes the user row with an
// UPDATE, so the cascade never fires — without an explicit delete the encrypted
// TOTP secret, the WebAuthn public keys and the backup-code hashes survive the
// erasure. docs/PRIVACY.md §5.3 promises they do not.
func TestDeleteAccount_ErasesMFAAuthenticators(t *testing.T) {
	m := newErasureMocks()

	var totpDeleted, webauthnDeleted, backupDeleted string
	m.totp.DeleteByUserIDFn = func(_ context.Context, userID string) error {
		totpDeleted = userID
		return nil
	}
	m.webauthn.DeleteAllForUserFn = func(_ context.Context, userID string) error {
		webauthnDeleted = userID
		return nil
	}
	// Purge, not DeleteAllForUser: the latter is the regeneration path and only
	// marks codes used, leaving the hash and user_id behind. Erasure must remove
	// the rows, so a test that accepted DeleteAllForUser would pass while the
	// backup-code hashes survived the erasure.
	m.backupCodes.PurgeAllForUserFn = func(_ context.Context, userID string) error {
		backupDeleted = userID
		return nil
	}
	m.backupCodes.DeleteAllForUserFn = func(context.Context, string) error {
		t.Error("erasure must purge backup codes, not merely mark them used")
		return nil
	}

	svc := newErasureService(t, nil, m)
	if err := svc.DeleteAccount(context.Background(), "user-1", "self", "user request"); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}

	if totpDeleted != "user-1" {
		t.Errorf("TOTP secret not erased: got %q, want %q", totpDeleted, "user-1")
	}
	if webauthnDeleted != "user-1" {
		t.Errorf("WebAuthn credentials not erased: got %q, want %q", webauthnDeleted, "user-1")
	}
	if backupDeleted != "user-1" {
		t.Errorf("backup codes not erased: got %q, want %q", backupDeleted, "user-1")
	}
}

// A failure to remove an MFA authenticator must abort the erasure loudly. If it
// were swallowed, DeleteAccount would report success while the encrypted TOTP
// secret or the WebAuthn keys stayed behind — the caller would believe the data
// was gone, which is the worst possible outcome for an Art. 17 request.
func TestDeleteAccount_MFADeleteFailureAborts(t *testing.T) {
	boom := errors.New("db down")

	tests := []struct {
		name string
		wire func(m *erasureMocks)
	}{
		{"totp", func(m *erasureMocks) {
			m.totp.DeleteByUserIDFn = func(context.Context, string) error { return boom }
		}},
		{"webauthn", func(m *erasureMocks) {
			m.webauthn.DeleteAllForUserFn = func(context.Context, string) error { return boom }
		}},
		{"backup codes", func(m *erasureMocks) {
			m.backupCodes.PurgeAllForUserFn = func(context.Context, string) error { return boom }
		}},
		{"refresh tokens", func(m *erasureMocks) {
			m.tokens.DeleteAllForUserFn = func(context.Context, string) error { return boom }
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newErasureMocks()
			scrubbed := false
			m.users.SoftDeleteScrubFn = func(context.Context, string, string, repository.ErasureRecord) error {
				scrubbed = true
				return nil
			}
			tc.wire(m)

			svc := newErasureService(t, nil, m)
			err := svc.DeleteAccount(context.Background(), "user-1", "self", "user request")
			if err == nil {
				t.Fatalf("expected erasure to fail when %s deletion fails", tc.name)
			}
			if !errors.Is(err, boom) {
				t.Errorf("error did not wrap the cause: %v", err)
			}
			// The account MUST already be tombstoned when the cascade dies. There is
			// no transaction spanning the eleven stores, so a failure always leaves the
			// erasure half-done — the only question is which half. Scrubbing first
			// means the account has already stopped authenticating, and the remaining
			// deletes are idempotent and can simply be re-run. Scrubbing last would
			// leave a live, loginable account whose MFA authenticators had already
			// been destroyed: the user locked out, and nothing actually erased.
			if !scrubbed {
				t.Error("account must be tombstoned before the PII cascade, so a mid-cascade failure cannot leave a live account with destroyed MFA")
			}
		})
	}
}

// Erasure has to be safe to re-run: a failed cascade leaves the account
// tombstoned with some PII still present, and the only way to finish the job is
// to call it again. The retry must not re-escrow — the row now holds the
// tombstone email, so escrowing it would overwrite the recovery record with
// exactly the data the escrow exists to preserve.
func TestDeleteAccount_RetryOnTombstonedAccountSkipsEscrow(t *testing.T) {
	priv, _ := vaultcrypto.GenerateRSAKeyPair()
	m := newErasureMocks()

	m.users.GetByIDFn = func(context.Context, string) (*model.User, error) {
		u := testErasureUser()
		u.Deleted = true // already tombstoned by the first, failed attempt
		u.Email = "deleted-user-1@deleted.invalid"
		return u, nil
	}

	// The escrow is written by the scrub (migration 046), so not re-scrubbing is
	// what keeps the tombstone email out of a second recovery record.
	scrubbed := false
	m.users.SoftDeleteScrubFn = func(context.Context, string, string, repository.ErasureRecord) error {
		scrubbed = true
		return nil
	}
	purged := false
	m.backupCodes.PurgeAllForUserFn = func(context.Context, string) error {
		purged = true
		return nil
	}

	svc := newErasureService(t, &priv.PublicKey, m)
	if err := svc.DeleteAccount(context.Background(), "user-1", "self", "retry"); err != nil {
		t.Fatalf("re-running erasure on a tombstoned account must succeed: %v", err)
	}

	if scrubbed {
		t.Error("retry must not re-scrub an already-tombstoned row, nor re-escrow the tombstone email")
	}
	if !purged {
		t.Error("retry must still finish the PII cascade")
	}
}

func TestDeleteAccount_EscrowsAndCascades(t *testing.T) {
	priv, _ := vaultcrypto.GenerateRSAKeyPair()
	m := newErasureMocks()

	// The escrow travels with the scrub: auth.erase_user_identity() inserts it in
	// the same transaction as the tombstone (migration 046).
	var appended *model.AccountRecovery
	var scrubbedEmail string
	var record repository.ErasureRecord
	m.users.SoftDeleteScrubFn = func(_ context.Context, _, tombstone string, rec repository.ErasureRecord) error {
		scrubbedEmail = tombstone
		record = rec
		appended = rec.Escrow
		return nil
	}
	// Erasure hard-deletes the token rows rather than flipping revoked=TRUE: a
	// revoked row still carries the fingerprint hash and the device reference.
	tokensDeleted := false
	m.tokens.DeleteAllForUserFn = func(context.Context, string) error {
		tokensDeleted = true
		return nil
	}

	svc := newErasureService(t, &priv.PublicKey, m)
	if err := svc.DeleteAccount(context.Background(), "user-1", "self", "user_request"); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}

	if appended == nil {
		t.Fatal("expected the scrub to carry a recovery record")
	}
	if record.DeletedBy != "self" || record.Reason != "user_request" {
		t.Errorf("scrub record = (%q, %q), want (self, user_request): the audit row is written from it",
			record.DeletedBy, record.Reason)
	}
	if !tokensDeleted {
		t.Error("expected refresh token rows to be deleted, not merely revoked")
	}
	if scrubbedEmail != "deleted-user-1@deleted.invalid" {
		t.Errorf("tombstone email = %q", scrubbedEmail)
	}

	// The escrow payload must decrypt to the original email with the offline key,
	// and must NOT contain the plaintext email on the wire.
	if string(appended.Payload) == "" {
		t.Fatal("empty recovery payload")
	}
	// Decrypted with the binding rebuilt from the record the service produced,
	// which is exactly what cmd/recover does from the row's own columns.
	plain, err := vaultcrypto.DecryptRecovery(priv, appended.Payload,
		vaultcrypto.RecoveryBinding(appended.ID, appended.Pseudonym))
	if err != nil {
		t.Fatalf("decrypt recovery: %v", err)
	}
	var p recoveryPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if p.Email != "user@example.com" {
		t.Errorf("recovered email = %q", p.Email)
	}
}

// The escrow insert and the scrub are one statement now, so an escrow write the
// database refuses is a scrub that failed: the erasure must stop there, before
// the PII cascade, and report it.
func TestDeleteAccount_EscrowFailureAborts(t *testing.T) {
	priv, _ := vaultcrypto.GenerateRSAKeyPair()
	m := newErasureMocks()
	m.users.SoftDeleteScrubFn = func(context.Context, string, string, repository.ErasureRecord) error {
		return errors.New("insert account recovery: db down")
	}
	mfaDestroyed := false
	m.totp.DeleteByUserIDFn = func(context.Context, string) error {
		mfaDestroyed = true
		return nil
	}

	svc := newErasureService(t, &priv.PublicKey, m)
	err := svc.DeleteAccount(context.Background(), "user-1", "self", "user_request")
	if err == nil {
		t.Fatal("expected DeleteAccount to fail when escrow fails (fail closed)")
	}
	if mfaDestroyed {
		t.Error("the PII cascade ran past a failed escrow — must fail closed")
	}
}

// The encrypt step of the escrow fails closed: no recovery record, no deletion.
// An RSA public key too small to wrap the AES key (Go rejects sub-1024-bit keys
// outright) makes the wrap fail deterministically.
func TestDeleteAccount_EscrowEncryptFailureAborts(t *testing.T) {
	m := newErasureMocks()
	scrubbed := false
	m.users.SoftDeleteScrubFn = func(context.Context, string, string, repository.ErasureRecord) error {
		scrubbed = true
		return nil
	}

	pub := &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 511), E: 65537}
	svc := newErasureService(t, pub, m)

	err := svc.DeleteAccount(context.Background(), "user-1", "self", "user_request")
	if err == nil {
		t.Fatal("expected DeleteAccount to fail when the recovery payload cannot be encrypted")
	}
	if !strings.Contains(err.Error(), "encrypt recovery payload") {
		t.Errorf("err = %v, want an encrypt recovery payload failure", err)
	}
	if scrubbed {
		t.Error("user was scrubbed despite escrow failure, must fail closed")
	}
}

func TestDeleteAccount_NotFound(t *testing.T) {
	m := newErasureMocks()
	m.users.GetByIDFn = func(context.Context, string) (*model.User, error) {
		return nil, nil
	}
	svc := newErasureService(t, nil, m)
	err := svc.DeleteAccount(context.Background(), "missing", "self", "user_request")
	if !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

func TestDeleteAccount_RecoveryDisabledStillDeletes(t *testing.T) {
	m := newErasureMocks()
	scrubbed := false
	var record repository.ErasureRecord
	m.users.SoftDeleteScrubFn = func(_ context.Context, _, _ string, rec repository.ErasureRecord) error {
		scrubbed = true
		record = rec
		return nil
	}

	svc := newErasureService(t, nil, m) // nil recovery key = escrow disabled
	if err := svc.DeleteAccount(context.Background(), "user-1", "admin:a1", "admin_request"); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	if record.Escrow != nil {
		t.Error("no recovery record may be built when escrow is disabled")
	}
	if record.DeletedBy != "admin:a1" || record.Reason != "admin_request" {
		t.Errorf("scrub record = (%q, %q), want (admin:a1, admin_request)", record.DeletedBy, record.Reason)
	}
	if !scrubbed {
		t.Error("user should still be scrubbed when escrow is disabled")
	}
}

// The countries an account has signed in from are location data about a person
// and must go with the account. migrations/028 declared ON DELETE CASCADE and
// concluded erasure cleared them "automatically with no bespoke cascade step";
// the user row is tombstoned with an UPDATE and never deleted, so the cascade
// never fires and the history outlived every erasure. Same trap the MFA tables
// are already annotated for.
func TestDeleteAccount_ErasesLoginCountries(t *testing.T) {
	m := newErasureMocks()
	countries := &mocks.MockLoginCountryRepo{}

	var erased string
	countries.DeleteAllForUserFn = func(_ context.Context, userID string) error {
		erased = userID
		return nil
	}

	svc := newErasureService(t, nil, m)
	svc.SetLoginCountries(countries)
	if err := svc.DeleteAccount(context.Background(), "user-1", "self", "user request"); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}

	if erased != "user-1" {
		t.Errorf("login countries not erased: got %q, want %q", erased, "user-1")
	}
}

// A failure to clear the login countries must abort the erasure the same way an
// MFA failure does. Swallowing it would report a completed Art. 17 erasure with
// the location history still on disk.
func TestDeleteAccount_LoginCountryFailureAborts(t *testing.T) {
	boom := errors.New("db down")
	m := newErasureMocks()
	scrubbed := false
	m.users.SoftDeleteScrubFn = func(context.Context, string, string, repository.ErasureRecord) error {
		scrubbed = true
		return nil
	}
	countries := &mocks.MockLoginCountryRepo{
		DeleteAllForUserFn: func(context.Context, string) error { return boom },
	}

	svc := newErasureService(t, nil, m)
	svc.SetLoginCountries(countries)
	err := svc.DeleteAccount(context.Background(), "user-1", "self", "user request")
	if err == nil {
		t.Fatal("expected erasure to fail when the login-country delete fails")
	}
	if !errors.Is(err, boom) {
		t.Errorf("error did not wrap the cause: %v", err)
	}
	if !scrubbed {
		t.Error("account must be tombstoned before the PII cascade, so a mid-cascade failure cannot leave a live account")
	}
}

// The second-factor failure count goes with the account. A count that could
// not be cleared aborts the erasure rather than report it complete.
func TestDeleteAccount_LockoutClearFailureAborts(t *testing.T) {
	m := newErasureMocks()
	totpDeleted := false
	m.totp.DeleteByUserIDFn = func(context.Context, string) error { totpDeleted = true; return nil }
	svc := newErasureService(t, nil, m)
	svc.SetMFALockouts(&mocks.MockMFALockoutRepo{Err: errors.New("db down")})

	err := svc.DeleteAccount(context.Background(), "user-1", "self", "user request")

	if err == nil || !strings.Contains(err.Error(), "erasure: delete second-factor lockout: db down") {
		t.Fatalf("err = %v, want the lockout failure", err)
	}
	if totpDeleted {
		t.Error("the cascade went on past the failed lockout clear")
	}
}
