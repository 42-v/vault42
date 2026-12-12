package handler

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/service"
	"github.com/42-v/vault42/tests/mocks"
)

// fixMapCache is a MockCache over a real map. The reset-link tests below are
// about which of several stored tokens a later request finds; a mock that
// answers "not found" to every key cannot tell a fixed handler from a broken
// one.
func fixMapCache() (*mocks.MockCache, map[string]string) {
	var mu sync.Mutex
	m := map[string]string{}
	return &mocks.MockCache{
		GetFn: func(_ context.Context, key string) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			v, ok := m[key]
			if !ok {
				return "", cache.ErrNotFound
			}
			return v, nil
		},
		SetFn: func(_ context.Context, key, value string, _ time.Duration) error {
			mu.Lock()
			defer mu.Unlock()
			m[key] = value
			return nil
		},
		DeleteFn: func(_ context.Context, key string) error {
			mu.Lock()
			defer mu.Unlock()
			delete(m, key)
			return nil
		},
		GetAndDeleteFn: func(_ context.Context, key string) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			v, ok := m[key]
			if !ok {
				return "", cache.ErrNotFound
			}
			delete(m, key)
			return v, nil
		},
	}, m
}

// fixTOTPRow returns an encrypted TOTP row for user-1 and a code that is valid
// for it right now.
func fixTOTPRow(t *testing.T, masterKey []byte, verified bool, created time.Time) (*model.TOTPSecret, string) {
	t.Helper()
	secret, err := vaultcrypto.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("generate TOTP secret: %v", err)
	}
	encrypted, err := vaultcrypto.Encrypt([]byte(secret), masterKey, []byte("user-1"))
	if err != nil {
		t.Fatalf("encrypt TOTP secret: %v", err)
	}
	code, err := vaultcrypto.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}
	return &model.TOTPSecret{
		ID: "totp-1", UserID: "user-1", SecretEnc: hex.EncodeToString(encrypted),
		Verified: verified, CreatedAt: created,
	}, code
}

func fixUsers() *mocks.MockUserRepo {
	return &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", EmailVerified: true}, nil
		},
	}
}

// R2-WAN-1 (N4): a TOTP secret that was set up and never confirmed completed
// a login. Whoever held a session for a moment could plant a secret with
// /setup, never call /verify with it, and from then on the planted secret
// answered the account's login challenge: the verify handler did not look at
// the row's verified flag before treating a correct code as a second factor,
// and it promoted the row to verified on the way through.
func TestTOTPVerify_UnconfirmedSecretDoesNotCompleteALogin(t *testing.T) {
	masterKey := make([]byte, 32)
	row, code := fixTOTPRow(t, masterKey, false, time.Now())
	marked := false
	totpRepo := &mocks.MockTOTPRepo{
		GetByUserIDFn: func(_ context.Context, _ string) (*model.TOTPSecret, error) { return row, nil },
		MarkVerifiedFn: func(_ context.Context, _ string) error {
			marked = true
			return nil
		},
	}
	c := &mocks.MockCache{}
	svc := acctMFAAuthService(t, fixUsers(), c, nil, nil)
	lockouts := &mocks.MockMFALockoutRepo{}
	svc.SetMFALockouts(lockouts)
	h := NewTOTPHandler(totpRepo, masterKey, "VaultTest", c, svc, false)

	req := httptest.NewRequest(http.MethodPost, "/auth/2fa/totp/verify",
		jsonBody(t, map[string]string{"code": code}))
	req.RemoteAddr = "203.0.113.7:5000"
	req = acctChallengeRequest(req, "user-1", "chal-planted")
	rec := httptest.NewRecorder()

	h.Verify(rec, req)

	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "totp_not_setup") {
		t.Fatalf("want 404 totp_not_setup, got %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "access_token") {
		t.Fatal("an unconfirmed TOTP secret completed the login")
	}
	if marked {
		t.Fatal("a login challenge promoted an unconfirmed secret to verified")
	}
	// It is a failed second-factor attempt like any other.
	if got, _ := lockouts.Get(context.Background(), "user-1"); got == nil || got.FailedCount != 1 {
		t.Fatalf("the refused attempt was not counted: %+v", got)
	}
}

// An enrolment that is never confirmed does not wait forever. The same row on
// a full session still confirms inside the window and is deleted after it.
func TestTOTPVerify_UnconfirmedSetupExpires(t *testing.T) {
	masterKey := make([]byte, 32)
	for name, tc := range map[string]struct {
		age  time.Duration
		want int
	}{
		"inside_window": {totpSetupTTL - time.Minute, http.StatusOK},
		"expired":       {totpSetupTTL + time.Minute, http.StatusNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			row, code := fixTOTPRow(t, masterKey, false, time.Now().Add(-tc.age))
			discarded := false
			totpRepo := &mocks.MockTOTPRepo{
				GetByUserIDFn: func(_ context.Context, _ string) (*model.TOTPSecret, error) { return row, nil },
				DeleteUnverifiedByUserIDFn: func(_ context.Context, _ string) error {
					discarded = true
					return nil
				},
			}
			c := &mocks.MockCache{}
			h := NewTOTPHandler(totpRepo, masterKey, "VaultTest", c, acctMFAAuthService(t, fixUsers(), c, nil, nil), false)

			req := httptest.NewRequest(http.MethodPost, "/auth/2fa/totp/verify",
				jsonBody(t, map[string]string{"code": code}))
			req = setAuthContext(req, "user-1")
			rec := httptest.NewRecorder()
			h.Verify(rec, req)

			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tc.want, rec.Body.String())
			}
			if discarded != (tc.want == http.StatusNotFound) {
				t.Fatalf("discarded=%v for a %s setup", discarded, name)
			}
		})
	}
}

// Starting an enrolment is the moment a planted factor comes into existence,
// and it left no trace: only the confirmation was audited.
func TestTOTPSetup_IsAudited(t *testing.T) {
	var mu sync.Mutex
	var events []*model.AuditEntry
	auditRepo := &mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
		return nil
	}}
	c := &mocks.MockCache{}
	h := NewTOTPHandler(&mocks.MockTOTPRepo{}, make([]byte, 32), "VaultTest", c, nil, false)
	h.SetAuditLog(newTestAuditLoggerWithRepo(auditRepo))

	req := setAuthContext(httptest.NewRequest(http.MethodPost, "/auth/2fa/totp/setup", nil), "user-1")
	rec := httptest.NewRecorder()
	h.Setup(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup: status %d body %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	for _, e := range events {
		if e.EventType == audit.TwoFASetup && e.UserID == "user-1" {
			return
		}
	}
	t.Fatalf("no %s audit row for a started TOTP setup; got %d rows", audit.TwoFASetup, len(events))
}

// AUTH-2: the durable lock is enforced at the verify endpoints, before the
// code is looked at, so a correct guess does not get through a locked account.
func TestSecondFactorVerify_RefusedWhileLocked(t *testing.T) {
	masterKey := make([]byte, 32)
	row, code := fixTOTPRow(t, masterKey, true, time.Now())
	totpRepo := &mocks.MockTOTPRepo{
		GetByUserIDFn: func(_ context.Context, _ string) (*model.TOTPSecret, error) { return row, nil },
	}
	run := func(t *testing.T, failures int) *httptest.ResponseRecorder {
		t.Helper()
		c := &mocks.MockCache{}
		svc := acctMFAAuthService(t, fixUsers(), c, nil, nil)
		svc.SetMFALockouts(&mocks.MockMFALockoutRepo{})
		for i := 0; i < failures; i++ {
			svc.RecordMFAFailure(context.Background(), "user-1", "203.0.113.7", "UA")
		}
		h := NewTOTPHandler(totpRepo, masterKey, "VaultTest", c, svc, false)
		req := httptest.NewRequest(http.MethodPost, "/auth/2fa/totp/verify",
			jsonBody(t, map[string]string{"code": code}))
		req.RemoteAddr = "203.0.113.7:5000"
		req = acctChallengeRequest(req, "user-1", "chal-locked")
		rec := httptest.NewRecorder()
		h.Verify(rec, req)
		return rec
	}

	t.Run("temporary", func(t *testing.T) {
		rec := run(t, 10)
		if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "second_factor_locked") {
			t.Fatalf("want 429 second_factor_locked, got %d %s", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Retry-After") == "" {
			t.Fatal("a temporary lock must say when to come back")
		}
	})
	t.Run("terminal", func(t *testing.T) {
		rec := run(t, 50)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "second_factor_locked") {
			t.Fatalf("want 403 second_factor_locked, got %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("below_the_step", func(t *testing.T) {
		rec := run(t, 9)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "access_token") {
			t.Fatalf("nine failures must not lock: got %d %s", rec.Code, rec.Body.String())
		}
	})
}

// The backup-code verify, the mailed-code verify and the mailed-code resend
// take the same lock, and answer with it alone: nothing is looked up, checked
// or mailed behind the refusal.
func TestSecondFactorLock_HoldsAtTheBackupAndMailedCodeEndpoints(t *testing.T) {
	for name, serve := range map[string]func(*service.AuthService, *mocks.MockUserRepo, *httptest.ResponseRecorder, *http.Request){
		"backup code verify": func(svc *service.AuthService, _ *mocks.MockUserRepo, w *httptest.ResponseRecorder, r *http.Request) {
			NewBackupCodeHandler(&mocks.MockBackupCodeRepo{}, []byte("backup-hmac-key"), svc, false).Verify(w, r)
		},
		"mailed code verify": func(svc *service.AuthService, users *mocks.MockUserRepo, w *httptest.ResponseRecorder, r *http.Request) {
			NewEmailOTPHandler(svc, users, false).Verify(w, r)
		},
		"mailed code resend": func(svc *service.AuthService, users *mocks.MockUserRepo, w *httptest.ResponseRecorder, r *http.Request) {
			NewEmailOTPHandler(svc, users, false).Resend(w, r)
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc := acctMFAAuthService(t, fixUsers(), &mocks.MockCache{}, nil, nil)
			svc.SetMFALockouts(&mocks.MockMFALockoutRepo{})
			for i := 0; i < 50; i++ {
				svc.RecordMFAFailure(context.Background(), "user-1", "203.0.113.7", "UA")
			}
			looked := false
			users := &mocks.MockUserRepo{GetByIDFn: func(context.Context, string) (*model.User, error) {
				looked = true
				return &model.User{ID: "user-1", Email: "owner@example.com"}, nil
			}}
			req := httptest.NewRequest(http.MethodPost, "/auth/2fa/x",
				jsonBody(t, map[string]string{"code": "123456"}))
			req.RemoteAddr = "203.0.113.7:5000"
			req = acctChallengeRequest(req, "user-1", "chal-locked")
			rec := httptest.NewRecorder()

			serve(svc, users, rec, req)

			if rec.Code != http.StatusForbidden || strings.Count(rec.Body.String(), `"error"`) != 1 ||
				!strings.Contains(rec.Body.String(), "second_factor_locked") {
				t.Fatalf("want one 403 second_factor_locked, got %d %s", rec.Code, rec.Body.String())
			}
			if looked {
				t.Fatal("the account was looked up behind the refusal")
			}
		})
	}
}

func fixPasswordHandler(c *mocks.MockCache, users *mocks.MockUserRepo) *PasswordHandler {
	return NewPasswordHandler(users, &mocks.MockPasswordHistoryRepo{}, &mocks.MockRefreshTokenRepo{},
		&mocks.MockEmailSender{}, newTestAuditLogger(), c, "https://vault.test", "TestVault", "", 15, nil, false)
}

func fixResetConfirm(t *testing.T, h *PasswordHandler, token, password string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/auth/password/reset/confirm",
		jsonBody(t, map[string]string{"token": token, "password": password}))
	req.RemoteAddr = "127.0.0.1:9999"
	rec := httptest.NewRecorder()
	h.ResetConfirm(rec, req)
	return rec
}

// R2-FLOW-2: two reset requests racing each other both stored a token, and the
// reverse key that is supposed to retire the older one named only one of them.
// Both links worked, and one still worked after the other had been used to
// change the password.
func TestResetConfirm_OnlyTheCurrentLinkWorksAndASuccessfulResetEndsThemAll(t *testing.T) {
	c, store := fixMapCache()
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com"}, nil
		},
	}
	h := fixPasswordHandler(c, users)

	// The state the race leaves behind: two stored tokens, the reverse key
	// naming the one that wrote last.
	orphan, current, late := "orphan-reset-token", "current-reset-token", "late-reset-token"
	store["reset:"+vaultcrypto.SHA256Hex(orphan)] = "user-1"
	store["reset:"+vaultcrypto.SHA256Hex(current)] = "user-1"
	store["pwreset_user:user-1"] = vaultcrypto.SHA256Hex(current)

	if rec := fixResetConfirm(t, h, orphan, "a-new-long-password-1"); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "invalid_or_expired_token") {
		t.Fatalf("the superseded link was honored: %d %s", rec.Code, rec.Body.String())
	}
	if rec := fixResetConfirm(t, h, current, "a-new-long-password-1"); rec.Code != http.StatusOK {
		t.Fatalf("the current link was refused: %d %s", rec.Code, rec.Body.String())
	}

	// A third token that exists in the store without ever having been the
	// current one (it lost the same race, later) dies with the reset too.
	store["reset:"+vaultcrypto.SHA256Hex(late)] = "user-1"
	if rec := fixResetConfirm(t, h, late, "a-new-long-password-2"); rec.Code != http.StatusBadRequest {
		t.Fatalf("a link outstanding at the time of a successful reset still worked: %d %s", rec.Code, rec.Body.String())
	}
}

// R3-SPEC F4: the history check compared the new password with the stored
// history rows only. An account whose current password has no history row
// (imported, or created before history was kept) could "change" its password
// to the one it already had, which is how a forced reset was satisfied without
// changing anything.
func TestResetConfirm_RefusesTheCurrentPassword(t *testing.T) {
	const pw = "the-password-in-use-now"
	hash, err := vaultcrypto.HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	c, store := fixMapCache()
	wrote := false
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", PasswordHash: hash}, nil
		},
		UpdatePasswordFn: func(_ context.Context, _, _ string) error {
			wrote = true
			return nil
		},
	}
	h := fixPasswordHandler(c, users)
	store["reset:"+vaultcrypto.SHA256Hex("tok")] = "user-1"

	rec := fixResetConfirm(t, h, "tok", pw)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "password_recently_used") {
		t.Fatalf("want 400 password_recently_used, got %d %s", rec.Code, rec.Body.String())
	}
	if wrote {
		t.Fatal("the current password was written back as a new one")
	}
}

// AUTH-4: a completed reset is proof of the mailbox, so it settles who owns an
// unverified account: the address becomes verified, any verification link a
// squatter is still holding is retired, and a pending TOTP setup is discarded.
func TestResetConfirm_VerifiesTheAddressAndRetiresWhatTheEarlierHolderLeft(t *testing.T) {
	c, store := fixMapCache()
	verified, discarded := false, false
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", EmailVerified: false}, nil
		},
		VerifyEmailFn: func(_ context.Context, _ string) error {
			verified = true
			return nil
		},
	}
	totpRepo := &mocks.MockTOTPRepo{DeleteUnverifiedByUserIDFn: func(_ context.Context, _ string) error {
		discarded = true
		return nil
	}}
	mfaSvc := service.NewMFAService(totpRepo, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{}, false)
	h := fixPasswordHandler(c, users)
	h.SetAuthService(acctMFAAuthService(t, users, c, mfaSvc, nil))

	squatter := vaultcrypto.SHA256Hex("squatters-verify-token")
	store["verify:"+squatter] = "user-1"
	store["verify_user:user-1"] = squatter
	store["reset:"+vaultcrypto.SHA256Hex("tok")] = "user-1"

	if rec := fixResetConfirm(t, h, "tok", "a-new-long-password-1"); rec.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body.String())
	}
	if !verified {
		t.Fatal("a completed reset left the address unverified")
	}
	if _, ok := store["verify:"+squatter]; ok {
		t.Fatal("the earlier verification link survived the reset")
	}
	if !discarded {
		t.Fatal("a pending TOTP setup survived the reset")
	}
}

// The address verification is not part of the reset: when it fails the reset
// still answers 200, the failure is logged, and the earlier verification link
// is retired all the same.
func TestResetConfirm_AFailedAddressVerificationIsLoggedAndTheResetStands(t *testing.T) {
	c, store := fixMapCache()
	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com", EmailVerified: false}, nil
		},
		VerifyEmailFn: func(context.Context, string) error { return fmt.Errorf("update failed") },
	}
	h := fixPasswordHandler(c, users)
	earlier := vaultcrypto.SHA256Hex("earlier-verify-token")
	store["verify:"+earlier] = "user-1"
	store["verify_user:user-1"] = earlier
	store["reset:"+vaultcrypto.SHA256Hex("tok")] = "user-1"
	logs := captureLog(t)

	if rec := fixResetConfirm(t, h, "tok", "a-new-long-password-1"); rec.Code != http.StatusOK {
		t.Fatalf("a failed address verification refused the reset: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logs.String(),
		"password: failed to mark the address verified for user user-1 after password reset: update failed") {
		t.Errorf("the failed verification was not logged: %q", logs.String())
	}
	if _, ok := store["verify:"+earlier]; ok {
		t.Error("the earlier verification link survived the reset")
	}
}

// R2-WAN-4: regeneration was a delete followed by ten inserts with nothing
// holding the two together, so two regenerations in parallel interleaved and
// left twenty valid codes. The handler now hands the whole set to the store in
// one call, which the Postgres implementation runs as one transaction under a
// per-user lock (TestBackupCodes_ReplaceAllForUser_ParallelRegenerationLeavesOneSet in
// tests/integration).
func TestBackupCodeGenerate_ReplacesTheSetInOneStoreCall(t *testing.T) {
	var replaced [][]*model.BackupCode
	repo := &mocks.MockBackupCodeRepo{
		ReplaceAllForUserFn: func(_ context.Context, userID string, codes []*model.BackupCode) error {
			replaced = append(replaced, codes)
			return nil
		},
		DeleteAllForUserFn: func(_ context.Context, _ string) error {
			t.Error("regeneration deleted the old set in a separate step")
			return nil
		},
		CreateBatchFn: func(_ context.Context, _ []*model.BackupCode) error {
			t.Error("regeneration inserted a code outside the replacing call")
			return nil
		},
	}
	h := NewBackupCodeHandler(repo, []byte("backup-hmac-key-backup-hmac-key!"), nil, false)

	req := setAuthContext(httptest.NewRequest(http.MethodPost, "/auth/2fa/backup-codes", nil), "user-1")
	rec := httptest.NewRecorder()
	h.Generate(rec, req)

	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("generate: %d %s", rec.Code, rec.Body.String())
	}
	if len(replaced) != 1 || len(replaced[0]) != 10 {
		t.Fatalf("want one replacing call carrying 10 codes, got %d calls", len(replaced))
	}
}

// R5-AUTH-3: the durable second-factor lock was advanced by a miss made with
// a plain access token, so whoever held a copied session (and not the
// password) could lock the owner's second factor. Only a challenge-token miss
// advances it now; a session miss is still refused and still audited, and a
// step-up TOTP verify on a session keeps working.
func TestSecondFactorLock_OnlyAChallengeTokenAdvancesIt(t *testing.T) {
	masterKey := make([]byte, 32)
	row, code := fixTOTPRow(t, masterKey, true, time.Now())
	totpRepo := &mocks.MockTOTPRepo{
		GetByUserIDFn:  func(_ context.Context, _ string) (*model.TOTPSecret, error) { return row, nil },
		MarkVerifiedFn: func(context.Context, string) error { return nil },
	}
	verify := func(t *testing.T, h *TOTPHandler, c string, asChallenge bool, jti string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/auth/2fa/totp/verify", jsonBody(t, map[string]string{"code": c}))
		req.RemoteAddr = "203.0.113.7:5000"
		if asChallenge {
			req = acctChallengeRequest(req, "user-1", jti)
		} else {
			req = setAuthContextWithJTI(req, "user-1", jti)
		}
		rec := httptest.NewRecorder()
		h.Verify(rec, req)
		return rec
	}

	c := &mocks.MockCache{}
	svc := acctMFAAuthService(t, fixUsers(), c, nil, nil)
	lockouts := &mocks.MockMFALockoutRepo{}
	svc.SetMFALockouts(lockouts)
	h := NewTOTPHandler(totpRepo, masterKey, "VaultTest", c, svc, false)

	wrong := "000000"
	if wrong == code {
		wrong = "111111"
	}
	for i := range 12 {
		if rec := verify(t, h, wrong, false, fmt.Sprintf("bearer-%d", i)); rec.Code != http.StatusUnauthorized {
			t.Fatalf("session miss %d = %d %s, want 401", i, rec.Code, rec.Body.String())
		}
	}
	if got, _ := lockouts.Get(context.Background(), "user-1"); got != nil && got.FailedCount != 0 {
		t.Fatalf("twelve misses on an access token advanced the durable lock to %d", got.FailedCount)
	}

	if rec := verify(t, h, wrong, true, "chal-1"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("challenge miss = %d, want 401", rec.Code)
	}
	if got, _ := lockouts.Get(context.Background(), "user-1"); got == nil || got.FailedCount != 1 {
		t.Fatalf("a challenge-token miss was not counted toward the durable lock: %+v", got)
	}
}
