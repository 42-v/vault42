package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// mapCache backs a MockCache with a real map, for the tests below whose
// subject is which key a value was written under and whether a later read
// finds it. The hook-style mock answers "not found" to everything, which makes
// every binding look correct.
type mapCache struct {
	mu sync.Mutex
	m  map[string]string
}

func newMapCache() (*mocks.MockCache, *mapCache) {
	mc := &mapCache{m: map[string]string{}}
	return &mocks.MockCache{
		GetFn: func(_ context.Context, key string) (string, error) {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			v, ok := mc.m[key]
			if !ok {
				return "", cache.ErrNotFound
			}
			return v, nil
		},
		SetFn: func(_ context.Context, key, value string, _ time.Duration) error {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			mc.m[key] = value
			return nil
		},
		DeleteFn: func(_ context.Context, key string) error {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			delete(mc.m, key)
			return nil
		},
		GetAndDeleteFn: func(_ context.Context, key string) (string, error) {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			v, ok := mc.m[key]
			if !ok {
				return "", cache.ErrNotFound
			}
			delete(mc.m, key)
			return v, nil
		},
		SetIfNotExistsFn: func(_ context.Context, key, value string, _ time.Duration) (bool, error) {
			mc.mu.Lock()
			defer mc.mu.Unlock()
			if _, ok := mc.m[key]; ok {
				return false, nil
			}
			mc.m[key] = value
			return true, nil
		},
	}, mc
}

func (mc *mapCache) keysWithPrefix(prefix string) []string {
	mc.mu.Lock()
	defer mc.mu.Unlock()
	var out []string
	for k := range mc.m {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	return out
}

// emailOTPService is a service that mails codes into sent, with MFA required
// or optional as given.
func emailOTPService(t *testing.T, required bool, edit func(*mockAuthOpts)) (*AuthService, *mapCache, *atomic.Int32) {
	t.Helper()
	mc, store := newMapCache()
	var sent atomic.Int32
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.cache = mc
		o.mfaSvc = NewMFAService(&mocks.MockTOTPRepo{}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{}, required)
		o.emailSender.SendFn = func(context.Context, string, string, string, string) error {
			sent.Add(1)
			return nil
		}
		if edit != nil {
			edit(o)
		}
	})
	svc.hmacSecret = []byte("test-email-otp-hmac-secret")
	return svc, store, &sent
}

// A mailed code completes the login it was minted for, so a request that names
// no challenge is refused and nothing is mailed or stored.
func TestEmailOTP_NotSentWithoutAChallenge(t *testing.T) {
	svc, store, sent := emailOTPService(t, true, nil)

	err := svc.SendEmailOTP(context.Background(), "user-1", "user@example.com", "")

	if !errors.Is(err, ErrEmailOTPNotAllowed) {
		t.Fatalf("err = %v, want ErrEmailOTPNotAllowed", err)
	}
	if sent.Load() != 0 || len(store.keysWithPrefix("email_otp:")) != 0 {
		t.Fatalf("mailed %d code(s), stored %v, for no challenge", sent.Load(), store.keysWithPrefix("email_otp:"))
	}
}

// With MFA optional the code is only the first-login mailbox proof, decided on
// the account row. A row that cannot be read refuses, whatever came back with
// the error; the same row read cleanly is mailed a code.
func TestEmailOTP_OptionalMFARefusesWhenTheAccountCannotBeRead(t *testing.T) {
	for name, readErr := range map[string]error{"read failed": errors.New("database unavailable"), "read ok": nil} {
		t.Run(name, func(t *testing.T) {
			svc, _, sent := emailOTPService(t, false, func(o *mockAuthOpts) {
				o.userRepo.GetByIDFn = func(_ context.Context, id string) (*model.User, error) {
					return &model.User{ID: id, Email: "user@example.com"}, readErr
				}
			})

			err := svc.SendEmailOTP(context.Background(), "user-1", "user@example.com", "challenge-A")

			if readErr != nil {
				if !errors.Is(err, ErrEmailOTPNotAllowed) || sent.Load() != 0 {
					t.Fatalf("err = %v, sent = %d; want a refusal and no mail", err, sent.Load())
				}
				return
			}
			if err != nil || sent.Load() != 1 {
				t.Fatalf("err = %v, sent = %d; want the mailbox proof mailed", err, sent.Load())
			}
		})
	}
}

// AUTH-1: the mailed code belonged to the user, not to the login that asked
// for it. Any challenge token for the account could redeem a code mailed for a
// different challenge, so a code read off one login completed another.
func TestEmailOTP_CodeIsBoundToTheChallengeThatRequestedIt(t *testing.T) {
	hmacSecret := []byte("test-email-otp-hmac-secret")
	mc, store := newMapCache()
	var mailed string
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.cache = mc
		o.mfaSvc = NewMFAService(&mocks.MockTOTPRepo{}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{}, true)
		o.emailSender.SendFn = func(_ context.Context, _, _, _, text string) error {
			mailed = text
			return nil
		}
	})
	svc.hmacSecret = hmacSecret
	ctx := context.Background()

	if err := svc.SendEmailOTP(ctx, "user-1", "user@example.com", "challenge-A"); err != nil {
		t.Fatalf("SendEmailOTP: %v", err)
	}
	keys := store.keysWithPrefix("email_otp:")
	if len(keys) != 1 || keys[0] != "email_otp:user-1:challenge-A" {
		t.Fatalf("the code must be stored under its challenge, got keys %v", keys)
	}
	code := sixDigits(mailed)
	if code == "" {
		t.Fatalf("no six-digit code in the mailed body: %q", mailed)
	}

	// The right code, presented on a different challenge of the same account.
	if err := svc.VerifyEmailOTP(ctx, "user-1", "challenge-B", code); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("a code mailed for challenge A was accepted on challenge B: err=%v", err)
	}
	// A token with no jti has no challenge to be bound to.
	if err := svc.VerifyEmailOTP(ctx, "user-1", "", code); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("a code was accepted with no challenge id: err=%v", err)
	}
	// The refusals above must not have burned it for the rightful challenge.
	if err := svc.VerifyEmailOTP(ctx, "user-1", "challenge-A", code); err != nil {
		t.Fatalf("the code was refused on its own challenge: %v", err)
	}
}

func sixDigits(s string) string {
	run := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			run++
			if run == 6 && (i+1 == len(s) || s[i+1] < '0' || s[i+1] > '9') {
				return s[i-5 : i+1]
			}
		} else {
			run = 0
		}
	}
	return ""
}

func lockoutAuthService(t *testing.T) (*AuthService, *mocks.MockMFALockoutRepo) {
	t.Helper()
	svc, _ := newMockAuthService(t)
	repo := &mocks.MockMFALockoutRepo{}
	svc.SetMFALockouts(repo)
	return svc, repo
}

// AUTH-2 / R3-SPEC F5, F6: second-factor guessing was only ever slowed. The
// counters lived in the cache with a 15-minute window, so 1,440 guesses a day
// went on for as long as the attacker cared to keep going.
func TestSecondFactorLock_EscalatesAndThenStopsForGood(t *testing.T) {
	svc, _ := lockoutAuthService(t)
	ctx := context.Background()

	for i := 1; i < mfaLockStep; i++ {
		svc.RecordMFAFailure(ctx, "user-1", "203.0.113.7", "UA")
		if st := svc.SecondFactorLock(ctx, "user-1"); st.Locked {
			t.Fatalf("locked after %d failures, before the first step of %d", i, mfaLockStep)
		}
	}
	svc.RecordMFAFailure(ctx, "user-1", "203.0.113.7", "UA")
	first := svc.SecondFactorLock(ctx, "user-1")
	if !first.Locked || first.Terminal {
		t.Fatalf("after %d failures want a temporary lock, got %+v", mfaLockStep, first)
	}
	if first.RetryAfter <= 0 || first.RetryAfter > mfaLockTiers[0] {
		t.Fatalf("first lock should last at most %v, got %v", mfaLockTiers[0], first.RetryAfter)
	}

	// Each further step is longer than the one before.
	now := time.Now()
	prev := time.Duration(0)
	for n := mfaLockStep; n < mfaHardLockThreshold; n += mfaLockStep {
		d := mfaLockUntil(n, now).Sub(now)
		if d <= prev {
			t.Fatalf("lock at %d failures (%v) is not longer than the previous step (%v)", n, d, prev)
		}
		prev = d
	}
	if !mfaLockUntil(mfaLockStep+1, now).IsZero() {
		t.Fatal("a failure between steps must not start a new lock")
	}

	for i := mfaLockStep; i < mfaHardLockThreshold; i++ {
		svc.RecordMFAFailure(ctx, "user-1", "203.0.113.7", "UA")
	}
	last := svc.SecondFactorLock(ctx, "user-1")
	if !last.Locked || !last.Terminal {
		t.Fatalf("after %d failures want the terminal lock, got %+v", mfaHardLockThreshold, last)
	}
	// Another account is untouched.
	if st := svc.SecondFactorLock(ctx, "user-2"); st.Locked {
		t.Fatalf("the lock leaked to another account: %+v", st)
	}
}

// The lock must not be a cheaper way to deny service than the one that already
// exists. Somebody who knows only the e-mail address can fail password logins
// all day; those must never reach the second-factor count, or the owner would
// be shut out of their authenticator by a stranger.
func TestSecondFactorLock_WrongPasswordsNeverAdvanceIt(t *testing.T) {
	hash := validPasswordHash(t)
	svc, o := newMockAuthService(t)
	repo := &mocks.MockMFALockoutRepo{}
	svc.SetMFALockouts(repo)
	o.userRepo.GetByEmailFn = func(_ context.Context, _ string) (*model.User, error) {
		return &model.User{ID: "user-1", Email: "owner@example.com", PasswordHash: hash, EmailVerified: true}, nil
	}
	ctx := context.Background()

	for i := 0; i < mfaHardLockThreshold+10; i++ {
		if _, err := svc.Login(ctx, LoginInput{Email: "owner@example.com", Password: "wrong-password-wrong-password"}, "198.51.100.9", "UA"); err == nil {
			t.Fatal("a wrong password logged in")
		}
	}
	row, err := repo.Get(ctx, "user-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if row != nil {
		t.Fatalf("wrong passwords advanced the second-factor count to %d", row.FailedCount)
	}
	if st := svc.SecondFactorLock(ctx, "user-1"); st.Locked {
		t.Fatalf("wrong passwords locked the second factor: %+v", st)
	}
}

// A password-reset link lifts the lock, because the owner needs a way back
// that does not depend on an operator. It must not be an unlimited way back,
// or whoever reads the mailbox has the 1,440-a-day loop again with one extra
// request per round.
func TestSecondFactorLock_ResetLinkLiftsItOnlyAFewTimes(t *testing.T) {
	svc, repo := lockoutAuthService(t)
	ctx := context.Background()
	fill := func() {
		for i := 0; i < mfaHardLockThreshold; i++ {
			svc.RecordMFAFailure(ctx, "user-1", "203.0.113.7", "UA")
		}
		if st := svc.SecondFactorLock(ctx, "user-1"); !st.Terminal {
			t.Fatalf("setup: expected the terminal lock, got %+v", st)
		}
	}

	for round := 1; round <= mfaResetUnlockLimit; round++ {
		fill()
		if !svc.LiftSecondFactorLockAfterReset(ctx, "user-1") {
			t.Fatalf("reset %d of %d did not lift the lock", round, mfaResetUnlockLimit)
		}
		if st := svc.SecondFactorLock(ctx, "user-1"); st.Locked {
			t.Fatalf("still locked after reset %d: %+v", round, st)
		}
		row, _ := repo.Get(ctx, "user-1")
		if row == nil || row.FailedCount != mfaHardLockThreshold-mfaLockStep {
			t.Fatalf("a reset should leave one step of attempts, got row %+v", row)
		}
	}
	fill()
	if svc.LiftSecondFactorLockAfterReset(ctx, "user-1") {
		t.Fatalf("reset %d lifted the lock; the limit is %d", mfaResetUnlockLimit+1, mfaResetUnlockLimit)
	}
	if st := svc.SecondFactorLock(ctx, "user-1"); !st.Terminal {
		t.Fatalf("lock should hold after the limit, got %+v", st)
	}
}

// A count past the last configured tier earns the longest tier, not an index
// past the end of the table.
func TestMFALockUntil_PastTheLastTierHoldsTheLongest(t *testing.T) {
	saved := mfaLockTiers
	t.Cleanup(func() { mfaLockTiers = saved })
	mfaLockTiers = []time.Duration{time.Minute, time.Hour}
	now := time.Now()

	for _, n := range []int{3 * mfaLockStep, 4 * mfaLockStep} {
		if got := mfaLockUntil(n, now); !got.Equal(now.Add(time.Hour)) {
			t.Errorf("mfaLockUntil(%d) = %v, want the last tier %v", n, got, now.Add(time.Hour))
		}
	}
}

// A failure the store cannot record is logged: it is a lock that will not engage.
func TestSecondFactorLock_AFailureThatCannotBeRecordedIsLogged(t *testing.T) {
	svc, repo := lockoutAuthService(t)
	repo.Err = errors.New("db down")
	logs := captureServiceLog(t)

	svc.recordSecondFactorFailure(context.Background(), "user-1", "203.0.113.7", "UA")

	if want := "auth: failed to record second-factor failure for user-1: db down"; !strings.Contains(logs.String(), want) {
		t.Fatalf("log does not carry %q: %q", want, logs.String())
	}
}

// The lock mail goes to the account's address only when the account can be read
// and is not erased.
func TestSecondFactorLock_TheLockMailSkipsAnAccountItCannotUse(t *testing.T) {
	for name, tc := range map[string]struct {
		user   *model.User
		err    error
		mailed bool
	}{
		"live":        {user: &model.User{ID: "user-1", Email: "owner@example.com"}, mailed: true},
		"read failed": {user: &model.User{ID: "user-1", Email: "owner@example.com"}, err: errors.New("db down")},
		"erased":      {user: &model.User{ID: "user-1", Email: "owner@example.com", Deleted: true}},
	} {
		t.Run(name, func(t *testing.T) {
			looked := make(chan struct{}, 1)
			mailed := make(chan string, 1)
			svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
				o.userRepo.GetByIDFn = func(context.Context, string) (*model.User, error) {
					looked <- struct{}{}
					return tc.user, tc.err
				}
				o.emailSender.SendFn = func(_ context.Context, to, _, _, _ string) error {
					mailed <- to
					return nil
				}
			})
			svc.SetMFALockouts(&mocks.MockMFALockoutRepo{})
			ctx := context.Background()

			for i := 0; i < mfaLockStep; i++ {
				svc.recordSecondFactorFailure(ctx, "user-1", "203.0.113.7", "UA")
			}

			select {
			case <-looked:
			case <-time.After(5 * time.Second):
				t.Fatal("the lock mail never looked the account up")
			}
			select {
			case to := <-mailed:
				if !tc.mailed {
					t.Fatalf("mailed %s", to)
				}
			case <-time.After(300 * time.Millisecond):
				if tc.mailed {
					t.Fatal("the live account was not mailed")
				}
			}
		})
	}
}

// A count that cannot be cleared after a proven factor is logged.
func TestSecondFactorLock_AClearThatFailsIsLogged(t *testing.T) {
	svc, repo := lockoutAuthService(t)
	repo.Err = errors.New("db down")
	logs := captureServiceLog(t)

	svc.clearSecondFactorFailures(context.Background(), "user-1")

	if want := "auth: failed to clear second-factor failures for user-1: db down"; !strings.Contains(logs.String(), want) {
		t.Fatalf("log does not carry %q: %q", want, logs.String())
	}
}

// unlockRefusingLockouts is a lockout store whose reset unlock fails.
type unlockRefusingLockouts struct{ *mocks.MockMFALockoutRepo }

func (unlockRefusingLockouts) ResetUnlock(context.Context, string, int, int) (bool, error) {
	return false, errors.New("update failed")
}

// A reset with no lock standing spends nothing: no unlock is used and nothing
// is audited. An unlock the store refused is logged, reported as not lifted and
// not audited as a kept lock.
func TestLiftSecondFactorLockAfterReset_SpendsNothingAndReportsAFailure(t *testing.T) {
	newSvc := func(t *testing.T) (*AuthService, *atomic.Int32) {
		var audited atomic.Int32
		svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
			o.auditRepo.InsertFn = func(_ context.Context, e *model.AuditEntry) error {
				if e.EventType == audit.PasswordReset {
					audited.Add(1)
				}
				return nil
			}
		})
		return svc, &audited
	}
	ctx := context.Background()

	t.Run("no row", func(t *testing.T) {
		svc, audited := newSvc(t)
		svc.SetMFALockouts(&mocks.MockMFALockoutRepo{})
		if !svc.LiftSecondFactorLockAfterReset(ctx, "user-1") || audited.Load() != 0 {
			t.Fatalf("want usable and unaudited, audited %d", audited.Load())
		}
	})
	t.Run("count below a lock", func(t *testing.T) {
		svc, audited := newSvc(t)
		repo := &mocks.MockMFALockoutRepo{}
		svc.SetMFALockouts(repo)
		for i := 0; i < 3; i++ {
			svc.recordSecondFactorFailure(ctx, "user-1", "203.0.113.7", "UA")
		}
		if !svc.LiftSecondFactorLockAfterReset(ctx, "user-1") || audited.Load() != 0 {
			t.Fatalf("want usable and unaudited, audited %d", audited.Load())
		}
		if row, _ := repo.Get(ctx, "user-1"); row == nil || row.FailedCount != 3 || row.ResetUnlocks != 0 {
			t.Fatalf("a reset with no lock standing changed the row: %+v", row)
		}
	})
	t.Run("unlock refused", func(t *testing.T) {
		svc, audited := newSvc(t)
		repo := &mocks.MockMFALockoutRepo{}
		svc.SetMFALockouts(unlockRefusingLockouts{repo})
		for i := 0; i < mfaHardLockThreshold; i++ {
			svc.recordSecondFactorFailure(ctx, "user-1", "203.0.113.7", "UA")
		}
		audited.Store(0)
		logs := captureServiceLog(t)
		if svc.LiftSecondFactorLockAfterReset(ctx, "user-1") {
			t.Fatal("a refused unlock reported the factors usable")
		}
		if want := "auth: failed to lift the second-factor lock for user-1 after password reset: update failed"; !strings.Contains(logs.String(), want) {
			t.Fatalf("log does not carry %q: %q", want, logs.String())
		}
		if audited.Load() != 0 {
			t.Fatal("a refused unlock was audited as a decision")
		}
	})
}

// A store that cannot answer is treated as a lock. Failing open here would
// make "take the lockout table away" the bypass.
func TestSecondFactorLock_FailsClosedWhenTheStoreIsUnavailable(t *testing.T) {
	svc, repo := lockoutAuthService(t)
	repo.Err = errors.New("db down")
	st := svc.SecondFactorLock(context.Background(), "user-1")
	if !st.Locked || st.Terminal {
		t.Fatalf("want a temporary refusal on store error, got %+v", st)
	}
	if svc.LiftSecondFactorLockAfterReset(context.Background(), "user-1") {
		t.Fatal("a reset reported the lock lifted while the store was down")
	}
}

// AUTH-4 / R2-FLOW-3 / R3-BLIND: whoever registered an address first kept the
// password on it. The real owner's later registration was refused, and the
// verification link they eventually followed activated an account that a
// stranger could sign in to.
func TestRegister_SecondRegistrationReplacesAnUnverifiedOne(t *testing.T) {
	mc, store := newMapCache()
	var storedHash string
	var historyCleared, updated bool
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.cache = mc
		o.userRepo.GetByEmailFn = func(_ context.Context, _ string) (*model.User, error) {
			return &model.User{ID: "pending-1", Email: "owner@example.com", DisplayName: "Squatter"}, nil
		}
		o.userRepo.UpdatePasswordFn = func(_ context.Context, id, hash string) error {
			if id != "pending-1" {
				t.Errorf("password written to %q", id)
			}
			storedHash = hash
			return nil
		}
		o.userRepo.UpdateFn = func(_ context.Context, u *model.User) error {
			updated = u.DisplayName == "Owner"
			return nil
		}
		o.pwHistory.DeleteAllForUserFn = func(_ context.Context, _ string) error {
			historyCleared = true
			return nil
		}
	})
	ctx := context.Background()
	// The squatter's outstanding verification link.
	svc.sendVerificationEmail(ctx, "owner@example.com", "pending-1", "", "")
	before := store.keysWithPrefix("verify:")
	if len(before) != 1 {
		t.Fatalf("setup: want one verification token, got %v", before)
	}

	res, err := svc.Register(ctx, RegisterInput{
		Email: "owner@example.com", Password: "the-owners-own-long-password", DisplayName: "Owner",
	}, "203.0.113.7")
	if err != nil {
		t.Fatalf("re-registration over an unverified account was refused: %v", err)
	}
	if res == nil || res.UserID != "pending-1" {
		t.Fatalf("want the same account back, got %+v", res)
	}
	if storedHash == "" {
		t.Fatal("the earlier registrant's password was kept")
	}
	if ok, _ := vaultcrypto.VerifyPassword("the-owners-own-long-password", storedHash); !ok {
		t.Fatal("the stored hash is not the new registrant's password")
	}
	if !historyCleared || !updated {
		t.Fatalf("earlier registrant's data kept: historyCleared=%v profileReplaced=%v", historyCleared, updated)
	}
	if _, err := mc.Get(ctx, before[0]); !errors.Is(err, cache.ErrNotFound) {
		t.Fatal("the verification link mailed for the earlier registration still resolves")
	}
}

// An account that has signed in, or whose address is verified, is somebody's.
// Registration must keep refusing it.
func TestRegister_ReplacementIsLimitedToPendingAccounts(t *testing.T) {
	now := time.Now()
	cases := map[string]*model.User{
		"verified":      {ID: "u", EmailVerified: true},
		"has_signed_in": {ID: "u", LastLoginAt: &now},
		"banned":        {ID: "u", Banned: true},
		"deleted":       {ID: "u", Deleted: true},
	}
	for name, existing := range cases {
		t.Run(name, func(t *testing.T) {
			svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
				o.userRepo.GetByEmailFn = func(_ context.Context, _ string) (*model.User, error) {
					return existing, nil
				}
				o.userRepo.UpdatePasswordFn = func(_ context.Context, _, _ string) error {
					t.Error("registration overwrote the password of an account that is not pending")
					return nil
				}
			})
			_, err := svc.Register(context.Background(), RegisterInput{
				Email: "owner@example.com", Password: "correct-horse-battery-staple",
			}, "203.0.113.7")
			if !errors.Is(err, ErrEmailTaken) {
				t.Fatalf("want ErrEmailTaken, got %v", err)
			}
		})
	}
}

// With VAULT_MFA_REQUIRED=false nothing between registration and the first
// session ever asked for proof of the mailbox, so a squatter who registered
// first could sign in the moment the owner verified. The first login of an
// account now ends in a mailed-code challenge regardless of that setting.
func TestLogin_FirstLoginOwesAMailedCodeWhenMFAIsNotRequired(t *testing.T) {
	hash := validPasswordHash(t)
	mc, _ := newMapCache()
	user := &model.User{ID: "user-1", Email: "owner@example.com", PasswordHash: hash, EmailVerified: true}
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.cache = mc
		o.mfaSvc = NewMFAService(&mocks.MockTOTPRepo{}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{}, false)
		o.userRepo.GetByEmailFn = func(_ context.Context, _ string) (*model.User, error) {
			cp := *user
			return &cp, nil
		}
	})
	ctx := context.Background()
	in := LoginInput{Email: "owner@example.com", Password: "correct-horse-battery-staple"}

	res, err := svc.Login(ctx, in, "203.0.113.7", "UA")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !res.Requires2FA || res.AccessToken != "" {
		t.Fatalf("a never-used account got a session on the password alone: %+v", res)
	}
	if len(res.AvailableMethods) != 1 || res.AvailableMethods[0] != "email_otp" {
		t.Fatalf("want an email_otp challenge, got %v", res.AvailableMethods)
	}

	// Once it has signed in the deployment's choice applies again.
	seen := time.Now()
	user.LastLoginAt = &seen
	res, err = svc.Login(ctx, in, "203.0.113.7", "UA")
	if err != nil {
		t.Fatalf("second Login: %v", err)
	}
	if res.Requires2FA || res.AccessToken == "" {
		t.Fatalf("an account that has signed in before was challenged with MFA off: %+v", res)
	}
}

// Only the newest verification link is live. An attacker who registered first
// holds a link too; it must stop working when a newer one is mailed.
func TestVerificationLink_OnlyTheNewestIsCurrent(t *testing.T) {
	mc, store := newMapCache()
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) { o.cache = mc })
	ctx := context.Background()

	svc.sendVerificationEmail(ctx, "owner@example.com", "user-1", "", "")
	first := store.keysWithPrefix("verify:")
	svc.sendVerificationEmail(ctx, "owner@example.com", "user-1", "", "")
	all := store.keysWithPrefix("verify:")
	if len(first) != 1 || len(all) != 1 || all[0] == first[0] {
		t.Fatalf("want exactly one live token and a different one: first=%v now=%v", first, all)
	}
	newest := strings.TrimPrefix(all[0], "verify:")
	if !CurrentVerificationToken(ctx, mc, "user-1", newest) {
		t.Fatal("the newest link is not current")
	}
	if CurrentVerificationToken(ctx, mc, "user-1", strings.TrimPrefix(first[0], "verify:")) {
		t.Fatal("a superseded link is still current")
	}
	RetireVerificationToken(ctx, mc, "user-1")
	if got := store.keysWithPrefix("verify"); len(got) != 0 {
		t.Fatalf("retiring left %v behind", got)
	}
}

// R5-AUTH-4: the replacement read "pending", hashed, then wrote the password
// unconditionally, so a verification click landing in between left a verified
// account carrying the second registrant's password. The write is now
// conditional on the row still being pending; when it is not, the caller gets
// the taken-address answer and nothing of theirs is written.
func TestRegister_ReplacementLosesToAVerificationThatLandedFirst(t *testing.T) {
	var profileWritten bool
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.userRepo.GetByEmailFn = func(_ context.Context, _ string) (*model.User, error) {
			// What Register read: still pending.
			return &model.User{ID: "pending-1", Email: "owner@example.com"}, nil
		}
		o.userRepo.UpdatePasswordFn = func(_ context.Context, _, _ string) error {
			t.Error("the replacement wrote the password unconditionally")
			return nil
		}
		// What the row is by the time the write runs: verified.
		o.userRepo.ReplacePendingPasswordFn = func(_ context.Context, _, _ string) (bool, error) { return false, nil }
		o.userRepo.UpdateFn = func(_ context.Context, _ *model.User) error {
			profileWritten = true
			return nil
		}
	})
	_, err := svc.Register(context.Background(), RegisterInput{
		Email: "owner@example.com", Password: "a-strangers-long-password", DisplayName: "Stranger",
	}, "203.0.113.7")
	if !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("want ErrEmailTaken once the row stopped being pending, got %v", err)
	}
	if profileWritten {
		t.Fatal("the losing registration still replaced the profile")
	}
}

// R5-AUTH-7 (info). While the second factor is locked every password login
// still mailed a code that could not be redeemed; the resend route already
// refused to mail for that reason.
func TestLoginMailsNoCodeWhileTheSecondFactorIsLocked(t *testing.T) {
	mc, _ := newMapCache()
	// Every mail is recorded, under a lock: reaching the lock thresholds also
	// queues "account locked" notices on deferwork, which arrive on another
	// goroutine at any time. Counting those as codes made this test flaky and
	// racy (R6 follow-up); only mails with the code's subject are codes.
	var mu sync.Mutex
	var subjects []string
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.cache = mc
		o.mfaSvc = NewMFAService(&mocks.MockTOTPRepo{}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{}, true)
		o.emailSender.SendFn = func(_ context.Context, _, subject, _, _ string) error {
			mu.Lock()
			defer mu.Unlock()
			subjects = append(subjects, subject)
			return nil
		}
	})
	svc.hmacSecret = []byte("test-email-otp-hmac-secret")
	repo := &mocks.MockMFALockoutRepo{}
	svc.SetMFALockouts(repo)
	ctx := context.Background()

	// sendEmailOTP mails synchronously, and nothing else has been queued yet.
	svc.sendEmailOTP(context.Background(), "user-1", "user@example.com", "", "challenge-A")
	mu.Lock()
	if len(subjects) != 1 {
		mu.Unlock()
		t.Fatalf("unlocked: mails = %d, want 1", len(subjects))
	}
	codeSubject := subjects[0]
	mu.Unlock()
	codes := func() int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, s := range subjects {
			if s == codeSubject {
				n++
			}
		}
		return n
	}

	for i := 0; i < mfaHardLockThreshold; i++ {
		svc.RecordMFAFailure(ctx, "user-1", "203.0.113.7", "UA")
	}
	if !svc.SecondFactorLock(ctx, "user-1").Locked {
		t.Fatal("setup: the second factor did not lock")
	}
	svc.sendEmailOTP(context.Background(), "user-1", "user@example.com", "", "challenge-B")
	if n := codes(); n != 1 {
		t.Fatalf("a code was mailed to an account whose second factor is locked (codes mailed = %d)", n)
	}
}
