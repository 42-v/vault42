package service

import (
	"context"
	"log"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/deferwork"
	vaultemail "github.com/42-v/vault42/internal/email"
	"github.com/42-v/vault42/internal/repository"
)

// The durable second-factor lock.
//
// What it replaces. Every bound on second-factor guessing was a cache key with
// a TTL: lockoutThreshold per (account, source) and distributedLockoutThreshold
// per account in lockoutDuration, and five verifies per subject in five minutes
// at the router. Each lifts on its own, so a caller holding the password could
// guess a six-digit code 1,440 times a day for as long as they liked. Nothing
// ever disabled the authenticator and nothing told the owner. NIST SP 800-63B-4
// 3.2.2 limits CONSECUTIVE failures, and a counter that expires cannot count
// those.
//
// How it works. auth.mfa_lockouts (migration 049) holds one count per account
// of consecutive failed TOTP, backup-code and email-code verifications. A
// successful one of those clears it; time does not. Every mfaLockStep failures
// the account's guessable second factors are locked for the next duration in
// mfaLockTiers, and at mfaHardLockThreshold they are locked until the account
// holder completes a mailed password reset or an operator clears the row.
//
// Who can advance it. Only a failed second-factor verification made with a
// challenge token does, and a challenge token exists only after the first
// factor was proven. The verify routes also accept an access token (TOTP
// enrolment confirms with one); a miss on one of those is recorded by
// RecordSessionMFAFailure and never reaches this count, or a copied session
// could lock the owner's second factor without the password (R5-AUTH-3). A wrong password never reaches this counter. That is the
// property the design turns on: the address-only attacker can already hold
// password login shut for lockoutDuration at a time (distributedLockoutThreshold
// wrong passwords from ten addresses), and this lock gives them nothing further,
// because they cannot produce a single second-factor failure.
//
// Who is left. A caller who holds the password. They could already keep the
// owner out of the second step for as long as they kept sending five junk
// verifies every five minutes into the subject-keyed limiter, at no cost and
// with no trace the owner would see. Reaching the terminal lock costs them
// fifty requests spread over more than a day of escalating waits, mails the
// owner at the first step and at the last, and ends in the remedy that is
// correct for an account whose password is known to someone else: the owner
// resets it from their mailbox, which lifts the lock and takes the password
// away from the attacker in the same move.
//
// WebAuthn is outside it in both directions. An assertion is a signature over a
// server-chosen challenge, with no guessing budget to cap (internal/server
// says the same about its rate limit), so a failed ceremony is not counted, a
// locked account can still sign in with a passkey, and a passkey login does not
// clear the count: the owner using their passkey every morning must not hand
// the person guessing their TOTP a fresh budget every morning.
const (
	// mfaLockStep is how many further failures earn the next temporary lock.
	mfaLockStep = 10
	// mfaHardLockThreshold is the count of consecutive failures at which the
	// lock stops lifting on its own. Half the 100 that 63B-4 3.2.2 allows.
	mfaHardLockThreshold = 50
	// mfaResetUnlockLimit is how many times a mailed reset link may lift the
	// terminal lock between two successful second factors.
	//
	// A reset proves the mailbox, not the authenticator. Left unlimited, a
	// caller holding the mailbox and the password would buy mfaLockStep fresh
	// guesses at an enrolled TOTP with every reset, which is the unbounded
	// guessing this lock exists to end, only slower. Two covers the owner who is
	// locked out by someone else, resets, and is attacked again before they
	// next sign in; past that the pattern is no longer one a mailbox should be
	// able to wave through, and an operator clears it.
	mfaResetUnlockLimit = 2
)

// mfaLockTiers are the temporary locks earned at 10, 20, 30 and 40 consecutive
// failures. A variable, not a constant, so a test that has to walk the whole
// ladder does not have to spend the real day.
var mfaLockTiers = []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 24 * time.Hour}

// mfaLockUntil is the temporary lock a count of consecutive failures has
// earned, or the zero time for none. The terminal lock is not expressed here:
// it has no end, and SecondFactorLock derives it from the count.
func mfaLockUntil(failedCount int, now time.Time) time.Time {
	if failedCount <= 0 || failedCount%mfaLockStep != 0 || failedCount >= mfaHardLockThreshold {
		return time.Time{}
	}
	tier := failedCount/mfaLockStep - 1
	if tier >= len(mfaLockTiers) {
		tier = len(mfaLockTiers) - 1
	}
	return now.Add(mfaLockTiers[tier])
}

// SecondFactorLockState is the durable lock standing against an account's
// guessable second factors.
type SecondFactorLockState struct {
	// Locked is true while TOTP, backup-code and email-code verification are
	// refused for the account.
	Locked bool
	// Terminal is true when the lock will not lift on its own: the account
	// holder completes a password reset from their mailbox, or an operator
	// clears it.
	Terminal bool
	// RetryAfter is how long a temporary lock has left. Zero for a terminal one.
	RetryAfter time.Duration
}

// SetMFALockouts attaches the durable second-factor lockout store. Without one
// the lock is off and only the expiring cache counters bound guessing, which is
// the pre-049 behaviour; production wiring always passes one.
func (s *AuthService) SetMFALockouts(r repository.MFALockoutRepository) {
	s.mfaLockouts = r
}

// SecondFactorLock reports the durable lock on the account's guessable second
// factors. The TOTP, backup-code and email-code verify handlers consult it
// before looking at a code.
//
// Fails closed. A store that cannot answer is reported as a short temporary
// lock, because the alternative is that a database fault quietly restores the
// unbounded guessing the store exists to end.
func (s *AuthService) SecondFactorLock(ctx context.Context, userID string) SecondFactorLockState {
	if s.mfaLockouts == nil {
		return SecondFactorLockState{}
	}
	row, err := s.mfaLockouts.Get(ctx, userID)
	if err != nil {
		log.Printf("auth: second-factor lockout state unavailable for %s (refusing): %v", userID, err)
		return SecondFactorLockState{Locked: true, RetryAfter: time.Minute}
	}
	if row == nil {
		return SecondFactorLockState{}
	}
	if row.FailedCount >= mfaHardLockThreshold {
		return SecondFactorLockState{Locked: true, Terminal: true}
	}
	if row.LockedUntil != nil {
		if left := time.Until(*row.LockedUntil); left > 0 {
			return SecondFactorLockState{Locked: true, RetryAfter: left}
		}
	}
	return SecondFactorLockState{}
}

// recordSecondFactorFailure advances the durable count and, when the new count
// engages a lock, records it and tells the account holder.
//
// The mail is the part an expiring counter never had. The person failing these
// checks has already proven the password, so either the owner is locked out of
// their own authenticator and needs to know how to get back in, or someone else
// knows their password and they need to know that more.
func (s *AuthService) recordSecondFactorFailure(ctx context.Context, userID, ip, ua string) {
	if s.mfaLockouts == nil {
		return
	}
	now := time.Now()
	row, err := s.mfaLockouts.RecordFailure(ctx, userID, now, func(n int) time.Time { return mfaLockUntil(n, now) })
	if err != nil {
		// Not fatal to the request: the guess was already refused. It is logged
		// because a count that cannot be written is a lock that will not engage.
		log.Printf("auth: failed to record second-factor failure for %s: %v", userID, err)
		return
	}
	terminal := row.FailedCount >= mfaHardLockThreshold
	if !terminal && (row.LockedUntil == nil || row.FailedCount%mfaLockStep != 0) {
		return
	}
	meta := map[string]interface{}{"reason": "mfa_locked", "failed_count": row.FailedCount, "terminal": terminal}
	if !terminal {
		meta["until"] = row.LockedUntil.UTC().Format(time.RFC3339)
	}
	if s.auditLog != nil {
		s.auditLog.Log(ctx, audit.LoginFailure, userID, "", ip, ua, "", "", meta) // #nosec G104 -- audit is best-effort
	}
	// Mailed at the first step and at the terminal one, not at every step in
	// between: the first is the warning, the last is the instruction.
	if (row.FailedCount == mfaHardLockThreshold || row.FailedCount == mfaLockStep) && s.emailSender != nil {
		app := vaultemail.AppFromContext(ctx)
		deferwork.Go(func(ctx context.Context) {
			user, err := s.users.GetByID(ctx, userID)
			if err != nil || user == nil || user.Deleted {
				return
			}
			// Email is best-effort.
			_ = s.emailMailer().Send(ctx, app, vaultemail.TemplateAccountLocked, user.Email, vaultemail.TemplateData{IP: ip})
		})
	}
}

// clearSecondFactorFailures forgets the count once a guessable second factor
// has been proven. Best-effort: a row that survives a success only makes the
// next lock arrive sooner.
func (s *AuthService) clearSecondFactorFailures(ctx context.Context, userID string) {
	if s.mfaLockouts == nil {
		return
	}
	if err := s.mfaLockouts.Clear(ctx, userID); err != nil {
		log.Printf("auth: failed to clear second-factor failures for %s: %v", userID, err)
	}
}

// LiftSecondFactorLockAfterReset is called once a mailed password-reset link
// has been confirmed, and lifts a lock standing against the account's second
// factors.
//
// The reset is the account holder's way out because it answers the two cases a
// lock can mean. If they locked themselves out, it lets them try again. If
// someone who knows their password did, the reset has just replaced that
// password, so the person who was guessing cannot get another challenge to
// guess against.
//
// It does not forget the failures. The count is lowered to one step short of
// the terminal lock rather than to zero, so what a reset buys is mfaLockStep
// more attempts, and it buys them at most mfaResetUnlockLimit times before a
// successful second factor: see that constant for the caller this is aimed at.
// A count below that line is left as it is; only the temporary lock is lifted.
//
// It reports whether the account's second factors are usable afterwards. False
// means the limit is spent and an operator has to clear the lock.
func (s *AuthService) LiftSecondFactorLockAfterReset(ctx context.Context, userID string) bool {
	if s.mfaLockouts == nil {
		return true
	}
	row, err := s.mfaLockouts.Get(ctx, userID)
	if err != nil {
		log.Printf("auth: second-factor lockout state unavailable for %s after password reset: %v", userID, err)
		return false
	}
	if row == nil {
		return true
	}
	locked := row.FailedCount >= mfaHardLockThreshold || (row.LockedUntil != nil && time.Now().Before(*row.LockedUntil))
	if !locked {
		return true
	}
	ok, err := s.mfaLockouts.ResetUnlock(ctx, userID, mfaHardLockThreshold-mfaLockStep, mfaResetUnlockLimit)
	if err != nil {
		log.Printf("auth: failed to lift the second-factor lock for %s after password reset: %v", userID, err)
		return false
	}
	if s.auditLog != nil {
		action := "mfa_lock_lifted"
		if !ok {
			action = "mfa_lock_kept"
		}
		s.auditLog.Log(ctx, audit.PasswordReset, userID, "", "", "", "", "", // #nosec G104 -- audit is best-effort
			map[string]interface{}{"action": action, "reset_unlocks": row.ResetUnlocks})
	}
	return ok
}
