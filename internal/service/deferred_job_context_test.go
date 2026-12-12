package service

import (
	"context"
	"errors"
	"testing"

	"github.com/42-v/vault42/tests/mocks"
)

// A job's context is canceled when the pool is told to stop. Work on its own background
// context ignored that, so a stuck database or mail server held the shutdown until its
// drain deadline ran out and the job was lost anyway.
func TestRecordingASignInCountryStopsWithItsJob(t *testing.T) {
	stopped, cancel := context.WithCancel(context.Background())
	cancel()

	var seen error
	lc := &mocks.MockLoginCountryRepo{
		UpsertAndWasNewFn: func(ctx context.Context, _, _ string) (bool, bool, error) {
			seen = ctx.Err()
			return false, false, ctx.Err()
		},
	}
	svc, _ := newNotifyService(t, lc, testIPIntel(t))

	svc.notifyNewCountry(stopped, "user-1", "user@example.com", "192.0.2.50", "")

	if !errors.Is(seen, context.Canceled) {
		t.Errorf("the store saw ctx.Err() = %v, want the job's cancellation", seen)
	}
}

func TestSendingAnEmailedCodeStopsWithItsJob(t *testing.T) {
	stopped, cancel := context.WithCancel(context.Background())
	cancel()

	svc, _, mockEmail := newEmailOTPAuthService(t)
	var seen error
	mockEmail.SendFn = func(ctx context.Context, _, _, _, _ string) error {
		seen = ctx.Err()
		return ctx.Err()
	}

	svc.sendEmailOTP(stopped, "user-1", "user@example.com", "", "challenge-1")

	if !errors.Is(seen, context.Canceled) {
		t.Errorf("the sender saw ctx.Err() = %v, want the job's cancellation", seen)
	}
}
