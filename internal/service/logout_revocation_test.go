package service

import (
	"context"
	"errors"
	"testing"
	"time"
)

// M11: logout revoked the refresh families and stopped. The access token in
// hand, and the step-up window it had opened, kept working.
func TestLogoutEndsTheAccessTokensAndTheStepUpWindow(t *testing.T) {
	var invalidated, deleted []string
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.userRepo.InvalidateSessionsFn = func(_ context.Context, id string) (time.Time, error) {
			invalidated = append(invalidated, id)
			return time.Time{}, nil
		}
		o.cache.DeleteFn = func(_ context.Context, key string) error {
			deleted = append(deleted, key)
			return nil
		}
	})

	if err := svc.Logout(context.Background(), "user-99", "9.9.9.9", "LogoutAgent"); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if len(invalidated) != 1 || invalidated[0] != "user-99" {
		t.Errorf("InvalidateSessions calls = %v, want [user-99]: the access token outlives the logout", invalidated)
	}
	want := map[string]bool{"confirm:user-99": false, "acctstate:user-99": false}
	for _, k := range deleted {
		if _, ok := want[k]; ok {
			want[k] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("Logout did not delete %s (deleted %v)", k, deleted)
		}
	}
}

func TestLogoutReportsARevocationItCouldNotWrite(t *testing.T) {
	svc, _ := newMockAuthService(t, func(o *mockAuthOpts) {
		o.userRepo.InvalidateSessionsFn = func(context.Context, string) (time.Time, error) {
			return time.Time{}, errors.New("db down")
		}
	})
	if err := svc.Logout(context.Background(), "user-99", "9.9.9.9", "LogoutAgent"); err == nil {
		t.Error("Logout reported success although the outstanding tokens were not ended")
	}
}
