package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// R6 V2-5. The CLI returned before RevokeAll when the access-token stamp
// failed, so a missing migration 051 revoked nothing. Both halves now run and
// the error names which one failed.
func TestRevokeAllSessions_RevokesRefreshTokensWhenTheStampFails(t *testing.T) {
	c, _, users, tokens, _, token := setupAuthenticatedCLI(t)
	users.InvalidateAllFn = func(context.Context) error {
		return errors.New(`relation "auth.global_session_epoch" does not exist`)
	}
	tokens.DeleteExpiredFn = func(context.Context) (int64, error) { return 0, nil }
	revoked := 0
	tokens.RevokeAllFn = func(context.Context) error { revoked++; return nil }

	var ok bool
	stderr := captureStderr(t, func() {
		captureStdout(t, func() {
			ok = c.Run(context.Background(), []string{"vault", "revoke-all-sessions", "--admin-token", token})
		})
	})
	if revoked != 1 {
		t.Fatalf("the refresh revocation ran %d times after the stamp failed, want 1", revoked)
	}
	if !ok || !c.Failed() || !strings.Contains(stderr, "refresh tokens revoked, access tokens NOT ended") {
		t.Fatalf("handled=%v failed=%v stderr=%q; want a reported failure that says the refresh half succeeded", ok, c.Failed(), stderr)
	}
}

// When both halves fail the error names both, and neither is reported done.
func TestRevokeAllSessions_ReportsBothHalvesFailing(t *testing.T) {
	c, _, users, tokens, _, token := setupAuthenticatedCLI(t)
	users.InvalidateAllFn = func(context.Context) error { return errors.New("stamp refused") }
	tokens.DeleteExpiredFn = func(context.Context) (int64, error) { return 0, nil }
	tokens.RevokeAllFn = func(context.Context) error { return errors.New("revoke refused") }

	var ok bool
	var stdout string
	stderr := captureStderr(t, func() {
		stdout = captureStdout(t, func() {
			ok = c.Run(context.Background(), []string{"vault", "revoke-all-sessions", "--admin-token", token})
		})
	})
	want := "access tokens NOT ended (stamp refused) and refresh tokens NOT revoked (revoke refused)"
	if !ok || !c.Failed() || !strings.Contains(stderr, want) {
		t.Fatalf("handled=%v failed=%v stderr=%q; want %q", ok, c.Failed(), stderr, want)
	}
	if strings.Contains(stdout, "All sessions revoked") {
		t.Fatalf("reported success with both halves failed: %q", stdout)
	}
}
