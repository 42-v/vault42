package server

import (
	"net/http"
	"testing"
)

// POST /auth/password/reset and POST /auth/password/reset/confirm were mounted on
// one limiter instance, so they shared one bucket of three per hour per address,
// while docs/api.md gives each route its own three. The ordinary recovery path
// spends it: ask for a link, ask again because the first mail is slow, ask a
// third time, and the confirm that would finish the reset is refused with 429
// for the rest of the hour. Anyone behind the same egress address could do the
// same to a stranger with three request bodies.

const (
	rlResetRequestPath = "/auth/password/reset"
	rlResetConfirmPath = "/auth/password/reset/confirm"
)

func TestPasswordReset_ExhaustingTheRequestBudgetLeavesConfirmOpen(t *testing.T) {
	mux := rateLimitedMux(t)
	const addr = "203.0.113.20:5000"

	spendUntilLimited(t, mux, http.MethodPost, rlResetRequestPath, addr, 20)

	if code := callFrom(t, mux, http.MethodPost, rlResetConfirmPath, addr); code == http.StatusTooManyRequests {
		t.Fatal("reset confirm was refused because reset requests spent its budget; the two " +
			"routes still share one bucket")
	}
}

func TestPasswordReset_ExhaustingTheConfirmBudgetLeavesRequestOpen(t *testing.T) {
	mux := rateLimitedMux(t)
	const addr = "203.0.113.21:5000"

	spendUntilLimited(t, mux, http.MethodPost, rlResetConfirmPath, addr, 20)

	if code := callFrom(t, mux, http.MethodPost, rlResetRequestPath, addr); code == http.StatusTooManyRequests {
		t.Fatal("reset request was refused because reset confirms spent its budget; the two " +
			"routes still share one bucket")
	}
}

// Separate buckets, each at its documented bound (docs/api.md): three link requests
// per hour per address, and ten confirms, since the 256-bit token leaves no guessing
// budget to protect and a refused password spends a link.
func TestPasswordReset_EachRouteKeepsTheDocumentedBound(t *testing.T) {
	for i, tc := range []struct {
		path string
		want int
	}{{rlResetRequestPath, 4}, {rlResetConfirmPath, 11}} {
		mux := rateLimitedMux(t)
		addr := []string{"203.0.113.22:5000", "203.0.113.23:5000"}[i]
		if at := spendUntilLimited(t, mux, http.MethodPost, tc.path, addr, 20); at != tc.want {
			t.Errorf("%s: first refusal at request %d, want %d (docs/api.md)", tc.path, at, tc.want)
		}
	}
}
