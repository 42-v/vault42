package adminapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// V42C-10. A locked account used to be refused before Argon2 ran, while an
// unknown username paid for the dummy hash, so the answer time told a caller
// with no account which usernames exist (five wrong passwords lock any of
// them). Both refusals now run one Argon2id verification. Timing is the only
// thing that differs between them, so it is what this measures: the fastest of
// five locked answers has to be within a factor of four of the fastest unknown
// one, where the gap used to be three orders of magnitude.
func TestLogin_LockedAccountRunsTheDummyHash(t *testing.T) {
	repo := newFakeAdminRepo()
	a := seedAdmin(t, repo, "realadmin", "the-real-admin-password-0003")
	until := time.Now().Add(time.Hour)
	a.LockedUntil = &until
	h := newTestAuth(repo, nil)

	measure := func(user string) time.Duration {
		best := time.Hour
		for i := 0; i < 5; i++ {
			rec := httptest.NewRecorder()
			start := time.Now()
			h.Login(rec, jsonReq(http.MethodPost, "/admin/auth/login", `{"username":"`+user+`","password":"wrong-password-wrong"}`))
			d := time.Since(start)
			if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_credentials") {
				t.Fatalf("%s: %d %s", user, rec.Code, rec.Body.String())
			}
			if d < best {
				best = d
			}
		}
		return best
	}
	locked, unknown := measure("realadmin"), measure("no-such-admin")
	if locked*4 < unknown {
		t.Fatalf("a locked account answers in %v and an unknown username in %v: the locked path skips Argon2", locked, unknown)
	}
}
