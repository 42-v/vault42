package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/oauth2"
	"github.com/42-v/vault42/tests/mocks"
)

// V42C-19. Anyone can register an address they do not own. Until that pending
// row was replaced, the owner's first sign-in through a provider that verified
// the address was answered 409 email_already_registered. A never-verified
// pending row now yields: it is taken over in place (vault_app may not DELETE
// users), the identity is linked to it and the owner is signed in. A verified
// account still gets the 409.

// pendingTakeoverCallback drives one callback for a provider asserting
// owner@example.com, verified, against the given row, and reports what the
// repository and the social link saw.
func pendingTakeoverCallback(t *testing.T, row *model.User, supersede func(id string) bool) (rec *httptest.ResponseRecorder, superseded []string, linkedTo []string, created int) {
	t.Helper()
	rec, _, linkedTo, created = pendingTakeoverCallbackWith(t, row, func(m *mocks.MockUserRepo) {
		m.SupersedePendingRegistrationFn = func(_ context.Context, id, _, _ string) (bool, error) {
			superseded = append(superseded, id)
			ok := supersede(id)
			if ok {
				row.EmailVerified = true
				row.PasswordHash = "!oauth"
			}
			return ok, nil
		}
	})
	return rec, superseded, linkedTo, created
}

func pendingTakeoverCallbackWith(t *testing.T, row *model.User, opts ...func(*mocks.MockUserRepo)) (rec *httptest.ResponseRecorder, _ []string, linkedTo []string, created int) {
	t.Helper()
	users := &mocks.MockUserRepo{
		GetByEmailFn: func(_ context.Context, email string) (*model.User, error) {
			if email == row.Email {
				return row, nil
			}
			return nil, nil
		},
		CreateFn: func(context.Context, *model.User) error {
			created++
			return nil
		},
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			if id == row.ID {
				return row, nil
			}
			return nil, nil
		},
	}
	for _, opt := range opts {
		opt(users)
	}
	social := &mocks.MockSocialAccountRepo{
		GetByProviderAndIDFn: func(context.Context, string, string) (*model.SocialAccount, error) {
			return nil, nil
		},
		CreateFn: func(_ context.Context, a *model.SocialAccount) error {
			linkedTo = append(linkedTo, a.UserID)
			return nil
		},
	}
	info := &oauth2.UserInfo{ID: "owner-provider-sub", Email: "owner@example.com", EmailVerified: true, Provider: "google", Name: "Owner"}
	hmacSecret := []byte("test-hmac-secret-32-bytes-long!!")
	provider := &mockProvider{
		name:       "google",
		userInfoFn: func(context.Context, string) (*oauth2.UserInfo, error) { return info, nil },
	}
	expiry := fmt.Sprintf("%d", time.Now().Add(10*time.Minute).Unix())
	state := signedOAuthState("google", "takeover-nonce", expiry, hmacSecret)
	mockCache := &mocks.MockCache{
		GetAndDeleteFn: func(context.Context, string) (string, error) { return "test-verifier", nil },
	}
	h := newTestOAuthHandler(t, map[string]oauth2.Provider{"google": provider},
		withCache(mockCache), withSocial(social), withUsers(users))

	req := httptest.NewRequest(http.MethodGet, "/auth/oauth2/callback/google?state="+state+"&code=test-code", nil)
	req.AddCookie(testOAuthCookie())
	req.SetPathValue("provider", "google")
	req.RemoteAddr = "10.0.0.1:5000"
	rec = httptest.NewRecorder()
	h.Callback(rec, req)
	return rec, nil, linkedTo, created
}

func TestOAuth_Callback_AVerifiedProviderTakesOverANeverVerifiedSignup(t *testing.T) {
	row := &model.User{ID: "pending-id", Email: "owner@example.com", EmailVerified: false, PasswordHash: "$argon2id$stranger"}

	rec, superseded, linkedTo, created := pendingTakeoverCallback(t, row, func(string) bool { return true })

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 (signed in); body: %s", rec.Code, rec.Body.String())
	}
	if len(superseded) != 1 || superseded[0] != "pending-id" {
		t.Fatalf("SupersedePendingRegistration calls = %v, want one for pending-id", superseded)
	}
	if created != 0 {
		t.Errorf("created %d accounts; the pending row is taken over, not duplicated", created)
	}
	if len(linkedTo) != 1 || linkedTo[0] != "pending-id" {
		t.Errorf("identity linked to %v, want the taken-over row pending-id", linkedTo)
	}
}

func TestOAuth_Callback_ASignupClaimedMeanwhileKeepsThe409(t *testing.T) {
	// The row read as pending, but a verification click landed before the
	// conditional takeover: the statement changes nothing and the 409 stays.
	row := &model.User{ID: "pending-id", Email: "owner@example.com", EmailVerified: false}

	rec, superseded, linkedTo, created := pendingTakeoverCallback(t, row, func(string) bool { return false })

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409 email_already_registered; body: %s", rec.Code, rec.Body.String())
	}
	if len(superseded) != 1 {
		t.Errorf("SupersedePendingRegistration calls = %v, want one attempt", superseded)
	}
	if created != 0 || len(linkedTo) != 0 {
		t.Errorf("created=%d linked=%v; a refused takeover must change nothing", created, linkedTo)
	}
}

func TestOAuth_Callback_AVerifiedAccountIsNeverTakenOver(t *testing.T) {
	row := &model.User{ID: "owner-id", Email: "owner@example.com", EmailVerified: true}

	rec, superseded, linkedTo, created := pendingTakeoverCallback(t, row, func(string) bool {
		t.Error("SupersedePendingRegistration was called for a verified account")
		return true
	})

	if len(superseded) != 0 || created != 0 || len(linkedTo) != 0 {
		t.Errorf("superseded=%v created=%d linked=%v; a verified account is only ever linked "+
			"through the owner's confirmation", superseded, created, linkedTo)
	}
	// Both sides verified: the owner's link confirmation answers, which never
	// carries a sign-in code.
	if loc := rec.Header().Get("Location"); strings.Contains(loc, "code=") {
		t.Errorf("a verified account was signed in to by a new identity: Location %q", loc)
	}
}

// A takeover that cannot complete (the statement errors) fails closed: 500,
// nothing linked, nobody signed in.
func TestOAuth_Callback_AFailedTakeoverFailsClosed(t *testing.T) {
	row := &model.User{ID: "pending-id", Email: "owner@example.com", EmailVerified: false}
	users := func(m *mocks.MockUserRepo) {
		m.SupersedePendingRegistrationFn = func(context.Context, string, string, string) (bool, error) {
			return false, errors.New("db down")
		}
	}

	t.Run("lookup hit", func(t *testing.T) {
		out := runOAuthLookupHit(t, row, users)
		if out.rec.Code != http.StatusInternalServerError || out.linked {
			t.Fatalf("status = %d linked = %v; want 500 and no link", out.rec.Code, out.linked)
		}
	})
	t.Run("create race", func(t *testing.T) {
		out := runOAuthCreateRace(t, "takeover-race-error", true,
			&model.User{ID: "pending-id", Email: "owner@example.com", EmailVerified: false}, users)
		if out.rec.Code != http.StatusInternalServerError || out.linked {
			t.Fatalf("status = %d linked = %v; want 500 and no link", out.rec.Code, out.linked)
		}
	})
}

// The 23505 branch re-applies the same rule: a pending signup that won the
// insert race yields to the verified provider like one the lookup found.
func TestOAuth_Callback_CreateRaceTakesOverAPendingWinner(t *testing.T) {
	var superseded []string
	out := runOAuthCreateRace(t, "takeover-race", true,
		&model.User{ID: "pending-winner", Email: "owner@example.com", EmailVerified: false},
		func(m *mocks.MockUserRepo) {
			m.SupersedePendingRegistrationFn = func(_ context.Context, id, _, _ string) (bool, error) {
				superseded = append(superseded, id)
				return true, nil
			}
		})

	if len(superseded) != 1 || superseded[0] != "pending-winner" {
		t.Fatalf("SupersedePendingRegistration calls = %v, want one for pending-winner", superseded)
	}
	if out.rec.Code != http.StatusFound || !out.linked {
		t.Fatalf("status = %d linked = %v; want a sign-in with the identity linked to the taken-over row; body: %s",
			out.rec.Code, out.linked, out.rec.Body.String())
	}
}

// runOAuthLookupHit drives the callback with GetByEmail finding row on the
// first lookup.
func runOAuthLookupHit(t *testing.T, row *model.User, opts ...func(*mocks.MockUserRepo)) raceLinkOutcome {
	t.Helper()
	rec, _, linkedTo, _ := pendingTakeoverCallbackWith(t, row, opts...)
	return raceLinkOutcome{rec: rec, linked: len(linkedTo) > 0}
}
