package handler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/oauth2"
	"github.com/42-v/vault42/tests/mocks"
)

// takeOverPendingSignup's own guard: an unverified provider address, an
// account already verified, or a provider not trusted to offer a link
// (mayOfferLink) never reaches the repository.
func TestTakeOverPendingSignup_RefusesWithoutAskingTheRepository(t *testing.T) {
	asked := false
	h := &OAuthHandler{users: &mocks.MockUserRepo{
		SupersedePendingRegistrationFn: func(context.Context, string, string, string) (bool, error) {
			asked = true
			return true, nil
		},
	}}
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth2/callback/google", nil)
	for name, tc := range map[string]struct {
		provider string
		info     *oauth2.UserInfo
		existing *model.User
	}{
		"unverified provider address": {"google", &oauth2.UserInfo{Email: "a@ex.com", EmailVerified: false}, &model.User{ID: "u-1"}},
		"verified account":            {"google", &oauth2.UserInfo{Email: "a@ex.com", EmailVerified: true}, &model.User{ID: "u-1", EmailVerified: true}},
		"unrestricted generic":        {"partner", &oauth2.UserInfo{Email: "a@ex.com", EmailVerified: true}, &model.User{ID: "u-1"}},
	} {
		taken, err := h.takeOverPendingSignup(req, tc.provider, tc.info, tc.existing)
		if taken || err != nil || asked {
			t.Fatalf("%s: (%v, %v), repository asked = %v; want (false, nil) and no write", name, taken, err, asked)
		}
	}
}

// genericTakeoverCallback is a callback from the generic provider "partner",
// asserting a verified owner@partner.example against a never-verified row.
func genericTakeoverCallback(t *testing.T, allow map[string][]string) (rec *httptest.ResponseRecorder, superseded int) {
	t.Helper()
	row := &model.User{ID: "pending-id", Email: "owner@partner.example"}
	users := &mocks.MockUserRepo{
		GetByEmailFn: func(context.Context, string) (*model.User, error) { return row, nil },
		GetByIDFn:    func(context.Context, string) (*model.User, error) { return row, nil },
		SupersedePendingRegistrationFn: func(context.Context, string, string, string) (bool, error) {
			superseded++
			row.EmailVerified = true
			return true, nil
		},
	}
	social := &mocks.MockSocialAccountRepo{
		GetByProviderAndIDFn: func(context.Context, string, string) (*model.SocialAccount, error) { return nil, nil },
		CreateFn:             func(context.Context, *model.SocialAccount) error { return nil },
	}
	info := &oauth2.UserInfo{ID: "partner-sub", Email: row.Email, EmailVerified: true, Provider: "partner"}
	provider := &mockProvider{name: "partner", userInfoFn: func(context.Context, string) (*oauth2.UserInfo, error) { return info, nil }}
	h := newTestOAuthHandler(t, map[string]oauth2.Provider{"partner": provider},
		withCache(&mocks.MockCache{GetAndDeleteFn: func(context.Context, string) (string, error) { return "test-verifier", nil }}),
		withSocial(social), withUsers(users))
	if allow != nil {
		h.SetAllowedEmailDomains(allow)
	}
	expiry := fmt.Sprintf("%d", time.Now().Add(10*time.Minute).Unix())
	state := signedOAuthState("partner", "generic-takeover-nonce", expiry, []byte("test-hmac-secret-32-bytes-long!!"))
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth2/callback/partner?state="+state+"&code=c", nil)
	req.AddCookie(testOAuthCookie())
	req.SetPathValue("provider", "partner")
	req.RemoteAddr = "10.0.0.1:5000"
	rec = httptest.NewRecorder()
	h.Callback(rec, req)
	return rec, superseded
}

// A generic provider can assert any address, so without
// ALLOWED_EMAIL_DOMAINS it does not evict a registrant: the old 409.
func TestOAuth_Callback_AnUnrestrictedGenericProviderDoesNotTakeOver(t *testing.T) {
	rec, superseded := genericTakeoverCallback(t, nil)
	if rec.Code != http.StatusConflict || superseded != 0 {
		t.Fatalf("status = %d, takeovers = %d; want 409 and none. body: %s", rec.Code, superseded, rec.Body.String())
	}
}

// Restricted to the address's domain, it is trusted the way a link offer is.
func TestOAuth_Callback_ARestrictedGenericProviderTakesOver(t *testing.T) {
	rec, superseded := genericTakeoverCallback(t, map[string][]string{"partner": {"partner.example"}})
	if rec.Code != http.StatusFound || superseded != 1 {
		t.Fatalf("status = %d, takeovers = %d; want 302 and one. body: %s", rec.Code, superseded, rec.Body.String())
	}
}
