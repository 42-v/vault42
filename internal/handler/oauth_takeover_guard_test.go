package handler

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/oauth2"
	"github.com/42-v/vault42/tests/mocks"
)

// takeOverPendingSignup's own guard: an unverified provider address, or an
// account already verified, never reaches the repository. The callback checks
// both before calling it; the guard keeps the method safe on its own.
func TestTakeOverPendingSignup_RefusesWithoutAskingTheRepository(t *testing.T) {
	asked := false
	h := &OAuthHandler{users: &mocks.MockUserRepo{
		SupersedePendingRegistrationFn: func(context.Context, string, string, string) (bool, error) {
			asked = true
			return true, nil
		},
	}}
	req := httptest.NewRequest("GET", "/auth/oauth2/callback/google", nil)
	for name, tc := range map[string]struct {
		info     *oauth2.UserInfo
		existing *model.User
	}{
		"unverified provider address": {&oauth2.UserInfo{Email: "a@ex.com", EmailVerified: false}, &model.User{ID: "u-1"}},
		"verified account":            {&oauth2.UserInfo{Email: "a@ex.com", EmailVerified: true}, &model.User{ID: "u-1", EmailVerified: true}},
	} {
		taken, err := h.takeOverPendingSignup(req, "google", tc.info, tc.existing)
		if taken || err != nil || asked {
			t.Fatalf("%s: (%v, %v), repository asked = %v; want (false, nil) and no write", name, taken, err, asked)
		}
	}
}
