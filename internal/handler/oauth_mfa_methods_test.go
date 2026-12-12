package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	vjwt "github.com/42-v/vault42/internal/jwt"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/oauth2"
	"github.com/42-v/vault42/internal/service"
	"github.com/42-v/vault42/tests/mocks"
)

// mfaCallbackFragment drives the OAuth callback for a user who owes a second factor
// and returns the redirect's fragment.
func mfaCallbackFragment(t *testing.T, mfaSvc *service.MFAService, opts ...func(*oauthSetup)) url.Values {
	t.Helper()
	hmacSecret := []byte("test-hmac-secret-32-bytes-long!!")
	providers := map[string]oauth2.Provider{"google": &mockProvider{name: "google"}}
	expiry := fmt.Sprintf("%d", time.Now().Add(10*time.Minute).Unix())
	state := signedOAuthState("google", "mfa-methods-nonce", expiry, hmacSecret)

	setup := make([]func(*oauthSetup), 0, 3+len(opts))
	setup = append(setup,
		withCache(&mocks.MockCache{
			GetAndDeleteFn: func(context.Context, string) (string, error) { return "test-verifier", nil },
		}),
		withSocial(&mocks.MockSocialAccountRepo{
			GetByProviderAndIDFn: func(context.Context, string, string) (*model.SocialAccount, error) {
				return &model.SocialAccount{UserID: "mfa-user-789"}, nil
			},
		}),
		withMFA(mfaSvc),
	)
	h := newTestOAuthHandler(t, providers, append(setup, opts...)...)

	req := httptest.NewRequest(http.MethodGet, "/auth/oauth2/callback/google?state="+state+"&code=test-code", nil)
	req.AddCookie(testOAuthCookie())
	req.SetPathValue("provider", "google")
	req.RemoteAddr = "10.0.0.1:5000"
	rec := httptest.NewRecorder()
	h.Callback(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d (%s), want 302", rec.Code, rec.Body.String())
	}
	location := rec.Header().Get("Location")
	_, fragment, ok := strings.Cut(location, "#")
	if !ok {
		t.Fatalf("redirect %q has no fragment", location)
	}
	values, err := url.ParseQuery(fragment)
	if err != nil {
		t.Fatalf("parse fragment %q: %v", fragment, err)
	}
	if values.Get("requires_2fa") != "true" {
		t.Fatalf("fragment %q does not ask for a second factor, so this proves nothing", fragment)
	}
	return values
}

// The fragment said a second factor was owed and not which. The login form draws its
// inputs from that list, so every social sign-in by a user with a factor reached a form
// with nothing on it: no input, no button, and no way back.
func TestOAuthChallengeNamesTheFactorsTheUserCanComplete(t *testing.T) {
	mfaSvc := service.NewMFAService(
		&mocks.MockTOTPRepo{
			GetByUserIDFn: func(context.Context, string) (*model.TOTPSecret, error) {
				return &model.TOTPSecret{Verified: true}, nil
			},
		},
		&mocks.MockWebAuthnRepo{},
		&mocks.MockBackupCodeRepo{},
		false,
	)
	got := mfaCallbackFragment(t, mfaSvc).Get("mfa_methods")
	if !strings.Contains(got, "totp") {
		t.Errorf("mfa_methods = %q, want it to name totp", got)
	}
}

// A provider assertion never stands in for an enrolled second factor: the callback
// issues no token pair, only a challenge, and the challenge carries the assertion as
// the first factor rather than a password vault42 never verified. The second-factor
// verify reads these factors to name the completed combination (AAL and amr). Read
// back through vault42's own verifier, so this sees what that verify sees.
func TestOAuthChallengeCarriesTheFederatedFirstFactor(t *testing.T) {
	mfaSvc := service.NewMFAService(
		&mocks.MockTOTPRepo{
			GetByUserIDFn: func(context.Context, string) (*model.TOTPSecret, error) {
				return &model.TOTPSecret{Verified: true}, nil
			},
		},
		&mocks.MockWebAuthnRepo{},
		&mocks.MockBackupCodeRepo{},
		false,
	)
	// ParseAndValidate requires a hex kid, which newTestTokenService's is not.
	signingKey := newTestRSAKey(t)
	tokenSvc := service.NewTokenService(signingKey, "aabbccdd-11223344",
		oidcCallbackIssuer, oidcCallbackAudience, 5*time.Minute, 24*time.Hour, 30*24*time.Hour)
	// The callback hands a token pair over under a one-time exchange code, so a
	// write under oauth_code: is a login completed without the second factor.
	exchanged := false
	values := mfaCallbackFragment(t, mfaSvc, withTokenService(tokenSvc), withCache(&mocks.MockCache{
		GetAndDeleteFn: func(context.Context, string) (string, error) { return "test-verifier", nil },
		SetFn: func(_ context.Context, key, _ string, _ time.Duration) error {
			if strings.HasPrefix(key, "oauth_code:") {
				exchanged = true
			}
			return nil
		},
	}))
	if exchanged {
		t.Error("the callback stored a token pair for exchange although the account owes a second factor")
	}
	claims, err := vaultcrypto.ParseAndValidate(values.Get("challenge_token"), func(*vjwt.Token) (any, error) {
		return &signingKey.PublicKey, nil
	}, oidcCallbackIssuer, oidcCallbackAudience)
	if err != nil {
		t.Fatalf("parse the challenge token: %v", err)
	}
	if claims.TokenType != "2fa_challenge" {
		t.Errorf("token_type = %q, want 2fa_challenge", claims.TokenType)
	}
	if want := []string{service.MethodFederated}; !slices.Equal(claims.Factors, want) {
		t.Errorf("the challenge carries factors %v, want %v: the completed login would claim a "+
			"first factor vault42 did not observe", claims.Factors, want)
	}
}

// Password login mails a code to someone with no factor enrolled under
// VAULT_MFA_REQUIRED, and the social path issued the challenge and sent nothing, so
// naming the method would have left them waiting for a code that never comes.
func TestOAuthChallengeWithNoFactorFallsBackToAnEmailedCode(t *testing.T) {
	mfaSvc := service.NewMFAService(&mocks.MockTOTPRepo{}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{}, true)
	sent := make(chan struct{}, 1)
	got := mfaCallbackFragment(t, mfaSvc, withEmailSender(&mocks.MockEmailSender{
		SendFn: func(context.Context, string, string, string, string) error {
			sent <- struct{}{}
			return nil
		},
	})).Get("mfa_methods")
	if got != "email_otp" {
		t.Errorf("mfa_methods = %q, want email_otp", got)
	}
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Error("the fragment promises an emailed code and none was sent")
	}
}

// A handler wired without the auth service has nothing to mail a code with. Naming
// email_otp would then send the user to wait for a code that never comes, so the
// challenge names nothing and the form says so.
func TestOAuthChallengeWithNoFactorAndNoMailerNamesNone(t *testing.T) {
	mfaSvc := service.NewMFAService(&mocks.MockTOTPRepo{}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{}, true)
	h := newTestOAuthHandler(t, map[string]oauth2.Provider{"google": &mockProvider{name: "google"}}, withMFA(mfaSvc))
	h.authSvc = nil
	if got := h.federatedChallengeMethods(context.Background(), "mfa-user-789", "mfa@example.test", "challenge-1"); got != nil {
		t.Errorf("methods = %v, want none when no code can be sent", got)
	}
}

// A status that could not be read is why the challenge is required at all, so it stays
// required, with no methods named. The form then says so instead of drawing nothing.
func TestOAuthChallengeWithUnreadableFactorsNamesNone(t *testing.T) {
	mfaSvc := service.NewMFAService(
		&mocks.MockTOTPRepo{
			GetByUserIDFn: func(context.Context, string) (*model.TOTPSecret, error) {
				return nil, errors.New("db down")
			},
		},
		&mocks.MockWebAuthnRepo{},
		&mocks.MockBackupCodeRepo{},
		false,
	)
	values := mfaCallbackFragment(t, mfaSvc)
	if got := values.Get("mfa_methods"); got != "" {
		t.Errorf("mfa_methods = %q, want none", got)
	}
}

// The verifier under a state is consumed by the first callback that presents it, so a
// redirect captured from a browser's history or a proxy log cannot be replayed. A map
// rather than a stubbed answer, because a stub answers the same whether or not the handler
// put the value back.
func TestOAuthCallbackStateIsSingleUse(t *testing.T) {
	hmacSecret := []byte("test-hmac-secret-32-bytes-long!!")
	providers := map[string]oauth2.Provider{"google": &mockProvider{name: "google"}}
	expiry := fmt.Sprintf("%d", time.Now().Add(10*time.Minute).Unix())
	const nonce = "single-use-nonce"
	state := signedOAuthState("google", nonce, expiry, hmacSecret)

	held := map[string]string{"oauth_state:" + nonce: "test-verifier"}
	h := newTestOAuthHandler(t, providers,
		withCache(&mocks.MockCache{
			SetFn: func(_ context.Context, key, value string, _ time.Duration) error {
				held[key] = value
				return nil
			},
			GetAndDeleteFn: func(_ context.Context, key string) (string, error) {
				value := held[key]
				delete(held, key)
				return value, nil
			},
		}),
		withSocial(&mocks.MockSocialAccountRepo{
			GetByProviderAndIDFn: func(context.Context, string, string) (*model.SocialAccount, error) {
				return &model.SocialAccount{UserID: "user-789"}, nil
			},
		}),
	)

	callback := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth2/callback/google?state="+state+"&code=test-code", nil)
		req.AddCookie(testOAuthCookie())
		req.SetPathValue("provider", "google")
		req.RemoteAddr = "10.0.0.1:5000"
		rec := httptest.NewRecorder()
		h.Callback(rec, req)
		return rec
	}

	if first := callback(); first.Code != http.StatusFound {
		t.Fatalf("the first callback answered %d: %s", first.Code, first.Body.String())
	}
	replay := callback()
	if replay.Code != http.StatusBadRequest || !strings.Contains(replay.Body.String(), "invalid_or_reused_state") {
		t.Errorf("the replay answered %d: %s", replay.Code, replay.Body.String())
	}
}
