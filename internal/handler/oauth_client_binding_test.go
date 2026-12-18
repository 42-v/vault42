package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/oauth2"
	"github.com/42-v/vault42/internal/service"
	"github.com/42-v/vault42/tests/mocks"
)

// V42C-16. The app can bind its own flow: app_state comes back as `state` in
// every callback fragment, and a code_challenge makes the exchange require the
// matching code_verifier.

const (
	testAppState = "c3RhdGUtdGhlLWFwcC1rZXB0LWluLXNlc3Npb24tc3RvcmFnZQ"
	testVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

var testChallenge = vaultcrypto.SHA256Base64URL(testVerifier)

func fragmentOf(t *testing.T, rec *httptest.ResponseRecorder) url.Values {
	t.Helper()
	_, fragment, ok := strings.Cut(rec.Header().Get("Location"), "#")
	if !ok {
		t.Fatalf("status %d, Location %q has no fragment; body %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	v, err := url.ParseQuery(fragment)
	if err != nil {
		t.Fatalf("parse fragment: %v", err)
	}
	return v
}

func TestOAuthCallback_EchoesTheAppStateOnEveryFragmentPath(t *testing.T) {
	withTestOAuthBinding(t, oauthClientBinding{AppState: testAppState, CodeChallenge: testChallenge})

	paths := map[string]func(t *testing.T) url.Values{
		"code": func(t *testing.T) url.Values {
			return fragmentOf(t, runCallbackForCode(t, originalBrowser).rec)
		},
		"verification_required": func(t *testing.T) url.Values {
			return fragmentOf(t, runOAuthCreateRace(t, "bind-unverified", false,
				&model.User{ID: "v", Email: "v@ex.com", EmailVerified: true}).rec)
		},
		"link_confirmation_required": func(t *testing.T) url.Values {
			return fragmentOf(t, runOAuthCreateRace(t, "bind-both", true,
				&model.User{ID: "w", Email: "shared@ex.com", EmailVerified: true}).rec)
		},
		"requires_2fa": func(t *testing.T) url.Values {
			mfaSvc := service.NewMFAService(&mocks.MockTOTPRepo{
				GetByUserIDFn: func(context.Context, string) (*model.TOTPSecret, error) {
					return &model.TOTPSecret{Verified: true}, nil
				},
			}, &mocks.MockWebAuthnRepo{}, &mocks.MockBackupCodeRepo{}, false)
			return mfaCallbackFragment(t, mfaSvc)
		},
	}
	for name, run := range paths {
		t.Run(name, func(t *testing.T) {
			if got := run(t).Get("state"); got != testAppState {
				t.Fatalf("fragment state = %q, want the app_state the flow was started with", got)
			}
		})
	}
}

// A flow started without app_state echoes none, as before.
func TestOAuthCallback_NoAppStateNoEcho(t *testing.T) {
	if v := fragmentOf(t, runCallbackForCode(t, originalBrowser).rec); v.Has("state") {
		t.Fatalf("fragment carries state %q for a flow that sent none", v.Get("state"))
	}
}

// app_state is signed into the server state: a state whose app_state was
// edited fails the HMAC like any other tampering.
func TestOAuthCallback_ATamperedAppStateIsRefused(t *testing.T) {
	withTestOAuthBinding(t, oauthClientBinding{AppState: testAppState})
	hmacSecret := []byte("test-hmac-secret-32-bytes-long!!")
	state := signedOAuthState("google", "tamper-nonce", "9999999999", hmacSecret)
	tampered := strings.Replace(state, testAppState, "attacker-chosen-state", 1)

	h := newTestOAuthHandler(t, map[string]oauth2.Provider{"google": &mockProvider{name: "google"}})
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth2/callback/google?state="+url.QueryEscape(tampered)+"&code=c", nil)
	req.AddCookie(testOAuthCookie())
	req.SetPathValue("provider", "google")
	rec := httptest.NewRecorder()
	h.Callback(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_state") {
		t.Fatalf("status = %d body = %s, want 400 invalid_state", rec.Code, rec.Body.String())
	}
}

func authorizeWith(t *testing.T, query string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	var gotState string
	provider := &mockProvider{name: "google", authURLFn: func(state, _, _ string) string {
		gotState = state
		return "https://accounts.example.com/authorize?state=" + url.QueryEscape(state)
	}}
	h := newTestOAuthHandler(t, map[string]oauth2.Provider{"google": provider},
		withCache(&mocks.MockCache{}))
	rec := httptest.NewRecorder()
	h.Authorize(rec, httptest.NewRequest(http.MethodGet, "/auth/oauth2/authorize?provider=google"+query, nil))
	return rec, gotState
}

func TestOAuthAuthorize_ChecksTheClientBinding(t *testing.T) {
	for name, tc := range map[string]struct {
		query string
		want  string
	}{
		"oversize app_state":     {"&app_state=" + strings.Repeat("a", 129), "invalid_app_state"},
		"bad app_state alphabet": {"&app_state=has.a.dot", "invalid_app_state"},
		"empty app_state":        {"&app_state=", "invalid_app_state"},
		"plain method":           {"&code_challenge=" + testVerifier + "&code_challenge_method=plain", "invalid_code_challenge_method"},
		"missing method":         {"&code_challenge=" + testChallenge, "invalid_code_challenge_method"},
		"short challenge":        {"&code_challenge=abc&code_challenge_method=S256", "invalid_code_challenge"},
		"method alone":           {"&code_challenge_method=S256", "invalid_code_challenge"},
	} {
		rec, _ := authorizeWith(t, tc.query)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s: status = %d body = %s, want 400 %s", name, rec.Code, rec.Body.String(), tc.want)
		}
	}

	rec, state := authorizeWith(t, "&app_state="+testAppState+"&code_challenge="+testChallenge+"&code_challenge_method=S256")
	if rec.Code != http.StatusFound {
		t.Fatalf("a valid binding: status = %d body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(state, "."+testAppState+"."+testChallenge+".") {
		t.Fatalf("the signed state %q does not carry the binding", state)
	}
	rec, state = authorizeWith(t, "")
	if rec.Code != http.StatusFound || strings.Count(state, ".") != 6 {
		t.Fatalf("no binding: status = %d state = %q, want 302 and an empty binding", rec.Code, state)
	}
}

func TestOAuthExchange_RequiresTheVerifierWhenAChallengeWasGiven(t *testing.T) {
	exchange := func(t *testing.T, f *exchangeFingerprintFlow, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := newJSONRequest(http.MethodPost, "/auth/oauth2/exchange", strings.NewReader(body))
		rec := httptest.NewRecorder()
		f.handler.Exchange(rec, originalBrowser.apply(req))
		return rec
	}
	withTestOAuthBinding(t, oauthClientBinding{AppState: testAppState, CodeChallenge: testChallenge})

	for name, verifier := range map[string]string{
		"missing":   "",
		"wrong":     strings.Repeat("x", 43),
		"malformed": "short",
		"plain":     testChallenge, // the challenge itself, as a "plain" client would send
	} {
		f := runCallbackForCode(t, originalBrowser)
		rec := exchange(t, f, `{"code":"`+f.code+`","code_verifier":"`+verifier+`"}`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_code_verifier") {
			t.Errorf("%s verifier: status = %d body = %s, want 400 invalid_code_verifier", name, rec.Code, rec.Body.String())
		}
		// The code is spent by the failed attempt.
		if rec := exchange(t, f, `{"code":"`+f.code+`","code_verifier":"`+testVerifier+`"}`); rec.Code == http.StatusOK {
			t.Errorf("%s verifier: the code survived a failed verifier", name)
		}
	}

	f := runCallbackForCode(t, originalBrowser)
	rec := exchange(t, f, `{"code":"`+f.code+`","code_verifier":"`+testVerifier+`"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "access_token") {
		t.Fatalf("right verifier: status = %d body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "code_challenge") {
		t.Fatalf("the exchange response leaked the stored challenge: %s", rec.Body.String())
	}
}

// Without a challenge the exchange is today's: no verifier needed, one ignored.
func TestOAuthExchange_NoChallengeKeepsTodaysBehaviour(t *testing.T) {
	for _, body := range []string{`{"code":"%s"}`, `{"code":"%s","code_verifier":"anything-at-all"}`} {
		f := runCallbackForCode(t, originalBrowser)
		req := newJSONRequest(http.MethodPost, "/auth/oauth2/exchange", strings.NewReader(strings.Replace(body, "%s", f.code, 1)))
		rec := httptest.NewRecorder()
		f.handler.Exchange(rec, originalBrowser.apply(req))
		if rec.Code != http.StatusOK {
			t.Fatalf("body %s: status = %d %s", body, rec.Code, rec.Body.String())
		}
	}
}
