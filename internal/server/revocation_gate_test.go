package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	vjwt "github.com/42-v/vault42/internal/jwt"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// A signature says who a token was issued to. These tests are about the other
// question, which nothing asked: whether they may still use it.
//
// Every one drives the chain the deployment serves, s.Chain(s.setupRoutes()),
// for the reason chain_probe_test.go gives. A refusal by the account or client
// gate is recognized by its challenge, not by its status: several handlers
// answer 401 on their own, and a test that counted those would pass with the
// gate removed.

const revokedChallenge = "the token has been revoked"

func gateRefused(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusUnauthorized &&
		strings.Contains(rec.Header().Get("WWW-Authenticate"), revokedChallenge)
}

// userRoutes is every route that acts for a user with an access token.
// needConfirm marks the ones behind the step-up gate, which are probed with a
// window open: the finding was that the window outlived the sign-out.
var userRoutes = []struct {
	method, path string
	needConfirm  bool
}{
	{http.MethodPost, "/auth/logout", false},
	{http.MethodPost, "/auth/confirm", false},
	{http.MethodGet, "/user/profile", false},
	{http.MethodPut, "/user/profile", false},
	{http.MethodGet, "/user/sessions", false},
	{http.MethodDelete, "/user/sessions/s-1", false},
	{http.MethodDelete, "/user/sessions", false},
	{http.MethodGet, "/user/devices", false},
	{http.MethodPatch, "/user/devices/d-1", false},
	{http.MethodDelete, "/user/devices/d-1", false},
	{http.MethodDelete, "/user/account", true},
	{http.MethodPost, "/user/password", false},
	{http.MethodGet, "/auth/2fa/status", false},
	{http.MethodPost, "/auth/2fa/totp/setup", true},
	{http.MethodPost, "/auth/2fa/totp/verify", false},
	{http.MethodDelete, "/auth/2fa/totp", true},
	{http.MethodPost, "/auth/2fa/webauthn/register/begin", true},
	{http.MethodPost, "/auth/2fa/webauthn/register/finish", true},
	{http.MethodGet, "/auth/2fa/webauthn/credentials", false},
	{http.MethodDelete, "/auth/2fa/webauthn/credentials/c-1", true},
	{http.MethodPost, "/auth/2fa/backup-codes", true},
	{http.MethodGet, "/user/identity", false},
	{http.MethodPut, "/user/identity", false},
	{http.MethodDelete, "/user/identity", true},
	{http.MethodPost, "/user/marketing/unsubscribe", false},
	{http.MethodPost, "/user/blobs", false},
	{http.MethodGet, "/user/blobs", false},
	{http.MethodGet, "/user/blobs/b-1", false},
	{http.MethodDelete, "/user/blobs/b-1", true},
	{http.MethodPut, "/user/blobs/named/n", false},
	{http.MethodGet, "/user/blobs/named/n", false},
	{http.MethodDelete, "/user/blobs/named/n", true},
	{http.MethodGet, "/user/data-export", false},
	{http.MethodGet, "/user/social", false},
	{http.MethodDelete, "/user/social/s-1", false},
}

// gateProbe serves one request for a subject whose row is user (nil: no such
// account), with a step-up window open when asked.
func gateProbe(t *testing.T, user *model.User, claims vaultcrypto.VaultClaims, method, path string, confirm bool) *httptest.ResponseRecorder {
	t.Helper()
	deps, key, memCache := chainProbeDeps(t)
	deps.Users = &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, _ string) (*model.User, error) { return user, nil },
	}
	deps.Identity = &mocks.MockIdentityRepo{}
	deps.Blobs = &mocks.MockBlobRepo{}
	deps.Config.BlobQuotaBytes = 1 << 20
	s := New(deps)
	h := s.Chain(s.setupRoutes())

	if confirm {
		if err := memCache.Set(context.Background(), "confirm:"+claims.Subject, claims.ID, time.Minute); err != nil {
			t.Fatalf("seed confirm window: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+chainProbeSign(t, key, claims))
	req.Header.Set("Content-Type", "application/json")
	return chainProbeSend(h, req)
}

func TestATokenItsAccountMayNoLongerUseIsRefusedOnEveryUserRoute(t *testing.T) {
	claims := chainProbeClaims() // issued now
	// An hour, not a minute: the lock is judged against the clock, and with the
	// race detector on a loaded machine the probes before it took over a minute.
	later := time.Now().Add(time.Hour)

	states := []struct {
		name string
		user *model.User
		why  string
	}{
		{
			"signed out since", &model.User{ID: claims.Subject, SessionsValidAfter: &later},
			"logout, sign-out-everywhere, a password change or reset left the access token and its step-up window working",
		},
		{
			"banned", &model.User{ID: claims.Subject, Banned: true},
			"a banned account kept reading and writing for the rest of the token lifetime",
		},
		{"disabled", &model.User{ID: claims.Subject, Disabled: true}, "a disabled account kept its session"},
		{
			"locked by an operator", &model.User{ID: claims.Subject, LockedUntil: &later},
			"an operator's lock did not reach the token already issued",
		},
		{
			"not an account", nil,
			"a client-credentials token was admitted to a user route as a user nobody created",
		},
	}

	for _, st := range states {
		for _, rt := range userRoutes {
			t.Run(st.name+"/"+rt.method+" "+rt.path, func(t *testing.T) {
				rec := gateProbe(t, st.user, claims, rt.method, rt.path, rt.needConfirm)
				if !gateRefused(rec) {
					t.Errorf("%s %s for a subject that is %s = %d %s, want the account gate's 401: %s",
						rt.method, rt.path, st.name, rec.Code, strings.TrimSpace(rec.Body.String()), st.why)
				}
			})
		}
	}

	// The control: the same requests for an account in good standing are not
	// refused by the gate, so the cases above are about the state and not
	// about a gate that refuses everybody.
	before := time.Now().Add(-time.Hour)
	live := &model.User{ID: claims.Subject, SessionsValidAfter: &before}
	for _, rt := range userRoutes {
		t.Run("live/"+rt.method+" "+rt.path, func(t *testing.T) {
			if rec := gateProbe(t, live, claims, rt.method, rt.path, rt.needConfirm); gateRefused(rec) {
				t.Errorf("%s %s for a live account whose last sign-out predates the token was refused by the account gate",
					rt.method, rt.path)
			}
		})
	}
}

// DELETE /user/account alone admits a tombstoned account, so an interrupted
// erasure can be finished; nothing else about the gate is relaxed for it.
func TestAccountErasureStaysReachableOnATombstoneAndNowhereElse(t *testing.T) {
	claims := chainProbeClaims()
	erased := &model.User{ID: claims.Subject, Deleted: true}

	if rec := gateProbe(t, erased, claims, http.MethodDelete, "/user/account", true); gateRefused(rec) {
		t.Error("DELETE /user/account refused a tombstoned account at the gate; an interrupted erasure could not be re-run")
	}
	for _, rt := range userRoutes {
		if rt.path == "/user/account" {
			continue
		}
		if rec := gateProbe(t, erased, claims, rt.method, rt.path, rt.needConfirm); !gateRefused(rec) {
			t.Errorf("%s %s for an erased account = %d, want the account gate's 401", rt.method, rt.path, rec.Code)
		}
	}
	banned := &model.User{ID: claims.Subject, Deleted: true, Banned: true}
	if rec := gateProbe(t, banned, claims, http.MethodDelete, "/user/account", true); !gateRefused(rec) {
		t.Errorf("DELETE /user/account for a banned account = %d, want the account gate's 401", rec.Code)
	}
}

// V3: the most destructive route was the one destructive route with no step-up.
func TestAccountErasureRequiresAnOpenStepUpWindow(t *testing.T) {
	claims := chainProbeClaims()
	live := &model.User{ID: claims.Subject}
	rec := gateProbe(t, live, claims, http.MethodDelete, "/user/account", false)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "requires_confirmation") {
		t.Errorf("DELETE /user/account with no step-up window = %d %s, want 403 requires_confirmation. "+
			"A token and a password guess are enough to reach the erasure handler.",
			rec.Code, strings.TrimSpace(rec.Body.String()))
	}
}

// revocationChallengeRoutes is every route a 2fa_challenge token completes on.
var revocationChallengeRoutes = []string{
	"/auth/2fa/totp/verify",
	"/auth/2fa/backup-code/verify",
	"/auth/2fa/email-otp/verify",
	"/auth/2fa/email-otp/resend",
	"/auth/2fa/webauthn/verify/begin",
	"/auth/2fa/webauthn/verify/finish",
}

// R2-WAN-2: a challenge minted with the old password completed into a new
// session after the password was changed, reset, or every session signed out.
func TestAChallengeMintedBeforeARevocationIsRefused(t *testing.T) {
	claims := chainProbeClaims()
	claims.TokenType = "2fa_challenge"
	later := time.Now().Add(time.Minute)
	before := time.Now().Add(-time.Hour)

	for _, path := range revocationChallengeRoutes {
		t.Run(path, func(t *testing.T) {
			revoked := &model.User{ID: claims.Subject, SessionsValidAfter: &later}
			if rec := gateProbe(t, revoked, claims, http.MethodPost, path, false); !gateRefused(rec) {
				t.Errorf("POST %s with a challenge older than the account's revocation = %d %s, want the account gate's 401",
					path, rec.Code, strings.TrimSpace(rec.Body.String()))
			}
			live := &model.User{ID: claims.Subject, SessionsValidAfter: &before}
			if rec := gateProbe(t, live, claims, http.MethodPost, path, false); gateRefused(rec) {
				t.Errorf("POST %s with a challenge newer than the revocation was refused by the account gate", path)
			}
			// A challenge whose subject is no account has to reach the handler:
			// that is a honeypot deployment's trap token, and a distinct answer
			// here would mark it. CompleteMFALogin refuses it where it always did.
			if rec := gateProbe(t, nil, claims, http.MethodPost, path, false); gateRefused(rec) {
				t.Errorf("POST %s with a challenge for an unknown subject was answered by the account gate", path)
			}
		})
	}
}

// ORCH-4 / R2-CHAIN-3: revoking a client stopped POST /client/token and nothing
// else. The token already issued kept minting, unwrapping and using the
// document store until it expired.
func TestARevokedClientIsRefusedOnEveryClientRoute(t *testing.T) {
	routes := []struct{ method, path, scope string }{
		{http.MethodPost, "/mint", "mint:token"},
		{http.MethodPost, "/kms/unwrap", "kms:unwrap"},
		{http.MethodPut, "/service/documents/subj/key", "svcdoc:write"},
		{http.MethodGet, "/service/documents/subj/key", "svcdoc:read"},
		{http.MethodDelete, "/service/documents/subj/key", "svcdoc:write"},
		{http.MethodGet, "/service/documents/subj", "svcdoc:read"},
	}
	probe := func(t *testing.T, client *model.Client, method, path, scope string) *httptest.ResponseRecorder {
		t.Helper()
		deps, key, _ := chainProbeDeps(t)
		deps.Clients = &mocks.MockClientRepo{
			GetByIDFn: func(_ context.Context, _ string) (*model.Client, error) { return client, nil },
		}
		deps.ServiceDocs = stubServiceDocRepo{}
		deps.Config.SvcDocEnabled = true
		deps.Config.SvcDocMaxSize = 64 * 1024
		deps.Config.SvcDocMaxPerSubject = 32
		deps.Config.SvcDocQuotaBytes = 1024 * 1024
		s := New(deps)
		h := s.Chain(s.setupRoutes())

		now := time.Now()
		token := chainProbeSign(t, key, vaultcrypto.VaultClaims{
			RegisteredClaims: vjwt.RegisteredClaims{
				Issuer:    "https://vault.localhost",
				Audience:  vjwt.ClaimStrings{"https://vault.localhost"},
				Subject:   "client-1",
				ExpiresAt: vjwt.NewNumericDate(now.Add(15 * time.Minute)),
				NotBefore: vjwt.NewNumericDate(now),
				IssuedAt:  vjwt.NewNumericDate(now),
				ID:        "jti-client",
			},
			ClientID:  "client-1",
			Scopes:    []string{scope},
			TokenType: vaultcrypto.TokenTypeClient, // what POST /client/token issues (FIXB)
		})
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		return chainProbeSend(h, req)
	}

	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			for name, client := range map[string]*model.Client{
				"revoked": {ID: "client-1", Active: false},
				"deleted": nil,
			} {
				if rec := probe(t, client, rt.method, rt.path, rt.scope); !gateRefused(rec) {
					t.Errorf("%s %s with the token of a %s client = %d %s, want the client gate's 401",
						rt.method, rt.path, name, rec.Code, strings.TrimSpace(rec.Body.String()))
				}
			}
			if rec := probe(t, &model.Client{ID: "client-1", Active: true}, rt.method, rt.path, rt.scope); gateRefused(rec) {
				t.Errorf("%s %s with the token of an ACTIVE client was refused by the client gate", rt.method, rt.path)
			}
		})
	}
}

// M11 / R2-CHAIN-2 end to end: the token that asks for sign-out-everywhere is
// one of the things signed out, and the step-up window it opened goes with it.
func TestSignOutEverywhereEndsTheTokenThatAskedForIt(t *testing.T) {
	deps, key, memCache := chainProbeDeps(t)
	claims := chainProbeClaims()
	issued := time.Now().Add(-30 * time.Second)
	claims.IssuedAt = vjwt.NewNumericDate(issued)
	claims.NotBefore = vjwt.NewNumericDate(issued)

	user := &model.User{ID: claims.Subject, Email: "probe@example.com"}
	deps.Users = &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, _ string) (*model.User, error) {
			u := *user
			return &u, nil
		},
		InvalidateSessionsFn: func(_ context.Context, id string) (time.Time, error) {
			if id != claims.Subject {
				t.Errorf("InvalidateSessions(%q), want %q", id, claims.Subject)
			}
			// What 048's trigger stores: the start of the next second.
			stamp := time.Now().Truncate(time.Second).Add(time.Second)
			user.SessionsValidAfter = &stamp
			return stamp, nil
		},
	}
	deps.Tokens = &mocks.MockRefreshTokenRepo{}
	deps.Devices = &mocks.MockDeviceRepo{}
	s := New(deps)
	h := s.Chain(s.setupRoutes())
	token := chainProbeSign(t, key, claims)

	send := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		return chainProbeSend(h, req)
	}

	ctx := context.Background()
	if err := memCache.Set(ctx, "confirm:"+claims.Subject, claims.ID, 5*time.Minute); err != nil {
		t.Fatalf("seed confirm window: %v", err)
	}
	// Warm the cached account state, so the test also proves the entry is
	// removed rather than left to expire.
	if rec := send(http.MethodGet, "/user/profile"); rec.Code != http.StatusOK {
		t.Fatalf("GET /user/profile before sign-out = %d %s, want 200", rec.Code, rec.Body.String())
	}

	if rec := send(http.MethodDelete, "/user/sessions"); rec.Code != http.StatusOK {
		t.Fatalf("DELETE /user/sessions = %d %s, want 200", rec.Code, rec.Body.String())
	}

	if rec := send(http.MethodGet, "/user/profile"); !gateRefused(rec) {
		t.Errorf("GET /user/profile with the signed-out token = %d %s, want the account gate's 401. "+
			"Sign-out-everywhere revoked the refresh tokens and left the access token working.",
			rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	if rec := send(http.MethodPost, "/auth/2fa/totp/setup"); !gateRefused(rec) {
		t.Errorf("POST /auth/2fa/totp/setup with the signed-out token = %d %s, want the account gate's 401. "+
			"The step-up window survived the sign-out: a copied token can enroll its own authenticator.",
			rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	if ok, _ := memCache.Exists(ctx, "confirm:"+claims.Subject); ok {
		t.Error("the confirm: step-up key survived sign-out-everywhere")
	}
}

// R5-AUTH-2: the factor-enrolment routes and POST /user/password read the
// cached account state, so for up to revocation.CacheTTL after an admin-plane
// revoke-all or forced reset (which stamp the row and cannot reach this
// process's cache) a copied token with a step-up window could still create a
// TOTP secret, replace the backup codes or register a passkey. Those routes
// now read the row.
func TestEnrolmentRoutesSeeAnAdminPlaneRevocationAtOnce(t *testing.T) {
	deps, key, memCache := chainProbeDeps(t)
	claims := chainProbeClaims()
	issued := time.Now().Add(-30 * time.Second)
	claims.IssuedAt = vjwt.NewNumericDate(issued)
	claims.NotBefore = vjwt.NewNumericDate(issued)

	user := &model.User{ID: claims.Subject, Email: "probe@example.com"}
	deps.Users = &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, _ string) (*model.User, error) {
			u := *user
			return &u, nil
		},
	}
	s := New(deps)
	h := s.Chain(s.setupRoutes())
	token := chainProbeSign(t, key, claims)
	send := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		return chainProbeSend(h, req)
	}
	ctx := context.Background()
	if err := memCache.Set(ctx, "confirm:"+claims.Subject, claims.ID, 5*time.Minute); err != nil {
		t.Fatalf("seed confirm window: %v", err)
	}
	// Warm the cached "live" verdict.
	if rec := send(http.MethodGet, "/user/profile"); rec.Code != http.StatusOK {
		t.Fatalf("GET /user/profile = %d %s, want 200", rec.Code, rec.Body.String())
	}

	// The admin gateway stamps the row. It cannot touch this cache.
	stamp := time.Now().Add(time.Second)
	user.SessionsValidAfter = &stamp

	for _, rt := range []struct{ method, path string }{
		{http.MethodPost, "/auth/2fa/totp/setup"},
		{http.MethodPost, "/auth/2fa/backup-codes"},
		{http.MethodPost, "/auth/2fa/webauthn/register/begin"},
		{http.MethodPost, "/auth/2fa/webauthn/register/finish"},
		{http.MethodPost, "/user/password"},
	} {
		if rec := send(rt.method, rt.path); !gateRefused(rec) {
			t.Errorf("%s %s inside the cache window after an admin-plane revocation = %d %s, want the account gate's 401",
				rt.method, rt.path, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
}
