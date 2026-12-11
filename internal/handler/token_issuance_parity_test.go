package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	vjwt "github.com/42-v/vault42/internal/jwt"
	"github.com/42-v/vault42/internal/middleware"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// What each issuance path signs, pinned where the paths can be compared.
//
// Three defects shared one shape: a path that signs a token decided for itself
// what a claim should say instead of reading it from the place that owns it.
// The federated callback wrote roles ["user"] whatever the account held. The
// password login wrote whatever client_id the request body named. The
// client-credentials grant wrote token_type "Bearer", the value that means "an
// end user's session", and the client row's role with no filter.

// unverifiedClaims reads the payload of a token without checking it. The tests
// here assert what was signed, and the signature is not what they are about.
func unverifiedClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("parse payload: %v", err)
	}
	return claims
}

// A federated sign-in carries the roles the account holds, by the same rules
// as a password login: reserved admin-tier names are stripped and an account
// with none gets the historical default.
func TestOAuth_Callback_RolesComeFromTheAccount(t *testing.T) {
	cases := []struct {
		name  string
		roles []string
		want  []string
	}{
		{"an account with no roles gets the default", nil, []string{"user"}},
		{"a role an admin assigned in place of user is honoured", []string{"restricted"}, []string{"restricted"}},
		{"an elevated application role is kept", []string{"user", "operator"}, []string{"user", "operator"}},
		{"an admin-tier name poked into the row is stripped", []string{"user", "super_admin", "Admin"}, []string{"user"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := oidcCallbackClaimsForRoles(t, tc.roles, nil)
			if !reflect.DeepEqual(claims.Roles, tc.want) {
				t.Fatalf("roles = %v, want %v: the callback must sign what the account holds, as "+
					"login, refresh and MFA completion do", claims.Roles, tc.want)
			}
			if claims.TokenType != vaultcrypto.TokenTypeBearer {
				t.Errorf("token_type = %q, want %q", claims.TokenType, vaultcrypto.TokenTypeBearer)
			}
		})
	}
}

// loginForClientID runs a successful password login whose body names bodyClientID,
// optionally with HTTP Basic client credentials, and returns the claims of the
// access token it issued.
func loginForClientID(t *testing.T, bodyClientID, basicID, basicSecret string) map[string]any {
	t.Helper()
	user := flaggedUser(t)
	user.MustResetPassword = false
	f := newForcedResetFixture(t, user, scopedClient(t, "s3cret", []string{"user:read"}, true))

	body := map[string]string{"email": "rider@legacy.test", "password": forcedResetPassword}
	if bodyClientID != "" {
		body["client_id"] = bodyClientID
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/login", jsonBody(t, body))
	req.RemoteAddr = "203.0.113.7:5000"
	if basicID != "" {
		req.Header.Set("Authorization", "Basic "+
			base64.StdEncoding.EncodeToString([]byte(basicID+":"+basicSecret)))
	}
	rec := httptest.NewRecorder()
	f.handler.Login(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login = %d, want 200: client credentials and client_id must never change "+
			"whether the user is logged in (body: %s)", rec.Code, rec.Body.String())
	}
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	decodeResponse(t, rec, &resp)
	return unverifiedClaims(t, resp.AccessToken)
}

// The client_id claim of a user token names a client only when the login
// request authenticated as that client. scopedClient registers "client-1" with
// the secret "s3cret".
func TestLogin_ClientIDClaimIsSignedOnlyForAnAuthenticatedClient(t *testing.T) {
	cases := []struct {
		name                 string
		body, basicID, basic string
		want                 any
	}{
		{"a registered client's id named in the body, no credentials", "client-1", "", "", nil},
		{"an unknown id named in the body", "no-such-client", "", "", nil},
		{"the right id with the wrong secret", "client-1", "client-1", "guess", nil},
		{"credentials for one client, another named in the body", "someone-else", "client-1", "s3cret", nil},
		{"credentials and a matching body", "client-1", "client-1", "s3cret", "client-1"},
		{"credentials and no body field", "", "client-1", "s3cret", "client-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := loginForClientID(t, tc.body, tc.basicID, tc.basic)
			if got := claims["client_id"]; got != tc.want {
				t.Fatalf("client_id claim = %v, want %v", got, tc.want)
			}
			if claims["token_type"] != vaultcrypto.TokenTypeBearer {
				t.Errorf("token_type = %v, want %q", claims["token_type"], vaultcrypto.TokenTypeBearer)
			}
		})
	}
}

// clientTokenClaims runs a client-credentials grant for a client row holding
// role and returns the claims of the token it issued.
func clientTokenClaims(t *testing.T, role string) map[string]any {
	t.Helper()
	const secret = "issuance-parity-secret"
	client := makeClientWithSecret(t, "client-001", "svc", secret, role, []string{"user:read"}, true)
	h := newTestClientHandler(t, &mocks.MockClientRepo{
		GetByIDFn: func(context.Context, string) (*model.Client, error) { return client, nil },
	})

	req := httptest.NewRequest(http.MethodPost, "/client/token", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("client-001:"+secret)))
	req.RemoteAddr = "10.0.0.1:5000"
	rec := httptest.NewRecorder()
	h.Token(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /client/token = %d: %s", rec.Code, rec.Body.String())
	}
	var resp ClientTokenResponse
	decodeResponse(t, rec, &resp)
	if resp.TokenType != "Bearer" {
		t.Errorf("response token_type = %q, want Bearer: that field is the RFC 6749 presentation "+
			"scheme and does not change with the claim", resp.TokenType)
	}
	return unverifiedClaims(t, resp.AccessToken)
}

// A client-credentials token says it is one. The claim is what the user routes
// refuse and the service routes require, so it must be exactly this value, and
// the token must carry nothing that belongs to a user session.
func TestClientToken_IsItsOwnTokenType(t *testing.T) {
	claims := clientTokenClaims(t, "service")

	if claims["token_type"] != vaultcrypto.TokenTypeClient {
		t.Fatalf("token_type = %v, want %q: a client token typed %q is accepted on every user route",
			claims["token_type"], vaultcrypto.TokenTypeClient, vaultcrypto.TokenTypeBearer)
	}
	if claims["sub"] != "client-001" || claims["client_id"] != "client-001" {
		t.Errorf("sub = %v, client_id = %v, want both to be the client id", claims["sub"], claims["client_id"])
	}
	if !reflect.DeepEqual(claims["roles"], []any{"service"}) {
		t.Errorf("roles = %v, want [service]", claims["roles"])
	}
	for _, name := range []string{"fingerprint", "acr", "amr", "auth_time"} {
		if _, present := claims[name]; present {
			t.Errorf("a client token carries %q, which describes a user session", name)
		}
	}
}

// Rows written before the role was validated may hold anything. An admin-tier
// name is dropped at the point it would become a signed claim; the grant itself
// still succeeds, because the client authenticates for its scopes.
func TestClientToken_AReservedRoleOnTheRowIsNotSigned(t *testing.T) {
	for _, role := range []string{"super_admin", "admin", "Admin", " SUPER_ADMIN "} {
		t.Run(role, func(t *testing.T) {
			claims := clientTokenClaims(t, role)
			if roles, present := claims["roles"]; present {
				t.Fatalf("roles = %v: a client row holding %q produced a signed admin-tier role", roles, role)
			}
		})
	}
}

// The per-client limiter key is the client id only when the token is a
// client-credentials token. On a user token client_id names the application
// the user signed in through, and keying on it let that user spend the
// service's budget.
func TestClientRateLimitKey_AUserTokenCannotChooseItsBucket(t *testing.T) {
	withClaims := func(tokenType, clientID string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/mint", nil)
		req.RemoteAddr = "203.0.113.9:1234"
		return req.WithContext(context.WithValue(req.Context(), middleware.ClaimsKey, &vaultcrypto.VaultClaims{
			RegisteredClaims: vjwt.RegisteredClaims{Subject: "user-1"},
			ClientID:         clientID,
			TokenType:        tokenType,
		}))
	}

	if got := ClientRateLimitKey(withClaims(vaultcrypto.TokenTypeClient, "svc-1")); got != "client:svc-1" {
		t.Errorf("client token key = %q, want client:svc-1", got)
	}
	for _, tokenType := range []string{vaultcrypto.TokenTypeBearer, vaultcrypto.TokenTypeChallenge, "mint", ""} {
		if got := ClientRateLimitKey(withClaims(tokenType, "svc-1")); got != "ip:203.0.113.9" {
			t.Errorf("token_type %q carrying client_id svc-1 keyed as %q, want the caller's own IP bucket",
				tokenType, got)
		}
	}
	if got := ClientRateLimitKey(withClaims(vaultcrypto.TokenTypeClient, "")); got != "ip:203.0.113.9" {
		t.Errorf("a client token with no client_id keyed as %q, want the IP bucket", got)
	}
}

// The handlers behind the service routes make the same test, for a chain that
// is ever built without middleware.AuthClient in front of them.
func TestServiceHandlersRefuseAUserTokenCarryingAClientID(t *testing.T) {
	userToken := func(req *http.Request) *http.Request {
		return req.WithContext(context.WithValue(req.Context(), middleware.ClaimsKey, &vaultcrypto.VaultClaims{
			RegisteredClaims: vjwt.RegisteredClaims{Subject: "user-1"},
			ClientID:         svcDocHandlerClientA,
			Scopes:           []string{MintScope, "svcdoc:read"},
			TokenType:        vaultcrypto.TokenTypeBearer,
		}))
	}

	t.Run("mint", func(t *testing.T) {
		rec := httptest.NewRecorder()
		newMintTestHandler(t, nil).Mint(rec, userToken(httptest.NewRequest(http.MethodPost, "/mint", strings.NewReader(`{}`))))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "client_credentials_required") {
			t.Fatalf("POST /mint = %d %s, want 403 client_credentials_required", rec.Code, rec.Body.String())
		}
	})
	t.Run("service documents", func(t *testing.T) {
		rec := httptest.NewRecorder()
		if _, ok := requireClient(rec, userToken(httptest.NewRequest(http.MethodGet, "/service/documents/user-1", nil))); ok {
			t.Fatal("requireClient admitted a user token because it carried a client_id")
		}
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})
}
