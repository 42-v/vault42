package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/handler"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

type stubRevocationFeed struct{}

func (stubRevocationFeed) ListRevoked(context.Context, time.Duration, string, int) (*model.RevocationPage, error) {
	return &model.RevocationPage{AsOf: time.Unix(1, 0)}, nil
}

func TestWiring_RevocationFeedIsMountedOnlyWhenEnabled(t *testing.T) {
	deps := startTestDeps(t, "127.0.0.1:0")
	deps.Revocations = stubRevocationFeed{}
	if code, _ := routeStatus(t, deps, http.MethodGet, "/revocations"); code != http.StatusNotFound {
		t.Errorf("GET /revocations = %d by default, want 404: an upgrade turned the feed on", code)
	}
	deps.Config.RevocationFeed = true
	if code, _ := routeStatus(t, deps, http.MethodGet, "/revocations"); code != http.StatusUnauthorized {
		t.Errorf("GET /revocations with no token = %d, want 401", code)
	}
}

// The feed names accounts, so it takes a service client granted its own scope:
// not a user session, not another scope, not a client revoked since.
func TestRevocationFeedTakesOnlyALiveClientWithItsScope(t *testing.T) {
	for name, tc := range map[string]struct {
		tokenType, scope string
		active           bool
		want             int
	}{
		"its own scope":    {vaultcrypto.TokenTypeClient, handler.RevocationsScope, true, http.StatusOK},
		"another scope":    {vaultcrypto.TokenTypeClient, "svcdoc:read", true, http.StatusForbidden},
		"a user session":   {"Bearer", handler.RevocationsScope, true, http.StatusUnauthorized},
		"a revoked client": {vaultcrypto.TokenTypeClient, handler.RevocationsScope, false, http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			deps, key, _ := chainProbeDeps(t)
			deps.Revocations = stubRevocationFeed{}
			deps.Config.RevocationFeed = true
			deps.Clients = &mocks.MockClientRepo{GetByIDFn: func(context.Context, string) (*model.Client, error) {
				return &model.Client{ID: "client-1", Active: tc.active}, nil
			}}
			s := New(deps)
			h := s.Chain(s.setupRoutes())

			claims := chainProbeClaims()
			claims.Subject, claims.ClientID = "client-1", "client-1"
			claims.TokenType, claims.Scopes = tc.tokenType, []string{tc.scope}
			rec := chainProbeSend(h, chainProbeRequest(http.MethodGet, "/revocations", chainProbeSign(t, key, claims)))
			if rec.Code != tc.want {
				t.Errorf("status = %d %s, want %d", rec.Code, strings.TrimSpace(rec.Body.String()), tc.want)
			}
		})
	}
}
