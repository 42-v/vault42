package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
)

// V42C-2. A pending provider link is an authority: confirming it attaches a
// provider identity to an account without that account's owner signing in.
// Under cmd/vault's wiring every consumer sees the cache through cache.NewBound,
// so an oauth_link: entry written straight to the backend, with a token and a
// cookie value of the writer's choosing, has to read as absent.
func TestOAuth_ConfirmLink_RefusesAnEntryPlantedInTheCacheBackend(t *testing.T) {
	victim := &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}
	f := newLinkFlow(t, victim, nil)

	backend := cache.NewMemoryCache()
	t.Cleanup(func() { backend.Close() })
	f.h.cache = cache.NewBound(backend, []byte("server-hmac-secret-the-writer-does-not-have"))
	ctx := context.Background()

	const token, browser = "attacker-chosen-link-token", "attacker-chosen-cookie-value"
	record, _ := json.Marshal(pendingOAuthLink{
		UserID:         victim.ID,
		Provider:       "google",
		ProviderUserID: "attackers-own-google-subject",
		Email:          victim.Email,
		BrowserHash:    vaultcrypto.SHA256Hex(browser),
	})
	if err := backend.Set(ctx, oauthLinkKeyPrefix+vaultcrypto.SHA256Hex(token), string(record), 15*time.Minute); err != nil {
		t.Fatal(err)
	}

	assertLinkConfirmationInvalid(t, f.confirm(token, &http.Cookie{Name: oauthLinkCookie, Value: browser}))
	if len(f.linked) != 0 {
		t.Fatalf("a planted cache entry linked %+v", f.linked[0])
	}

	// Control: a link the server itself started, through the same bound cache,
	// still confirms.
	started, cookie := f.startedLink(t)
	if out := f.confirm(started, cookie); out.Header().Get("Location") != "https://vault.test/login" {
		t.Fatalf("a genuine link was refused through the bound cache: %d %q", out.Code, out.Header().Get("Location"))
	}
	if len(f.linked) != 1 || f.linked[0].UserID != victim.ID {
		t.Fatalf("genuine link not written: %+v", f.linked)
	}
}
