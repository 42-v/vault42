package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

func resetHandlerFor(store *resetKeyRecorder, users *mocks.MockUserRepo) *PasswordHandler {
	return NewPasswordHandler(
		users, &mocks.MockPasswordHistoryRepo{}, &mocks.MockRefreshTokenRepo{},
		nil, newTestAuditLogger(), store,
		"https://vault.test", "TestVault", "", 15, nil, false,
	)
}

func requestReset(t *testing.T, h *PasswordHandler) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/auth/password/reset",
		strings.NewReader(`{"email":"rider@example.test"}`))
	rec := httptest.NewRecorder()
	h.ResetRequest(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func someUser() *mocks.MockUserRepo {
	return &mocks.MockUserRepo{
		GetByEmailFn: func(_ context.Context, e string) (*model.User, error) {
			return &model.User{ID: "u-1", Email: e}, nil
		},
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "rider@example.test"}, nil
		},
	}
}

// The per-IP limiter does not bound this. Anyone who knows the address could mail
// the holder at will from a pool of addresses, and each request retired the link
// the holder was in the middle of using. sendResetLink has refused that since
// the forced-reset path was written; this route never did.
func TestAResetRequestWithinTheWindowSendsNothingAndKeepsTheLink(t *testing.T) {
	store := &resetKeyRecorder{MemoryCache: cache.NewMemoryCache()}
	defer store.Close()
	h := resetHandlerFor(store, someUser())

	requestReset(t, h)
	requestReset(t, h)

	if len(store.resetKeys) != 1 {
		t.Fatalf("two requests in the window minted %d links, want 1", len(store.resetKeys))
	}
	if got, err := store.Get(context.Background(), store.resetKeys[0]); err != nil || got != "u-1" {
		t.Errorf("the first link did not survive the second request: value %q, err %v", got, err)
	}
}

// A reservation that cannot be taken is an unthrottled send, and the token needs
// this same cache to be stored at all, so nothing goes out.
func TestAResetRequestFailsClosedWhenTheReservationCannotBeTaken(t *testing.T) {
	store := &reservationFailsCache{resetKeyRecorder{MemoryCache: cache.NewMemoryCache()}}
	defer store.Close()
	h := NewPasswordHandler(
		someUser(), &mocks.MockPasswordHistoryRepo{}, &mocks.MockRefreshTokenRepo{},
		nil, newTestAuditLogger(), store,
		"https://vault.test", "TestVault", "", 15, nil, false,
	)

	req := httptest.NewRequest(http.MethodPost, "/auth/password/reset",
		strings.NewReader(`{"email":"rider@example.test"}`))
	rec := httptest.NewRecorder()
	h.ResetRequest(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want the same 200 every other path answers", rec.Code)
	}
	if len(store.resetKeys) != 0 {
		t.Errorf("minted %d links with no reservation", len(store.resetKeys))
	}
}

type reservationFailsCache struct{ resetKeyRecorder }

func (*reservationFailsCache) SetIfNotExists(context.Context, string, string, time.Duration) (bool, error) {
	return false, errors.New("redis: i/o timeout")
}

// A confirm burns its link before the password checks, by design, so a user who
// picked a password they had used before has to ask again. The window must not
// stand between them and the fresh link: redeeming one proved they hold the inbox.
func TestRedeemingALinkReleasesTheWindowForTheNextOne(t *testing.T) {
	store := &resetKeyRecorder{MemoryCache: cache.NewMemoryCache()}
	defer store.Close()
	h := resetHandlerFor(store, someUser())

	requestReset(t, h)
	if len(store.resetKeys) != 1 {
		t.Fatalf("minted %d links, want 1", len(store.resetKeys))
	}
	if err := store.Set(context.Background(), "reset:"+sha256HexForTest("the-token"), "u-1", time.Hour); err != nil {
		t.Fatal(err)
	}
	// And make it the account's current link, as an issue would: a link the
	// request above superseded is refused before it redeems anything.
	if err := store.Set(context.Background(), "pwreset_user:u-1", sha256HexForTest("the-token"), time.Hour); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/password/reset/confirm",
		strings.NewReader(`{"token":"the-token","password":"a long enough replacement"}`))
	rec := httptest.NewRecorder()
	h.ResetConfirm(rec, req)

	before := len(store.resetKeys)
	requestReset(t, h)
	if len(store.resetKeys) != before+1 {
		t.Errorf("after redeeming a link (status %d) the next request minted %d, want 1",
			rec.Code, len(store.resetKeys)-before)
	}
}

func sha256HexForTest(s string) string { return vaultcrypto.SHA256Hex(s) }
