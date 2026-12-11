package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/email"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/oauth2"
	"github.com/42-v/vault42/internal/service"
	"github.com/42-v/vault42/tests/mocks"
)

// A provider identity used to be attached to any existing account whose address
// the provider named, on the provider's word, before the second factor, with no
// mail to the owner. These tests pin the replacement: the callback writes
// nothing for an account that already exists, the owner is asked by mail, and
// the mailed link is honored only in the browser that ran the sign-in.

// linkMailbox is an email.Sender that keeps what it was asked to send. Mail on
// this path goes through deferwork, so reads wait for it.
type linkMailbox struct {
	mu   sync.Mutex
	sent []linkMail
}

type linkMail struct{ to, subject, body string }

func (m *linkMailbox) Send(_ context.Context, _ email.Address, to, subject, htmlBody, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, linkMail{to, subject, htmlBody})
	return nil
}

func (m *linkMailbox) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sent)
}

// wait returns the first n mails, failing the test if they do not arrive.
func (m *linkMailbox) wait(t *testing.T, n int) []linkMail {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m.count() >= n {
			m.mu.Lock()
			defer m.mu.Unlock()
			return append([]linkMail(nil), m.sent...)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected %d mail(s), got %d", n, m.count())
	return nil
}

// settle gives a deferred mail the chance to arrive before a test asserts that
// none did.
func (m *linkMailbox) settle() int {
	time.Sleep(150 * time.Millisecond)
	return m.count()
}

type linkFlow struct {
	h       *OAuthHandler
	mailbox *linkMailbox
	acct    *model.User
	linked  []*model.SocialAccount
	created []*model.User
	claimed []string
}

// newLinkFlow builds a callback whose provider asserts a verified address that
// belongs to acct (nil: to nobody), against a real cache.
func newLinkFlow(t *testing.T, acct *model.User, provider *mockProvider) *linkFlow {
	t.Helper()
	f := &linkFlow{mailbox: &linkMailbox{}, acct: acct}

	shared := cache.NewMemoryCache()
	t.Cleanup(func() { shared.Close() })

	users := &mocks.MockUserRepo{
		GetByEmailFn: func(context.Context, string) (*model.User, error) { return f.acct, nil },
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			if f.acct != nil && f.acct.ID == id {
				return f.acct, nil
			}
			return &model.User{ID: id, Email: "oauth@example.com", EmailVerified: true}, nil
		},
		CreateFn: func(_ context.Context, u *model.User) error {
			f.created = append(f.created, u)
			return nil
		},
		ClearImportPendingFn: func(_ context.Context, id string) error {
			f.claimed = append(f.claimed, id)
			return nil
		},
	}
	social := &mocks.MockSocialAccountRepo{
		GetByProviderAndIDFn: func(_ context.Context, p, id string) (*model.SocialAccount, error) {
			for _, a := range f.linked {
				if a.Provider == p && a.ProviderUserID == id {
					return a, nil
				}
			}
			return nil, nil
		},
		CreateFn: func(_ context.Context, a *model.SocialAccount) error {
			f.linked = append(f.linked, a)
			return nil
		},
	}

	if provider == nil {
		provider = &mockProvider{name: "google"}
	}
	tokenSvc, _ := newTestTokenService(t)
	f.h = NewOAuthHandler(
		map[string]oauth2.Provider{provider.name: provider},
		[]byte("test-hmac-secret-32-bytes-long!!"), shared, "https://vault.test",
		users, social, &mocks.MockRefreshTokenRepo{},
		nil, tokenSvc, nil, newTestAuditLogger(), false,
	)
	f.h.SetMailer(email.NewMailer(nil, f.mailbox, nil, email.Branding{AppName: "TestVault"}, nil))
	return f
}

// callback runs one provider sign-in to completion and returns the response.
func (f *linkFlow) callback(t *testing.T, provider string) *httptest.ResponseRecorder {
	t.Helper()
	nonce, err := vaultcrypto.RandomHex(8)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.h.cache.Set(context.Background(), "oauth_state:"+nonce, "verifier", 10*time.Minute); err != nil {
		t.Fatalf("seed pkce verifier: %v", err)
	}
	state := signedOAuthState(provider, nonce,
		fmt.Sprintf("%d", time.Now().Add(10*time.Minute).Unix()), []byte("test-hmac-secret-32-bytes-long!!"))
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth2/callback/"+provider+"?state="+state+"&code=c", nil)
	req.AddCookie(testOAuthCookie())
	req.SetPathValue("provider", provider)
	req.RemoteAddr = "10.0.0.1:5000"
	rec := httptest.NewRecorder()
	f.h.Callback(rec, req)
	return rec
}

func (f *linkFlow) confirm(token string, browser *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/auth/oauth2/link/confirm?token="+token, nil)
	if browser != nil {
		req.AddCookie(browser)
	}
	rec := httptest.NewRecorder()
	f.h.ConfirmLink(rec, req)
	return rec
}

var linkTokenRE = regexp.MustCompile(`/auth/oauth2/link/confirm\?token=([0-9a-f]{64})`)

func linkTokenFrom(t *testing.T, m linkMail) string {
	t.Helper()
	match := linkTokenRE.FindStringSubmatch(m.body)
	if match == nil {
		t.Fatalf("confirmation mail carries no link: %s", m.body)
	}
	return match[1]
}

func linkCookieFrom(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == oauthLinkCookie && c.Value != "" {
			return c
		}
	}
	return nil
}

func assertLinkConfirmationRequired(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "https://vault.test/oauth/callback#error=link_confirmation_required" {
		t.Fatalf("SECURITY: redirect %q; an identity that is not linked to the existing account "+
			"must end in the link-confirmation outcome, with no code to exchange", loc)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == refreshTokenCookie && c.Value != "" {
			t.Fatal("SECURITY: issued a refresh cookie on an unconfirmed link")
		}
	}
}

// The finding itself: a second provider names a local account's address as
// verified. It used to be signed in as that account with a permanent link.
func TestOAuth_Callback_ExistingAccountIsNotLinkedOnTheProvidersWord(t *testing.T) {
	victim := &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}
	f := newLinkFlow(t, victim, nil)

	rec := f.callback(t, "google")

	assertLinkConfirmationRequired(t, rec)
	if len(f.linked) != 0 {
		t.Fatalf("SECURITY: the callback linked %s/%s to %s without the owner's confirmation",
			f.linked[0].Provider, f.linked[0].ProviderUserID, f.linked[0].UserID)
	}
	if len(f.created) != 0 {
		t.Fatal("created an account for an address that already has one")
	}

	mails := f.mailbox.wait(t, 1)
	if mails[0].to != victim.Email {
		t.Fatalf("confirmation went to %q, want the account's own address", mails[0].to)
	}
	if !strings.Contains(mails[0].body, "google") {
		t.Errorf("confirmation mail does not name the provider: %s", mails[0].body)
	}
	if linkCookieFrom(rec) == nil {
		t.Fatal("the callback did not bind the pending link to this browser")
	}
}

// An imported account's email_verified was set by the import. A provider
// asserting its address must not be able to claim it.
func TestOAuth_Callback_ImportedAccountIsNotClaimedByAProviderAssertion(t *testing.T) {
	imported := &model.User{ID: "imported", Email: "oauth@example.com", EmailVerified: true, ImportPending: true}
	f := newLinkFlow(t, imported, nil)

	rec := f.callback(t, "google")

	assertLinkConfirmationRequired(t, rec)
	if len(f.linked) != 0 {
		t.Fatal("SECURITY: an imported, unclaimed account was linked on the provider's assertion")
	}
	if len(f.claimed) != 0 {
		t.Fatal("SECURITY: import_pending was cleared by a callback that proved nothing about the mailbox")
	}
}

// The mailed link is a consent prompt delivered to the owner. Opened anywhere
// but the browser that ran the provider sign-in it must change nothing, and it
// must not be spent either, or a mail scanner would burn it.
func TestOAuth_ConfirmLink_OnlyInTheBrowserThatSignedIn(t *testing.T) {
	victim := &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}
	f := newLinkFlow(t, victim, nil)

	rec := f.callback(t, "google")
	token := linkTokenFrom(t, f.mailbox.wait(t, 1)[0])
	browser := linkCookieFrom(rec)
	if browser == nil {
		t.Fatal("no browser-binding cookie")
	}

	for name, c := range map[string]*http.Cookie{
		"no cookie":    nil,
		"wrong cookie": {Name: oauthLinkCookie, Value: strings.Repeat("0", 64)},
	} {
		out := f.confirm(token, c)
		if loc := out.Header().Get("Location"); loc != "https://vault.test/oauth/callback#error=link_confirmation_invalid" {
			t.Fatalf("%s: redirect %q, want link_confirmation_invalid", name, loc)
		}
		if len(f.linked) != 0 {
			t.Fatalf("SECURITY: %s: the owner's click attached somebody else's provider identity", name)
		}
	}
	if out := f.confirm(strings.Repeat("a", 64), browser); !strings.HasSuffix(out.Header().Get("Location"), "link_confirmation_invalid") {
		t.Fatalf("unknown token: redirect %q", out.Header().Get("Location"))
	}

	// The same link still works for the person it was meant for.
	out := f.confirm(token, &http.Cookie{Name: oauthLinkCookie, Value: browser.Value})
	if out.Code != http.StatusFound || out.Header().Get("Location") != "https://vault.test/login" {
		t.Fatalf("confirmation in the right browser: %d %q", out.Code, out.Header().Get("Location"))
	}
	if len(f.linked) != 1 || f.linked[0].UserID != "victim" || f.linked[0].ProviderUserID != "provider-user-123" {
		t.Fatalf("confirmation did not link the identity: %+v", f.linked)
	}
	for _, c := range out.Result().Cookies() {
		if c.Name == refreshTokenCookie && c.Value != "" {
			t.Fatal("confirming a link must not be a sign-in")
		}
	}

	// The owner is told, and the link is single use.
	mails := f.mailbox.wait(t, 2)
	if mails[1].to != victim.Email || strings.Contains(mails[1].body, "/auth/oauth2/link/confirm") {
		t.Fatalf("second mail is not the link notice to the owner: to=%q", mails[1].to)
	}
	if again := f.confirm(token, &http.Cookie{Name: oauthLinkCookie, Value: browser.Value}); !strings.HasSuffix(again.Header().Get("Location"), "link_confirmation_invalid") {
		t.Fatalf("a spent link was honored again: %q", again.Header().Get("Location"))
	}
	if len(f.linked) != 1 {
		t.Fatalf("a spent link wrote a second row: %d", len(f.linked))
	}
}

// Confirming is the proof the import's own claim link asks for, so it is where
// an imported account is claimed.
func TestOAuth_ConfirmLink_ClaimsAnImportedAccount(t *testing.T) {
	imported := &model.User{ID: "imported", Email: "oauth@example.com", EmailVerified: true, ImportPending: true}
	f := newLinkFlow(t, imported, nil)

	rec := f.callback(t, "google")
	token := linkTokenFrom(t, f.mailbox.wait(t, 1)[0])
	f.confirm(token, linkCookieFrom(rec))

	if len(f.linked) != 1 {
		t.Fatalf("confirmation did not link: %+v", f.linked)
	}
	if len(f.claimed) != 1 || f.claimed[0] != "imported" {
		t.Fatalf("confirmation did not clear import_pending: %v", f.claimed)
	}
}

// The account is judged as it is when the link is opened.
func TestOAuth_ConfirmLink_RefusesAnAccountThatChangedMeanwhile(t *testing.T) {
	locked := time.Now().Add(time.Hour)
	for name, change := range map[string]func(*model.User){
		"banned":        func(u *model.User) { u.Banned = true },
		"disabled":      func(u *model.User) { u.Disabled = true },
		"deleted":       func(u *model.User) { u.Deleted = true },
		"locked":        func(u *model.User) { u.LockedUntil = &locked },
		"email changed": func(u *model.User) { u.Email = "moved@example.com" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newLinkFlow(t, &model.User{ID: "acct", Email: "oauth@example.com", EmailVerified: true}, nil)
			rec := f.callback(t, "google")
			token := linkTokenFrom(t, f.mailbox.wait(t, 1)[0])
			change(f.acct)

			out := f.confirm(token, linkCookieFrom(rec))
			if !strings.HasSuffix(out.Header().Get("Location"), "link_confirmation_invalid") {
				t.Fatalf("redirect %q, want link_confirmation_invalid", out.Header().Get("Location"))
			}
			if len(f.linked) != 0 {
				t.Fatalf("SECURITY: linked an identity to a %s account", name)
			}
		})
	}
}

// The callback is reachable by anyone who can complete a provider sign-in
// naming the address, and the mail goes to a third party.
func TestOAuth_Callback_LinkConfirmationMailIsThrottledAndStateBlind(t *testing.T) {
	f := newLinkFlow(t, &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}, nil)
	for i := 0; i < 3; i++ {
		assertLinkConfirmationRequired(t, f.callback(t, "google"))
	}
	f.mailbox.wait(t, 1)
	if n := f.mailbox.settle(); n != 1 {
		t.Fatalf("%d confirmation mails for three callbacks inside the interval, want 1", n)
	}

	// A banned account answers the same and is mailed nothing.
	b := newLinkFlow(t, &model.User{ID: "banned", Email: "oauth@example.com", EmailVerified: true, Banned: true}, nil)
	rec := b.callback(t, "google")
	assertLinkConfirmationRequired(t, rec)
	if n := b.mailbox.settle(); n != 0 {
		t.Fatalf("mailed a link confirmation to a banned account (%d)", n)
	}
	if linkCookieFrom(rec) != nil {
		t.Error("set a link cookie with no pending link behind it")
	}
}

// An address nobody holds is still a new account, linked as it is created.
func TestOAuth_Callback_NewAccountStillSignsInAndLinks(t *testing.T) {
	f := newLinkFlow(t, nil, nil)

	rec := f.callback(t, "google")

	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "#code=") {
		t.Fatalf("new account: %d %q, want a redirect carrying an exchange code", rec.Code, rec.Header().Get("Location"))
	}
	if len(f.created) != 1 || len(f.linked) != 1 || f.linked[0].UserID != f.created[0].ID {
		t.Fatalf("new account was not created and linked: created=%d linked=%d", len(f.created), len(f.linked))
	}
	if n := f.mailbox.settle(); n != 0 {
		t.Fatalf("sent %d link mails for a brand-new account", n)
	}
}

// A provider with an allowed-domain list speaks only for those domains.
func TestOAuth_Callback_ProviderIsHeldToItsAllowedEmailDomains(t *testing.T) {
	partner := func(addr string) *mockProvider {
		return &mockProvider{name: "partner", userInfoFn: func(context.Context, string) (*oauth2.UserInfo, error) {
			return &oauth2.UserInfo{ID: "partner-sub-1", Email: addr, EmailVerified: true}, nil
		}}
	}
	allow := map[string][]string{"partner": {"Partner.Example"}}

	for _, addr := range []string{"ceo@victim.example", "x@eu.partner.example", "x@partner.example.evil.test"} {
		// Outside the list: refused the same way whether or not the address is
		// registered, with nothing created, linked or mailed.
		for _, acct := range []*model.User{nil, {ID: "victim", Email: addr, EmailVerified: true}} {
			f := newLinkFlow(t, acct, partner(addr))
			f.h.SetAllowedEmailDomains(allow)
			rec := f.callback(t, "partner")
			if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound ||
				loc != "https://vault.test/oauth/callback#error=email_domain_not_allowed" {
				t.Fatalf("%s (existing=%v): %d %q, want email_domain_not_allowed", addr, acct != nil, rec.Code, loc)
			}
			if len(f.created) != 0 || len(f.linked) != 0 || f.mailbox.settle() != 0 {
				t.Fatalf("SECURITY: %s: a provider outside its domains created=%d linked=%d mailed=%d",
					addr, len(f.created), len(f.linked), f.mailbox.count())
			}
		}
	}

	// Inside the list the provider behaves as before.
	f := newLinkFlow(t, nil, partner("someone@partner.example"))
	f.h.SetAllowedEmailDomains(allow)
	if rec := f.callback(t, "partner"); !strings.Contains(rec.Header().Get("Location"), "#code=") {
		t.Fatalf("allowed domain was refused: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// A provider with no list is unrestricted.
	g := newLinkFlow(t, nil, nil)
	g.h.SetAllowedEmailDomains(allow)
	if rec := g.callback(t, "google"); !strings.Contains(rec.Header().Get("Location"), "#code=") {
		t.Fatalf("a provider without a list was restricted: %q", rec.Header().Get("Location"))
	}
}

// A password reset is what an owner does when somebody else may be able to get
// in. A provider link is a way in the new password does not touch.
func TestResetConfirm_RemovesFederatedLinks(t *testing.T) {
	token := "reset-token-social-links"
	cacheKey := "reset:" + vaultcrypto.SHA256Hex(token)

	users := &mocks.MockUserRepo{
		GetByIDFn: func(_ context.Context, id string) (*model.User, error) {
			return &model.User{ID: id, Email: "user@example.com"}, nil
		},
		UpdatePasswordFn: func(context.Context, string, string) error { return nil },
	}
	newHandler := func(social *mocks.MockSocialAccountRepo) *PasswordHandler {
		mockCache := &mocks.MockCache{
			GetAndDeleteFn: func(_ context.Context, key string) (string, error) {
				if key == cacheKey {
					return "user-123", nil
				}
				return "", cache.ErrNotFound
			},
			SetFn: func(context.Context, string, string, time.Duration) error { return nil },
			// 1.2.0 looks the token up before spending it with GetAndDelete.
			GetFn: func(_ context.Context, key string) (string, error) {
				if key == cacheKey {
					return "user-123", nil
				}
				return "", cache.ErrNotFound
			},
		}
		h := NewPasswordHandler(
			users, &mocks.MockPasswordHistoryRepo{}, &mocks.MockRefreshTokenRepo{},
			&mocks.MockEmailSender{}, newTestAuditLogger(), mockCache,
			"https://vault.test", "TestVault", "", 15, nil, false,
		)
		h.SetSocialAccounts(social)
		return h
	}
	reset := func(h *PasswordHandler) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/auth/password/reset/confirm",
			jsonBody(t, map[string]string{"token": token, "password": "aBrandNewStrongP@ss1"}))
		req.RemoteAddr = "127.0.0.1:9999"
		rec := httptest.NewRecorder()
		h.ResetConfirm(rec, req)
		return rec
	}

	var unlinked []string
	rec := reset(newHandler(&mocks.MockSocialAccountRepo{
		DeleteAllForUserFn: func(_ context.Context, userID string) error {
			unlinked = append(unlinked, userID)
			return nil
		},
	}))
	if rec.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body.String())
	}
	if len(unlinked) != 1 || unlinked[0] != "user-123" {
		t.Fatalf("SECURITY: a completed password reset left the account's provider links in place (%v)", unlinked)
	}

	// The reset must not report success while a link it could not remove stands.
	rec = reset(newHandler(&mocks.MockSocialAccountRepo{
		DeleteAllForUserFn: func(context.Context, string) error { return fmt.Errorf("db down") },
	}))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "social_unlink_failed") {
		t.Fatalf("unlink failure: %d %s, want 500 social_unlink_failed", rec.Code, rec.Body.String())
	}

	// R5-PLAT-8. And the refusal must hold something back: the password is not
	// changed when the links could not be removed.
	passwordWrites := 0
	users.UpdatePasswordFn = func(context.Context, string, string) error { passwordWrites++; return nil }
	rec = reset(newHandler(&mocks.MockSocialAccountRepo{
		DeleteAllForUserFn: func(context.Context, string) error { return fmt.Errorf("db down") },
	}))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("unlink failure: %d %s, want 500", rec.Code, rec.Body.String())
	}
	if passwordWrites != 0 {
		t.Fatal("the reset answered social_unlink_failed with the new password already written: the refusal held nothing back")
	}
}

// R5-PLAT-9. Link confirmation is a consent prompt, and a generic provider that
// lies about the address can run the sign-in in the owner's own browser, where
// the same-browser binding holds. Such a provider no longer offers a link to an
// existing account until the operator names the domains it is an authority for.
func TestOAuth_Callback_GenericProviderWithoutDomainsOffersNoLink(t *testing.T) {
	victim := func() *model.User { return &model.User{ID: "victim", Email: "ceo@victim.example", EmailVerified: true} }
	liar := &mockProvider{name: "partner", userInfoFn: func(context.Context, string) (*oauth2.UserInfo, error) {
		return &oauth2.UserInfo{ID: "attacker-sub", Email: "ceo@victim.example", EmailVerified: true}, nil
	}}

	f := newLinkFlow(t, victim(), liar)
	rec := f.callback(t, "partner")
	assertLinkConfirmationRequired(t, rec) // the same answer, blind to the account's existence
	if linkCookieFrom(rec) != nil || f.mailbox.settle() != 0 || len(f.linked) != 0 {
		t.Fatalf("SECURITY: a generic provider with no allowed domains started a link confirmation for an existing account (%d %q, mailed=%d)",
			rec.Code, rec.Header().Get("Location"), f.mailbox.count())
	}

	// With a list naming the domain the operator has vouched for it: unchanged.
	g := newLinkFlow(t, victim(), liar)
	g.h.SetAllowedEmailDomains(map[string][]string{"partner": {"victim.example"}})
	assertLinkConfirmationRequired(t, g.callback(t, "partner"))

	// A new account through the same provider still signs in.
	n := newLinkFlow(t, nil, liar)
	if rec := n.callback(t, "partner"); !strings.Contains(rec.Header().Get("Location"), "#code=") {
		t.Fatalf("a generic provider could no longer create an account: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

// linkFaultCache is a flow's cache with one of two faults: the pending-link
// write refused, or the pending link taken by a concurrent confirmation between
// this confirmation's read and its consume.
type linkFaultCache struct {
	cache.Cache
	refuseLinkWrite bool
	loseConsume     bool
}

func (c *linkFaultCache) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if c.refuseLinkWrite && strings.HasPrefix(key, oauthLinkKeyPrefix) {
		return errors.New("cache: write refused")
	}
	return c.Cache.Set(ctx, key, value, ttl)
}

func (c *linkFaultCache) GetAndDelete(ctx context.Context, key string) (string, error) {
	if c.loseConsume && strings.HasPrefix(key, oauthLinkKeyPrefix) {
		c.Delete(ctx, key)
	}
	return c.Cache.GetAndDelete(ctx, key)
}

func assertLinkConfirmationInvalid(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound ||
		loc != "https://vault.test/oauth/callback#error=link_confirmation_invalid" {
		t.Fatalf("%d %q, want a redirect to link_confirmation_invalid", rec.Code, loc)
	}
}

// startedLink runs the callback for the account acct and returns the mailed
// token and the browser-binding cookie.
func (f *linkFlow) startedLink(t *testing.T) (string, *http.Cookie) {
	t.Helper()
	rec := f.callback(t, "google")
	token := linkTokenFrom(t, f.mailbox.wait(t, 1)[0])
	browser := linkCookieFrom(rec)
	if browser == nil {
		t.Fatal("no browser-binding cookie")
	}
	return token, browser
}

// linkEntropy fails the nth entropy read of exactly size bytes and serves every
// other read from the real source. RandomHex(32) reads 32 bytes and RandomUUID
// 16, so the size picks which kind of draw fails.
type linkEntropy struct {
	mu        sync.Mutex
	size, nth int
	seen      int
}

func (e *linkEntropy) Read(p []byte) (int, error) {
	if len(p) == e.size {
		e.mu.Lock()
		e.seen++
		n := e.seen
		e.mu.Unlock()
		if n == e.nth {
			return 0, errors.New("entropy source exhausted")
		}
	}
	return handlerRandReal.Read(p)
}

// A link whose token or browser binding cannot be drawn is not offered: no
// cookie, no mail, the usual answer, and the failure in the log.
func TestOAuth_Callback_NoLinkIsOfferedWithoutEntropy(t *testing.T) {
	for name, nth := range map[string]int{"token": 1, "browser binding": 2} {
		t.Run(name, func(t *testing.T) {
			f := newLinkFlow(t, &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}, nil)
			logs := captureLog(t)
			handlerRandUse(t, &linkEntropy{size: 32, nth: nth})

			rec := f.callback(t, "google")

			assertLinkConfirmationRequired(t, rec)
			if linkCookieFrom(rec) != nil {
				t.Error("bound the browser to a link that was never stored")
			}
			if n := f.mailbox.settle(); n != 0 {
				t.Errorf("mailed %d link(s) that cannot be confirmed", n)
			}
			if !strings.Contains(logs.String(), "oauth: could not start link confirmation for victim") ||
				!strings.Contains(logs.String(), "entropy source exhausted") {
				t.Errorf("the failed start was not logged: %q", logs.String())
			}
		})
	}
}

// A link row needs an ID. Without one the confirmation is refused and nothing
// is written.
func TestOAuth_ConfirmLink_NoLinkIsWrittenWithoutAnID(t *testing.T) {
	f := newLinkFlow(t, &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}, nil)
	token, browser := f.startedLink(t)
	handlerRandUse(t, &linkEntropy{size: 16, nth: 1})

	assertLinkConfirmationInvalid(t, f.confirm(token, browser))
	if len(f.linked) != 0 {
		t.Fatalf("wrote a link with no generated ID: %+v", f.linked)
	}
}

// A restricted provider admits an address only by the domain after its "@".
// A string with no "@" is not an address in the domain it spells.
func TestOAuth_EmailDomainAllowed_NeedsADomainAfterTheAt(t *testing.T) {
	h := &OAuthHandler{}
	h.SetAllowedEmailDomains(map[string][]string{"partner": {"partner.example"}})
	for _, addr := range []string{"partner.example", "someone@"} {
		if h.emailDomainAllowed("partner", addr) {
			t.Errorf("%q was admitted as an address in partner.example", addr)
		}
	}
	if !h.emailDomainAllowed("partner", "someone@partner.example") {
		t.Error("an address in the allowed domain was refused")
	}
}

// A locked account is mailed no link; the callback answers as for any other.
func TestOAuth_Callback_LockedAccountIsMailedNoLink(t *testing.T) {
	until := time.Now().Add(time.Hour)
	f := newLinkFlow(t, &model.User{ID: "locked", Email: "oauth@example.com", EmailVerified: true, LockedUntil: &until}, nil)

	rec := f.callback(t, "google")

	assertLinkConfirmationRequired(t, rec)
	if n := f.mailbox.settle(); n != 0 {
		t.Fatalf("mailed %d link confirmation(s) to a locked account", n)
	}
	if linkCookieFrom(rec) != nil {
		t.Error("set a link cookie with no pending link behind it")
	}
}

// A pending link the cache would not store is not offered: no cookie, no mail,
// the usual answer, and the failure in the log.
func TestOAuth_Callback_UnstoredPendingLinkIsNotOffered(t *testing.T) {
	f := newLinkFlow(t, &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}, nil)
	f.h.cache = &linkFaultCache{Cache: f.h.cache, refuseLinkWrite: true}
	logs := captureLog(t)

	rec := f.callback(t, "google")

	assertLinkConfirmationRequired(t, rec)
	if linkCookieFrom(rec) != nil {
		t.Error("bound the browser to a pending link that was never stored")
	}
	if n := f.mailbox.settle(); n != 0 {
		t.Errorf("mailed %d link(s) that cannot be confirmed", n)
	}
	if !strings.Contains(logs.String(), "oauth: could not start link confirmation for victim: cache: write refused") {
		t.Errorf("the failed start was not logged: %q", logs.String())
	}
}

// No token, or no link store wired: refused, and the pending link is not spent.
func TestOAuth_ConfirmLink_RefusesWithoutATokenOrALinkStore(t *testing.T) {
	f := newLinkFlow(t, &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}, nil)
	token, browser := f.startedLink(t)

	assertLinkConfirmationInvalid(t, f.confirm("", browser))
	social := f.h.social
	f.h.social = nil
	assertLinkConfirmationInvalid(t, f.confirm(token, browser))
	f.h.social = social
	if len(f.linked) != 0 {
		t.Fatalf("linked without a token or a link store: %+v", f.linked)
	}

	if out := f.confirm(token, browser); out.Header().Get("Location") != "https://vault.test/login" {
		t.Fatalf("the refusals spent the link: %d %q", out.Code, out.Header().Get("Location"))
	}
}

// A pending record that does not decode is refused whole, even when the fields
// that did decode would pass every later check.
func TestOAuth_ConfirmLink_RefusesARecordThatDoesNotDecode(t *testing.T) {
	f := newLinkFlow(t, &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}, nil)
	const token, browser = "undecodable-link", "browser-value"
	record := fmt.Sprintf(`{"user_id":"victim","provider":7,"provider_user_id":"provider-user-123",`+
		`"email":"oauth@example.com","browser_hash":%q}`, vaultcrypto.SHA256Hex(browser))
	if err := f.h.cache.Set(context.Background(), oauthLinkKeyPrefix+vaultcrypto.SHA256Hex(token), record, time.Minute); err != nil {
		t.Fatalf("seed the pending link: %v", err)
	}

	assertLinkConfirmationInvalid(t, f.confirm(token, &http.Cookie{Name: oauthLinkCookie, Value: browser}))
	if len(f.linked) != 0 {
		t.Fatalf("linked from a record that did not decode: %+v", f.linked)
	}
}

// Of two confirmations of one link, the one that does not consume it is refused.
func TestOAuth_ConfirmLink_LosesToAConcurrentConfirmation(t *testing.T) {
	f := newLinkFlow(t, &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}, nil)
	token, browser := f.startedLink(t)
	f.h.cache = &linkFaultCache{Cache: f.h.cache, loseConsume: true}

	assertLinkConfirmationInvalid(t, f.confirm(token, browser))
	if len(f.linked) != 0 {
		t.Fatalf("a confirmation that did not consume the link wrote one: %+v", f.linked)
	}
}

// An account locked out of its second factor takes no new way in.
func TestOAuth_ConfirmLink_RefusesAnAccountLockedOutOfItsSecondFactor(t *testing.T) {
	for name, want := range map[string]string{
		"locked":     "https://vault.test/oauth/callback#error=link_confirmation_invalid",
		"not locked": "https://vault.test/login",
	} {
		t.Run(name, func(t *testing.T) {
			f := newLinkFlow(t, &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}, nil)
			token, browser := f.startedLink(t)
			tokenSvc, _ := newTestTokenService(t)
			f.h.authSvc = service.NewAuthService(f.h.users, &mocks.MockRefreshTokenRepo{}, &mocks.MockDeviceRepo{},
				&mocks.MockPasswordHistoryRepo{}, tokenSvc, nil, newTestAuditLogger(), service.NewHIBPClient(),
				f.h.cache, &mocks.MockEmailSender{}, "https://vault.test", "TestVault", "", 12, false, nil)
			if name == "locked" {
				// The account-wide failure counter at its threshold.
				if err := f.h.cache.Set(context.Background(), "lockout:victim", "50", time.Hour); err != nil {
					t.Fatalf("seed the lockout: %v", err)
				}
			}

			out := f.confirm(token, browser)

			if loc := out.Header().Get("Location"); loc != want {
				t.Fatalf("redirect %q, want %q", loc, want)
			}
			if wantLinked := name != "locked"; (len(f.linked) == 1) != wantLinked {
				t.Fatalf("linked=%d, want a row: %v", len(f.linked), wantLinked)
			}
		})
	}
}

// The identity may be linked while the mail sits unread. To another account,
// or when the lookup fails, the confirmation writes nothing.
func TestOAuth_ConfirmLink_RefusesAnIdentityLinkedElsewhereMeanwhile(t *testing.T) {
	for name, lookup := range map[string]func(context.Context, string, string) (*model.SocialAccount, error){
		"linked to another account": func(_ context.Context, p, id string) (*model.SocialAccount, error) {
			return &model.SocialAccount{ID: "other-link", UserID: "someone-else", Provider: p, ProviderUserID: id}, nil
		},
		"lookup failed": func(context.Context, string, string) (*model.SocialAccount, error) {
			return nil, errors.New("database unavailable")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLinkFlow(t, &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}, nil)
			token, browser := f.startedLink(t)
			f.h.social.(*mocks.MockSocialAccountRepo).GetByProviderAndIDFn = lookup

			assertLinkConfirmationInvalid(t, f.confirm(token, browser))
			if len(f.linked) != 0 {
				t.Fatalf("wrote a link: %+v", f.linked)
			}
		})
	}
}

// A link row that cannot be written is a refusal, logged, and the owner is not
// told of a link that does not exist.
func TestOAuth_ConfirmLink_AnUnwrittenLinkIsRefusedAndLogged(t *testing.T) {
	f := newLinkFlow(t, &model.User{ID: "victim", Email: "oauth@example.com", EmailVerified: true}, nil)
	token, browser := f.startedLink(t)
	f.h.social.(*mocks.MockSocialAccountRepo).CreateFn = func(context.Context, *model.SocialAccount) error {
		return errors.New("insert failed")
	}
	logs := captureLog(t)

	assertLinkConfirmationInvalid(t, f.confirm(token, browser))
	if n := f.mailbox.settle(); n != 1 {
		t.Errorf("%d mails, want only the confirmation: no link notice for a link that was not written", n)
	}
	if !strings.Contains(logs.String(), "oauth: failed to link social account for victim") {
		t.Errorf("the failed write was not logged: %q", logs.String())
	}
}

// The import claim is not part of the link: when it fails the link stands, the
// confirmation succeeds, and the failure is logged.
func TestOAuth_ConfirmLink_AFailedImportClaimLeavesTheLinkAndIsLogged(t *testing.T) {
	f := newLinkFlow(t, &model.User{ID: "imported", Email: "oauth@example.com", EmailVerified: true, ImportPending: true}, nil)
	token, browser := f.startedLink(t)
	f.h.users.(*mocks.MockUserRepo).ClearImportPendingFn = func(context.Context, string) error {
		return errors.New("update failed")
	}
	logs := captureLog(t)

	out := f.confirm(token, browser)

	if out.Header().Get("Location") != "https://vault.test/login" {
		t.Fatalf("a failed claim refused the confirmation: %d %q", out.Code, out.Header().Get("Location"))
	}
	if len(f.linked) != 1 || f.linked[0].UserID != "imported" {
		t.Fatalf("the link was not written: %+v", f.linked)
	}
	if !strings.Contains(logs.String(), "oauth: failed to clear import_pending for imported after link confirmation: update failed") {
		t.Errorf("the failed claim was not logged: %q", logs.String())
	}
}
