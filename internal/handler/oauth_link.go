package handler

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/42-v/vault42/internal/audit"
	vaultcrypto "github.com/42-v/vault42/internal/crypto"
	"github.com/42-v/vault42/internal/deferwork"
	"github.com/42-v/vault42/internal/email"
	"github.com/42-v/vault42/internal/httputil"
	"github.com/42-v/vault42/internal/middleware"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/oauth2"
)

// This file is how a provider identity comes to be attached to an account that
// already exists. It used to happen inside the callback, silently, on one
// condition: the provider said the address was verified and so did the account
// row.
//
// That condition is a statement by the provider about a mailbox, and the
// provider is not always the authority for it. Every configured provider could
// assert any address, so a partner tenant, a customer realm or any IdP that can
// be made to lie named a local account's email and was attached to it. The
// attachment is a row in auth.social_accounts, which is a standing passwordless
// login matched on (provider, subject) alone. It was written before the MFA
// decision, so it existed even when the caller never passed the second factor;
// nothing mailed the owner; and a password reset left it in place. The account
// side of the condition was no better for an imported account, whose
// email_verified is set by the import and proven by nobody.
//
// Attaching an identity to somebody's account is a change to how that account
// can be entered, so it now takes proof of control of the account rather than
// an assertion about it. The callback writes nothing. It mails the owner a
// single-use link and stops; the link is honored only in the browser that ran
// the provider sign-in. Opening it therefore shows both halves at once: the
// person holds the provider identity (their browser carries the cookie the
// callback set) and reads the account's mailbox (they have the token). The
// owner is told when the link is written, and a password reset removes it
// (PasswordHandler.ResetConfirm).

const (
	// oauthLinkCookie binds a pending link to the browser that completed the
	// provider sign-in. Without it the mailed link would be a consent prompt
	// delivered to the victim: an attacker runs the sign-in, the owner receives
	// a mail from their own platform, clicks, and has attached the attacker's
	// identity. With it, a click from any browser but the attacker's own
	// changes nothing, and the attacker's browser never sees the token.
	oauthLinkCookie = "__Host-oauth_link" // #nosec G101 -- cookie name constant, not a credential

	// oauthLinkTTL bounds a pending link. Long enough to switch to a mail
	// client and back, short enough that the mail is not a standing offer.
	oauthLinkTTL = 15 * time.Minute

	// oauthLinkMailInterval is the least time between two confirmation mails
	// for one account. The callback is reachable without credentials by anyone
	// who can complete a provider sign-in naming the address, and the mail goes
	// to a third party.
	oauthLinkMailInterval = 5 * time.Minute

	oauthLinkKeyPrefix     = "oauth_link:"
	oauthLinkMailKeyPrefix = "oauth_link_mail:"

	// Fragment codes on the SPA callback route. linkConfirmationRequired is
	// what the callback answers instead of a session.
	linkConfirmationRequired = "link_confirmation_required"
	linkConfirmationInvalid  = "link_confirmation_invalid"
)

// pendingOAuthLink is the cache record behind a mailed confirmation link. It is
// keyed by the SHA-256 of the mailed token, so the cache never holds a value
// that would confirm a link by itself.
type pendingOAuthLink struct {
	UserID         string `json:"user_id"`
	Provider       string `json:"provider"`
	ProviderUserID string `json:"provider_user_id"`
	Email          string `json:"email"`
	// BrowserHash is the SHA-256 of the oauthLinkCookie value.
	BrowserHash string `json:"browser_hash"`
}

// SetMailer wires the mailer the link confirmation and the link notice are sent
// through. Without one no existing account can be linked at all, which is the
// safe direction: the callback answers link_confirmation_required and nothing
// is written.
func (h *OAuthHandler) SetMailer(m *email.Mailer) {
	if m != nil {
		h.mailer = m
	}
}

// SetAllowedEmailDomains sets, per provider name, the email domains that
// provider is trusted to assert an address in (config.OAuthAllowedEmailDomains).
// A provider with no entry is unrestricted.
func (h *OAuthHandler) SetAllowedEmailDomains(byProvider map[string][]string) {
	h.allowedEmailDomains = make(map[string]map[string]bool, len(byProvider))
	for provider, domains := range byProvider {
		set := make(map[string]bool, len(domains))
		for _, d := range domains {
			if d = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "@"); d != "" {
				set[d] = true
			}
		}
		if len(set) > 0 {
			h.allowedEmailDomains[provider] = set
		}
	}
}

// emailDomainAllowed reports whether provider is trusted to assert addr. The
// match is the whole domain, exactly: "corp.example" does not admit
// "eu.corp.example", because whoever runs a subdomain is not necessarily
// whoever runs the parent, and a list an operator wrote should mean what it
// says. addr has already been through normalizedProviderEmail, so it is lower
// case ASCII with exactly one usable "@".
func (h *OAuthHandler) emailDomainAllowed(provider, addr string) bool {
	allowed, restricted := h.allowedEmailDomains[provider]
	if !restricted {
		return true
	}
	at := strings.LastIndexByte(addr, '@')
	if at < 0 || at == len(addr)-1 {
		return false
	}
	return allowed[addr[at+1:]]
}

// firstPartyProviders are the built-in providers, each the authority for the
// addresses it asserts as verified. A generic OIDC provider is whatever the
// operator pointed at: a partner tenant or a self-service IdP can assert any
// address and run the sign-in in the victim's own browser.
var firstPartyProviders = map[string]bool{"google": true, "github": true, "facebook": true}

// mayOfferLink reports whether provider may start a link confirmation for an
// existing account (R5-PLAT-9). The confirmation is a consent prompt, and a
// provider that lies about the address can lead the owner through it in their
// own browser, where the same-browser binding holds by construction. A generic
// provider may therefore offer a link only once the operator has said which
// domains it is an authority for (VAULT_OIDC_<NAME>_ALLOWED_EMAIL_DOMAINS).
// New accounts and identities already linked are unaffected.
func (h *OAuthHandler) mayOfferLink(provider string) bool {
	if firstPartyProviders[provider] {
		return true
	}
	_, restricted := h.allowedEmailDomains[provider]
	return restricted
}

// redirectOAuthOutcome sends the browser to the SPA callback route with one
// error code in the fragment, the shape the first-time-unverified refusal
// already uses.
//
// Inside the callback it echoes the app's state (redirectToAppCallback); on
// the link-confirmation route there is no app flow and nothing to echo.
func (h *OAuthHandler) redirectOAuthOutcome(w http.ResponseWriter, r *http.Request, code string) {
	fragment := url.Values{}
	fragment.Set("error", code)
	h.redirectToAppCallback(w, r, fragment)
}

func setOAuthLinkCookie(w http.ResponseWriter, value string, secure bool) {
	// #nosec G124 -- Secure is derived from TLS state at runtime; HttpOnly + SameSite=Lax pinned.
	http.SetCookie(w, &http.Cookie{
		Name:     oauthLinkCookie,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		// Lax, not Strict: the confirmation is a top-level GET navigation out
		// of a mail client, which a Strict cookie does not accompany.
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(oauthLinkTTL.Seconds()),
	})
}

func clearOAuthLinkCookie(w http.ResponseWriter, secure bool) {
	// #nosec G124 -- Secure is derived from TLS state at runtime; HttpOnly + SameSite=Lax pinned.
	http.SetCookie(w, &http.Cookie{
		Name:     oauthLinkCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// beginLinkConfirmation is what the callback does when the provider's address
// belongs to an account that already exists and this identity is not linked to
// it. It never links and never signs in.
//
// The response is the same whatever the account's state, whether or not a mail
// could be sent and whether or not one was sent recently: a caller who can
// complete a provider sign-in naming an address learns that the address is
// registered (which the 409 below this already told them) and nothing about the
// account behind it.
func (h *OAuthHandler) beginLinkConfirmation(w http.ResponseWriter, r *http.Request, providerName string, userInfo *oauth2.UserInfo, existing *model.User) {
	if h.auditLog != nil {
		h.auditLog.Log(r.Context(), audit.OAuth2Callback, existing.ID, "", middleware.ClientIP(r), // #nosec G104 -- audit is best-effort, never blocks auth flow
			r.Header.Get("User-Agent"), "", "", map[string]interface{}{
				"provider":                   providerName,
				"link_confirmation_required": true,
			})
	}

	// A provider that may not offer a link gets the same answer with no mail
	// and no cookie, so the response stays blind to whether the account exists.
	if h.mayOfferLink(providerName) && h.pendingLinkMailable(r.Context(), existing) {
		if err := h.mailLinkConfirmation(w, r, providerName, userInfo, existing); err != nil {
			log.Printf("oauth: could not start link confirmation for %s: %v", httputil.SafeLogValue(existing.ID), err) // #nosec G706 -- sanitized via SafeLogValue
		}
	}
	h.redirectOAuthOutcome(w, r, linkConfirmationRequired)
}

// pendingLinkMailable reports whether a confirmation mail should go out for
// this account now: there is a mailer, the account is one a link could be
// written to at all, and none went out in the last oauthLinkMailInterval.
func (h *OAuthHandler) pendingLinkMailable(ctx context.Context, existing *model.User) bool {
	if h.mailer == nil || !h.mailer.Enabled() || h.social == nil {
		return false
	}
	if refusedByAccountState(existing) {
		return false
	}
	if existing.LockedUntil != nil && time.Now().Before(*existing.LockedUntil) {
		return false
	}
	reserved, err := h.cache.SetIfNotExists(ctx, oauthLinkMailKeyPrefix+existing.ID, "1", oauthLinkMailInterval)
	return err == nil && reserved
}

// mailLinkConfirmation stores the pending link, binds it to this browser and
// mails the token to the account's own address, never to one the provider
// supplied in any other field.
func (h *OAuthHandler) mailLinkConfirmation(w http.ResponseWriter, r *http.Request, providerName string, userInfo *oauth2.UserInfo, existing *model.User) error {
	token, err := vaultcrypto.RandomHex(32)
	if err != nil {
		return err
	}
	browser, err := vaultcrypto.RandomHex(32)
	if err != nil {
		return err
	}
	record, err := json.Marshal(pendingOAuthLink{
		UserID:         existing.ID,
		Provider:       providerName,
		ProviderUserID: userInfo.ID,
		Email:          userInfo.Email,
		BrowserHash:    vaultcrypto.SHA256Hex(browser),
	})
	// A struct of five strings has no encoding failure; the error is read with
	// the store's all the same.
	if err == nil {
		err = h.cache.Set(r.Context(), oauthLinkKeyPrefix+vaultcrypto.SHA256Hex(token), string(record), oauthLinkTTL)
	}
	if err != nil {
		return err
	}
	setOAuthLinkCookie(w, browser, h.secureCookies)

	confirmURL := h.origin + "/auth/oauth2/link/confirm?token=" + token
	to, app, mailer := existing.Email, email.AppFromContext(r.Context()), h.mailer
	// Asynchronous for the reason the reset mail is: SMTP latency on this path
	// would otherwise time the difference between "mailed" and "not mailed".
	deferwork.Go(func(ctx context.Context) {
		// Best-effort; a failure is logged inside Send.
		_ = mailer.Send(ctx, app, email.TemplateSocialLinkConfirm, to, email.TemplateData{
			URL:      confirmURL,
			Provider: providerName,
		})
	})
	return nil
}

// ConfirmLink handles GET /auth/oauth2/link/confirm, the target of the mailed
// link. On success the provider identity is attached to the account, the owner
// is told, and the browser is sent to the sign-in page: confirming a link is
// not a sign-in, so the next provider sign-in goes through the callback like
// any other, second factor included.
//
// A GET that changes state, deliberately. The token arrives by mail and mail
// clients and scanners fetch links, so the request is honored only with the
// cookie the callback set in the browser that ran the provider sign-in. A
// fetch without it leaves the pending link untouched for the person it was
// meant for.
func (h *OAuthHandler) ConfirmLink(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" || h.social == nil {
		h.redirectOAuthOutcome(w, r, linkConfirmationInvalid)
		return
	}
	key := oauthLinkKeyPrefix + vaultcrypto.SHA256Hex(token)

	// Read first, consume second. The browser check has to come before the
	// token is spent, or any fetch of the mailed URL would burn it.
	raw, err := h.cache.Get(r.Context(), key)
	if err != nil || raw == "" {
		h.redirectOAuthOutcome(w, r, linkConfirmationInvalid)
		return
	}
	var pending pendingOAuthLink
	if err := json.Unmarshal([]byte(raw), &pending); err != nil {
		h.redirectOAuthOutcome(w, r, linkConfirmationInvalid)
		return
	}
	cookie, cookieErr := r.Cookie(oauthLinkCookie)
	if cookieErr != nil || cookie.Value == "" ||
		!vaultcrypto.SecureCompare(pending.BrowserHash, vaultcrypto.SHA256Hex(cookie.Value)) {
		h.redirectOAuthOutcome(w, r, linkConfirmationInvalid)
		return
	}

	// Single use from here on: two concurrent confirmations cannot both win.
	if consumed, err := h.cache.GetAndDelete(r.Context(), key); err != nil || consumed == "" {
		h.redirectOAuthOutcome(w, r, linkConfirmationInvalid)
		return
	}
	clearOAuthLinkCookie(w, h.secureCookies)

	acct, ok := h.linkableAccount(r.Context(), pending)
	if !ok {
		h.redirectOAuthOutcome(w, r, linkConfirmationInvalid)
		return
	}

	// The identity may have been linked while the mail sat unread: to this
	// account by an earlier confirmation, or to another. Only the first is fine.
	linked, err := h.social.GetByProviderAndID(r.Context(), pending.Provider, pending.ProviderUserID)
	if err != nil || (linked != nil && linked.UserID != acct.ID) {
		h.redirectOAuthOutcome(w, r, linkConfirmationInvalid)
		return
	}
	if linked == nil {
		saID, err := vaultcrypto.RandomUUID()
		if err != nil {
			h.redirectOAuthOutcome(w, r, linkConfirmationInvalid)
			return
		}
		if err := h.social.Create(r.Context(), &model.SocialAccount{
			ID:             saID,
			UserID:         acct.ID,
			Provider:       pending.Provider,
			ProviderUserID: pending.ProviderUserID,
			Email:          pending.Email,
			CreatedAt:      time.Now(),
		}); err != nil {
			log.Printf("oauth: failed to link social account for %s", httputil.SafeLogValue(acct.ID)) // #nosec G706 -- sanitized via SafeLogValue
			h.redirectOAuthOutcome(w, r, linkConfirmationInvalid)
			return
		}
	}

	// An unclaimed imported account is claimed here. The claim used to be taken
	// in the callback on the provider's say-so; this is the same proof the
	// import's own claim link asks for, a token read out of the account's
	// mailbox. A failure leaves the flag standing, which the next password
	// login repairs by mailing a claim link, so it is reported and not fatal.
	if acct.ImportPending {
		if err := h.users.ClearImportPending(r.Context(), acct.ID); err != nil {
			log.Printf("oauth: failed to clear import_pending for %s after link confirmation: %v", httputil.SafeLogValue(acct.ID), err) // #nosec G706 -- sanitized via SafeLogValue
		}
	}

	if h.auditLog != nil {
		h.auditLog.Log(r.Context(), "social_link", acct.ID, "", middleware.ClientIP(r), // #nosec G104 -- audit is best-effort
			r.Header.Get("User-Agent"), "", "", map[string]interface{}{"provider": pending.Provider})
	}

	// Tell the owner. The person who confirmed read the mailbox, so this is not
	// news to them when they are the owner; it is the record in the mailbox
	// when they are not, and it says what undoes it.
	if h.mailer != nil && h.mailer.Enabled() {
		to, app, provider, mailer := acct.Email, email.AppFromContext(r.Context()), pending.Provider, h.mailer
		deferwork.Go(func(ctx context.Context) {
			_ = mailer.Send(ctx, app, email.TemplateSocialLinkAdded, to, email.TemplateData{Provider: provider})
		})
	}

	http.Redirect(w, r, h.origin+"/login", http.StatusFound)
}

// linkableAccount reads the account a pending link names and reports whether
// the link may still be written to it.
//
// The account as it is now, not as it was when the mail went out. Every
// state the callback refuses is refused here, and the address has to be the
// one the provider named: an account whose email changed in between is not
// the account the mail asked about.
func (h *OAuthHandler) linkableAccount(ctx context.Context, pending pendingOAuthLink) (*model.User, bool) {
	acct, err := h.users.GetByID(ctx, pending.UserID)
	if err != nil || refusedByAccountState(acct) || acct.Email != pending.Email || !acct.EmailVerified {
		return nil, false
	}
	if acct.LockedUntil != nil && time.Now().Before(*acct.LockedUntil) {
		return nil, false
	}
	if h.authSvc != nil && h.authSvc.MFAVerifyLocked(ctx, acct.ID) {
		return nil, false
	}
	return acct, true
}
