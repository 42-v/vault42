package handler

import (
	"net/http"
	"regexp"
	"time"

	"github.com/42-v/vault42/internal/repository"
)

// RevocationsScope is the OAuth2 scope GET /revocations requires.
//
// The feed names every account that signed out, was locked, banned or erased in
// the last access-token lifetime, so it is a capability of its own: a client
// gets it by being granted this scope and no other.
const RevocationsScope = "revocations:read"

// revocationsPageSize bounds one page of the feed. Tests lower it.
var revocationsPageSize = 1000

// revocationsWindowMargin is added to the access-token lifetime, so a token at
// the edge of its life under a relying party's clock-skew allowance is still
// covered.
const revocationsWindowMargin = time.Minute

var revocationsCursorRe = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

// RevokedSubject is one entry of the feed.
type RevokedSubject struct {
	// Subject is the account UUID, the sub claim of its tokens.
	Subject string `json:"sub"`
	// Before is a Unix time. A token of this subject whose iat is earlier no
	// longer counts.
	Before int64 `json:"before"`
}

// RevocationsResponse is returned by GET /revocations.
type RevocationsResponse struct {
	// AsOf is the database's Unix time when this page was read.
	AsOf int64 `json:"as_of"`
	// WindowSeconds is how far back the feed looks: the access-token lifetime
	// plus a minute. A token issued before that has expired.
	WindowSeconds int `json:"window_seconds"`
	// AllBefore is a Unix time set by an operator's revoke-all: every user token
	// with an earlier iat no longer counts. Absent when there was none.
	AllBefore int64 `json:"all_before,omitempty"`
	// Revoked is ordered by subject. Always an array; [] when it is empty.
	Revoked []RevokedSubject `json:"revoked"`
	// Next is the after parameter of the next page. Absent on the last one.
	Next string `json:"next,omitempty"`
}

// RevocationsHandler serves the revocation feed.
type RevocationsHandler struct {
	feed   repository.RevocationFeedRepository
	window time.Duration
}

// NewRevocationsHandler creates the feed's handler. accessTTL is the
// access-token lifetime the server issues with.
func NewRevocationsHandler(feed repository.RevocationFeedRepository, accessTTL time.Duration) *RevocationsHandler {
	return &RevocationsHandler{feed: feed, window: accessTTL + revocationsWindowMargin}
}

// List handles GET /revocations.
//
// vault42 checks an account's revocation on each of its own requests. A relying
// party that verifies tokens against the JWKS cannot, and used to honor a
// banned user's token until it expired. It polls this instead and compares iat,
// with no call to vault42 on the request path.
//
// There is no "since" parameter on purpose: a revocation commits a little after
// the instant it is stamped with, so a caller reading only what is newer than
// its last poll would miss some. Every poll reads the whole window.
func (h *RevocationsHandler) List(w http.ResponseWriter, r *http.Request) {
	after := r.URL.Query().Get("after")
	if after != "" && !revocationsCursorRe.MatchString(after) {
		WriteError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	// One more than a page, to know whether there is a next one.
	page, err := h.feed.ListRevoked(r.Context(), h.window, after, revocationsPageSize+1)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	resp := RevocationsResponse{
		AsOf:          page.AsOf.Unix(),
		WindowSeconds: int(h.window / time.Second),
		Revoked:       make([]RevokedSubject, 0, len(page.Subjects)),
	}
	if page.AllBefore != nil {
		resp.AllBefore = page.AllBefore.Unix()
	}
	for _, s := range page.Subjects {
		if len(resp.Revoked) == revocationsPageSize {
			resp.Next = resp.Revoked[revocationsPageSize-1].Subject
			break
		}
		resp.Revoked = append(resp.Revoked, RevokedSubject{Subject: s.UserID, Before: s.ValidAfter.Unix()})
	}
	WriteJSON(w, http.StatusOK, resp)
}
