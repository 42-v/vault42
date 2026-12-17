package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
)

// newJSONRequest is httptest.NewRequest for a request that carries a body, labeled
// application/json the way every first-party client labels it. Every user-plane
// JSON route answers 415 unsupported_media_type to a body without that label
// (V42C-18). A test about another label sets its own header afterwards; Set
// replaces this one.
func newJSONRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.Header.Set("Content-Type", "application/json")
	return r
}
