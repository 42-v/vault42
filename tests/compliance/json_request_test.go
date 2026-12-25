package compliance

import (
	"io"
	"net/http"
	"net/http/httptest"
)

// newJSONRequest is httptest.NewRequest labeled application/json, as every
// JSON route requires since V42C-18 (415 otherwise). A test about another
// label sets its own header afterwards; Set replaces this one.
func newJSONRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.Header.Set("Content-Type", "application/json")
	return r
}
