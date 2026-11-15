package honeypot

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/httputil"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// Behind the bridge RemoteAddr is the bridge pod, so every alert named the same
// host:port. A bracketed IPv6 peer with its port is also 47 characters in a
// VARCHAR(45), so the insert failed and the critical trigger row was lost.
func alertedIP(t *testing.T, remote string, clientIP string) string {
	t.Helper()
	var mu sync.Mutex
	var rows []*model.AuditEntry
	repo := &mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		mu.Lock()
		defer mu.Unlock()
		rows = append(rows, e)
		return nil
	}}
	a := NewAlerter("", nil, audit.NewLogger(repo, 0))
	h := LoggingMiddleware(a)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/user/profile", nil)
	req.RemoteAddr = remote
	req.Header.Set("Authorization", "Bearer stolen.token.here")
	if clientIP != "" {
		req = req.WithContext(httputil.WithClientIP(req.Context(), clientIP))
	}
	h.ServeHTTP(httptest.NewRecorder(), req)
	return awaitEntries(t, &mu, &rows, 1)[0].IP
}

func TestAnAlertNamesTheClientRatherThanTheBridgePod(t *testing.T) {
	if got := alertedIP(t, "10.42.0.7:51234", "203.0.113.50"); got != "203.0.113.50" {
		t.Errorf("audit ip = %q, want the resolved client 203.0.113.50", got)
	}
}

// A RemoteAddr with no port (a unix socket listener, or a test server) cannot be
// split. The alert must still name what the connection reported, not an empty peer.
func TestAnAlertFromAnUnsplittablePeerKeepsTheAddressAsGiven(t *testing.T) {
	if got := alertedIP(t, "198.51.100.23", ""); got != "198.51.100.23" {
		t.Errorf("audit ip = %q, want the RemoteAddr as given", got)
	}
}

func TestAnAlertWithNoResolvedClientFitsTheColumn(t *testing.T) {
	got := alertedIP(t, "[2a01:4f8c:c171:1234:abcd:ef01:2345:6789]:51234", "")
	if got != "2a01:4f8c:c171:1234:abcd:ef01:2345:6789" {
		t.Errorf("audit ip = %q, want the address with no brackets and no port", got)
	}
	if len(got) > 45 {
		t.Errorf("%d characters does not fit auth.audit_log.ip VARCHAR(45), and the row is lost", len(got))
	}
}
