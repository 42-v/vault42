package adminapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// V42C-4. A request with no session needs only a client certificate, and each
// one wrote an admin_session_rejected row carrying the whole request path, up
// to the server's 1 MiB header limit, with no limit on how many. The path in
// the row is now cut to auditFieldMax bytes, and the router caps the rows one
// source can cause per minute; past the cap the request is still refused.
func TestSessionAuth_RejectionRowsAreBoundedInSizeAndRate(t *testing.T) {
	var mu sync.Mutex
	var rows []*model.AuditEntry
	repo := &mocks.MockAuditRepo{InsertFn: func(_ context.Context, e *model.AuditEntry) error {
		cp := *e
		mu.Lock()
		rows = append(rows, &cp)
		mu.Unlock()
		return nil
	}}
	logger := audit.NewLogger(repo, 0)
	t.Cleanup(func() { _ = logger.Close(context.Background()) })

	admins := newFakeAdminRepo()
	api := newTestHandler(admins, nil, nil, nil)
	api.auditLog = logger
	auth := newTestAuth(admins, nil)
	auth.auditLog = logger
	srv := httptest.NewUnstartedServer(NewRouter(auth, api, RouterOpts{Killswitch: false}))
	srv.Config.MaxHeaderBytes = 1 << 20 // cmd/admin-gateway/main.go
	srv.Start()
	defer srv.Close()

	get := func(path string) int {
		resp, err := http.Get(srv.URL + path) // no Authorization header
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	junk := strings.Repeat("A", 900*1024)
	for i := 0; i < 3; i++ {
		if code := get("/admin/users/" + junk); code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", code)
		}
	}
	mu.Lock()
	for _, e := range rows {
		if p, _ := e.Metadata["path"].(string); len(p) > auditFieldMax+len("...(truncated)") {
			t.Fatalf("a rejection row stored %d bytes of caller-chosen path", len(p))
		}
	}
	mu.Unlock()

	codes := map[int]int{}
	for i := 0; i < 80; i++ {
		codes[get("/admin/users/probe")]++
	}
	mu.Lock()
	n := len(rows)
	mu.Unlock()
	if n > 60 {
		t.Fatalf("83 rejected requests from one source wrote %d audit rows, want at most 60", n)
	}
	if codes[http.StatusUnauthorized]+codes[http.StatusTooManyRequests] != 80 || codes[http.StatusTooManyRequests] == 0 {
		t.Fatalf("statuses %v: every request must be refused, the ones over the cap with 429", codes)
	}
}

func TestAuditClamp(t *testing.T) {
	if got := auditClamp("/admin/users/x"); got != "/admin/users/x" {
		t.Errorf("short value changed: %q", got)
	}
	long := strings.Repeat("é", auditFieldMax) // two bytes each: the cut lands mid-rune
	got := auditClamp(long)
	if !strings.HasSuffix(got, "...(truncated)") || len(got) > auditFieldMax+len("...(truncated)") {
		t.Errorf("clamped to %d bytes: %q", len(got), got)
	}
	if !strings.HasPrefix(long, strings.TrimSuffix(got, "...(truncated)")) || !utf8.ValidString(got) {
		t.Errorf("cut is not on a rune boundary: %q", got)
	}
}
