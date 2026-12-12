package adminapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/model"
)

// R5-PLAT-10 (info). The unlock row put the target admin's id in client_id, a
// field every other row uses for an OAuth client. The target is in metadata.
func TestUnlockAdmin_AuditRowDoesNotPutTheTargetInClientID(t *testing.T) {
	repo := newFakeAdminRepo()
	until := time.Now().Add(30 * time.Minute)
	repo.users["a1"] = &model.AdminUser{ID: "a1", Username: "ops", FailedLoginCount: 6, LockedUntil: &until}
	repo.failed["a1"] = 6
	h := newTestHandler(repo, nil, nil, nil)
	collected := &adminapiCollectedAudit{}
	h.auditLog = collected.logger()

	r := withActor(httptest.NewRequest(http.MethodPost, "/admin/admins/a1/unlock", nil))
	r.SetPathValue("id", "a1")
	rec := httptest.NewRecorder()
	h.UnlockAdmin(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	for _, e := range collected.snapshot() {
		if e.EventType == audit.AdminAccountUnlock {
			if e.ClientID != "" {
				t.Fatalf("admin_account_unlock carries the target admin in client_id (%q)", e.ClientID)
			}
			return
		}
	}
	t.Fatal("no admin_account_unlock row")
}
