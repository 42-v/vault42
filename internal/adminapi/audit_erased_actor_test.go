package adminapi

import (
	"strings"
	"testing"

	"github.com/42-v/vault42/internal/audit"
	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/internal/rbac"
)

// V42C-20. An erasure started from DELETE /admin/users/{id} writes
// account_erased with deleted_by "admin:<id>", a user-plane class the
// roster exclusion does not withhold, so a viewer read super_admin ids out of
// the trail. The id is cut to "admin" for a caller without admins:manage; the
// admin tier still sees it.
func TestQueryAuditCutsTheErasingAdminsIDForTheViewerTier(t *testing.T) {
	erased := &model.AuditEntry{
		ID: "e-1", EventType: audit.AccountErased, UserID: "user-uuid-9",
		Metadata: map[string]interface{}{"deleted_by": "admin:admin-uuid-1", "reason": "admin_request", "recovered": true},
	}

	router, token, repo := routerWithSessionAndAudit(t, rbac.RoleViewer)
	repo.entries = append(repo.entries, erased)
	entries, raw := queryTrail(t, router, token, "/admin/audit?event_type="+audit.AccountErased)
	if len(entries) != 1 {
		t.Fatalf("viewer: got %d rows, want the account_erased row kept: %s", len(entries), raw)
	}
	if strings.Contains(raw, "admin-uuid-1") {
		t.Fatalf("a viewer read the erasing admin's id: %s", raw)
	}
	if md, _ := entries[0]["metadata"].(map[string]any); md["deleted_by"] != "admin" || md["reason"] != "admin_request" {
		t.Fatalf("viewer metadata = %v, want deleted_by cut to \"admin\" and the rest kept", md)
	}
	if erased.Metadata["deleted_by"] != "admin:admin-uuid-1" {
		t.Fatal("the redaction wrote through to the stored entry")
	}

	router, token, repo = routerWithSessionAndAudit(t, rbac.RoleSuperAdmin)
	repo.entries = append(repo.entries, erased)
	if _, raw := queryTrail(t, router, token, "/admin/audit?event_type="+audit.AccountErased); !strings.Contains(raw, "admin:admin-uuid-1") {
		t.Fatalf("super_admin lost the erasing admin's id: %s", raw)
	}
}

func TestWithoutAdminActorIDsLeavesOtherValuesAlone(t *testing.T) {
	md := map[string]interface{}{"deleted_by": "self", "n": 3, "tag": "admin:"}
	if got := withoutAdminActorIDs(md); got["deleted_by"] != "self" || got["n"] != 3 || got["tag"] != "admin:" {
		t.Fatalf("got %v", got)
	}
	if withoutAdminActorIDs(nil) != nil {
		t.Fatal("nil metadata should stay nil")
	}
}
