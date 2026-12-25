package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/42-v/vault42/internal/model"
)

// Revoking an admin who opened other accounts nulls their created_by, so the
// answer to "who authorized this account" leaves the row. It has to land
// somewhere, and the audit trail is the only place left.
func TestRevokeAdmin_RecordsTheProvenanceItIsAboutToErase(t *testing.T) {
	const target = "00000000-0000-0000-0000-0000000000aa"

	repo := newFakeAdminRepo()
	repo.users[target] = &model.AdminUser{
		ID: target, Username: "doomed", Role: "viewer", CreatedBy: "root",
	}

	var captured []*model.AuditEntry
	h := &Handler{admins: repo, auditLog: captureAudit(&captured)}

	rec := httptest.NewRecorder()
	r := withActor(httptest.NewRequest(http.MethodPost, "/admin/admins/"+target+"/revoke", nil))
	r.SetPathValue("id", target)
	h.RevokeAdmin(rec, r)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if len(captured) == 0 {
		t.Fatal("no audit entry for a successful revoke")
	}
	last := captured[len(captured)-1]
	if got := last.Metadata["revoked_admin_created_by"]; got != "root" {
		t.Errorf("revoked_admin_created_by = %v, want \"root\". Migration 042 nulls that "+
			"column on the accounts the revoked admin opened, so this row is where the "+
			"provenance survives.", got)
	}
	if got := last.Metadata["outcome"]; got != "revoked" {
		t.Errorf("outcome = %v, want \"revoked\"", got)
	}
}

// Without the row the caller's own id is only known by what they typed, and
// that is what cannot_revoke_self must not depend on. A read that fails stops
// the revoke, and the trail says so.
func TestRevokeAdmin_StopsWhenTheAccountCannotBeRead(t *testing.T) {
	const target = "00000000-0000-0000-0000-0000000000cc"

	repo := newFakeAdminRepo()
	repo.users[target] = &model.AdminUser{ID: target, Username: "stays", Role: "viewer"}
	repo.errGetByID = errors.New("connection reset")

	var captured []*model.AuditEntry
	h := &Handler{admins: repo, auditLog: captureAudit(&captured)}

	rec := httptest.NewRecorder()
	r := withActor(httptest.NewRequest(http.MethodPost, "/admin/admins/"+target+"/revoke", nil))
	r.SetPathValue("id", target)
	h.RevokeAdmin(rec, r)

	if rec.Code != http.StatusInternalServerError || errorCode(t, rec) != "internal_error" {
		t.Errorf("status = %d (%s), want 500 internal_error", rec.Code, rec.Body.String())
	}
	if repo.users[target] == nil {
		t.Error("the account was deleted although it could not be read")
	}
	if len(captured) != 1 || captured[0].Metadata["outcome"] != "failed" {
		t.Errorf("audit rows = %+v, want one with outcome failed", captured)
	}
}

// PostgreSQL reads one UUID in several spellings. The caller's own is refused
// in each of them before the database is asked anything.
func TestRevokeAdmin_KnowsTheCallersIDWithoutTheDatabase(t *testing.T) {
	const self = "aaaaaaaa-0000-4000-8000-00000000000a"
	for _, spelled := range []string{
		self,
		strings.ToUpper(self),
		strings.ReplaceAll(self, "-", ""),
		"{" + self + "}",
		"aaaa-aaaa-0000-4000-8000-0000-0000-000a",
	} {
		repo := newFakeAdminRepo()
		repo.users[self] = &model.AdminUser{ID: self, Username: "root"}
		repo.errGetByID = errors.New("connection reset")
		h := newTestHandler(repo, nil, nil, nil)

		r := httptest.NewRequest(http.MethodPost, "/admin/admins/x/revoke", nil)
		r = r.WithContext(WithAdmin(r.Context(), repo.users[self]))
		r.SetPathValue("id", spelled)
		rec := httptest.NewRecorder()
		h.RevokeAdmin(rec, r)

		if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "cannot_revoke_self" {
			t.Errorf("%s: status = %d (%s), want 400 cannot_revoke_self", spelled, rec.Code, rec.Body.String())
		}
	}
}

// callersRowRepo answers any id with the caller's row.
type callersRowRepo struct {
	*fakeAdminRepo
	row *model.AdminUser
}

func (r callersRowRepo) GetByID(context.Context, string) (*model.AdminUser, error) {
	return r.row, nil
}

// Whatever the path looks like, the row the database finds for it decides.
func TestRevokeAdmin_TheRowDecidesWhoseAccountItIs(t *testing.T) {
	const self = "aaaaaaaa-0000-4000-8000-00000000000a"
	repo := callersRowRepo{newFakeAdminRepo(), &model.AdminUser{ID: self, Username: "root"}}
	repo.users["other spelling"] = repo.row
	h := newTestHandler(nil, nil, nil, nil)
	h.admins = repo

	r := httptest.NewRequest(http.MethodPost, "/admin/admins/x/revoke", nil)
	r = r.WithContext(WithAdmin(r.Context(), repo.row))
	r.SetPathValue("id", "other spelling")
	rec := httptest.NewRecorder()
	h.RevokeAdmin(rec, r)

	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "cannot_revoke_self" {
		t.Errorf("status = %d (%s), want 400 cannot_revoke_self", rec.Code, rec.Body.String())
	}
	if len(repo.users) != 1 {
		t.Error("the caller deleted their own account")
	}
}

// A revoke that fails is the event an operator most needs to see: this route is
// the only containment lever there is, so a 500 means a compromised account is
// still live and nothing else can stop it. It used to return before the audit
// call and leave no trace at all.
func TestRevokeAdmin_AuditsAFailedContainmentAttempt(t *testing.T) {
	const target = "00000000-0000-0000-0000-0000000000bb"

	repo := newFakeAdminRepo()
	repo.users[target] = &model.AdminUser{ID: target, Username: "doomed", Role: "viewer"}
	repo.errRevoke = errors.New("violates foreign key constraint")

	var captured []*model.AuditEntry
	h := &Handler{admins: repo, auditLog: captureAudit(&captured)}

	rec := httptest.NewRecorder()
	r := withActor(httptest.NewRequest(http.MethodPost, "/admin/admins/"+target+"/revoke", nil))
	r.SetPathValue("id", target)
	h.RevokeAdmin(rec, r)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if len(captured) == 0 {
		t.Fatal("a failed revoke wrote no audit row at all. The operator is told the request " +
			"failed and the trail says the attempt never happened.")
	}
	last := captured[len(captured)-1]
	if got := last.Metadata["outcome"]; got != "failed" {
		t.Errorf("outcome = %v, want \"failed\"", got)
	}
	if got, _ := last.Metadata["error"].(string); got == "" {
		t.Error("the audit row carries no reason, so it cannot distinguish a constraint " +
			"violation from the database being down")
	}
}
