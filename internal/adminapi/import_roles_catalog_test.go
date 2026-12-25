package adminapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/42-v/vault42/internal/model"
	"github.com/42-v/vault42/tests/mocks"
)

// V42C-20. Import wrote any role names the file held, in any number. It now
// applies the rules PUT /admin/users/{id}/roles applies: catalog names only, at
// most maxRolesPerUser of them, deduplicated; admin-tier names are still
// stripped.
func TestImportUsers_RolesAreCheckedAgainstTheCatalog(t *testing.T) {
	var created []*model.User
	users := &mocks.MockUserRepo{
		GetByEmailFn:     func(context.Context, string) (*model.User, error) { return nil, nil },
		CreateImportedFn: func(_ context.Context, u *model.User) error { created = append(created, u); return nil },
	}
	h := importHandler(users)
	many := `"user"` + strings.Repeat(`,"user"`, maxRolesPerUser)
	body := `{"source":"legacy","users":[
		{"email":"ok@legacy.test","roles":["moderator","moderator","super_admin","user"]},
		{"email":"unknown@legacy.test","roles":["moderator","billing_admin_v2"]},
		{"email":"bad-name@legacy.test","roles":["Moderator"]},
		{"email":"many@legacy.test","roles":[` + many + `]}
	]}`
	rec, out := doImport(t, h, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if len(created) != 1 || created[0].Email != "ok@legacy.test" {
		t.Fatalf("created = %d rows, want only the valid one", len(created))
	}
	if got := created[0].Roles; len(got) != 2 || got[0] != "moderator" || got[1] != "user" {
		t.Errorf("roles = %v, want [moderator user] (deduplicated, admin-tier stripped)", got)
	}
	want := map[string]string{
		"unknown@legacy.test": "unknown_role", "bad-name@legacy.test": "unknown_role", "many@legacy.test": "too_many_roles",
	}
	for _, row := range out["results"].([]any) {
		m := row.(map[string]any)
		if code, ok := want[m["email"].(string)]; ok && (m["status"] != "error" || m["error"] != code) {
			t.Errorf("%s: %v, want error %s", m["email"], m, code)
		}
	}
}

func TestImportUsers_RolesNeedACatalog(t *testing.T) {
	users := &mocks.MockUserRepo{
		GetByEmailFn:     func(context.Context, string) (*model.User, error) { return nil, nil },
		CreateImportedFn: func(context.Context, *model.User) error { return nil },
	}
	withRoles := `{"source":"legacy","users":[{"email":"a@legacy.test","roles":["user"]}]}`

	if rec, _ := doImport(t, &Handler{users: users}, withRoles); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no catalog: status = %d, want 503", rec.Code)
	}
	failing := &Handler{users: users, appRoles: &mocks.MockAppRoleRepo{
		ListNamesFn: func(context.Context) ([]string, error) { return nil, errors.New("db down") },
	}}
	if rec, _ := doImport(t, failing, withRoles); rec.Code != http.StatusInternalServerError {
		t.Errorf("unreadable catalog: status = %d, want 500", rec.Code)
	}
	// A batch with no roles does not need the catalog.
	if rec, _ := doImport(t, &Handler{users: users}, `{"source":"legacy","users":[{"email":"b@legacy.test"}]}`); rec.Code != http.StatusOK {
		t.Errorf("no roles, no catalog: status = %d, want 200", rec.Code)
	}
}
