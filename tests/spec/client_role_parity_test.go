// Client role parity gate.
//
// The roles a client row may be created with are named twice, for the reason
// capability_scope_parity_test.go gives for the capability scopes:
//
//   - seed.ClientRoles (internal/seed/seed.go) is what the seed loader,
//     `vault add-client` and POST /admin/clients check before writing a row.
//   - auth.client_roles() (migration 047) is what the database checks when the
//     application role writes one without going through any of them.
//
// A name added to the Go list alone is refused by the trigger the first time a
// seed file uses it. A name added to the SQL list alone is one vault_app may
// write and no Go path would have allowed. Either way the two answers to "is
// this a client role" have come apart, and this fails until they agree.
//
// The tests are read-only. They never write to the source tree.
package spec_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/42-v/vault42/internal/seed"
)

func TestTheClientRolesGoAcceptsAreTheOnesTheDatabaseLetsTheApplicationRoleWrite(t *testing.T) {
	root := repoRoot(t)

	inGo := seed.ClientRoleNames()
	inSQL, migration := sqlClientRoles(t, root)

	if len(inGo) == 0 {
		t.Fatal("seed.ClientRoles is empty, so no client can be created and this gate proves nothing")
	}
	for _, role := range inGo {
		if !contains(inSQL, role) {
			t.Errorf("%q is in seed.ClientRoles but not in auth.client_roles() (migrations/%s): "+
				"a seed file using it passes validation and is then refused by the trigger.", role, migration)
		}
		if seed.IsReservedAdminRole(role) {
			t.Errorf("%q is in seed.ClientRoles and is an admin-tier name: a client token would carry it", role)
		}
	}
	for _, role := range inSQL {
		if !contains(inGo, role) {
			t.Errorf("%q is in auth.client_roles() (migrations/%s) but not in seed.ClientRoles: "+
				"vault_app may write a client role that no Go writer accepts.", role, migration)
		}
	}
}

// sqlClientRoles returns the names auth.client_roles() yields and the migration
// that last defined it. The last definition wins, as in sqlCapabilityScopes.
func sqlClientRoles(t *testing.T, root string) (roles []string, migration string) {
	t.Helper()

	dir := filepath.Join(root, "migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	for _, name := range files {
		sql := stripSQLComments(t, name, readFileString(t, filepath.Join(dir, name)))
		idx := strings.Index(sql, "FUNCTION auth.client_roles()")
		if idx < 0 {
			continue
		}
		body := sql[idx:]
		open := strings.Index(body, "ARRAY[")
		if open < 0 {
			t.Fatalf("migrations/%s defines auth.client_roles() with no ARRAY literal", name)
		}
		closeIdx := strings.Index(body[open:], "]")
		if closeIdx < 0 {
			t.Fatalf("migrations/%s has an unterminated ARRAY literal in auth.client_roles()", name)
		}
		var found []string
		for _, m := range sqlScopeLiteral.FindAllStringSubmatch(body[open:open+closeIdx], -1) {
			found = append(found, m[1])
		}
		sort.Strings(found)
		roles, migration = found, name
	}

	if migration == "" {
		t.Fatal("no migration defines auth.client_roles(), so the database does not constrain " +
			"the role the application role may give a client")
	}
	return roles, migration
}
