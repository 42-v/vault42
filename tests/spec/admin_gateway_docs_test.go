package spec_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// docs/admin-gateway.md is what an operator reads to decide which role to hand
// someone, and it had drifted from the code on every axis that decision rests
// on: it said 31 permissions where rbac.go defines 32, put clients:list at the
// viewer tier where it is operator, left out key revocation, account erasure,
// user import, the roles catalog and the email routes entirely, and documented
// POST /admin/clients/{id}/rotate-secret, a path the router never registered.
// These tests hold the page to the router and the permission tables.

var (
	rbacConstRe   = regexp.MustCompile(`(?m)^\s*(\w+) Permission = "([a-z_]+:[a-z_]+)"`)
	adminRouteRe  = regexp.MustCompile(`mux\.Handle\("(GET|POST|PUT|DELETE) (/admin/[^"]+)", withPerm\(sessionAuth, rbac\.(\w+),`)
	docRouteRowRe = regexp.MustCompile("(?m)^\\| `(GET|POST|PUT|DELETE)` \\| `(/admin/[^`]+)` \\| Session \\+ RBAC \\| `([a-z_]+:[a-z_]+)` \\|")
	docCountRe    = regexp.MustCompile(`(\d+) permissions total`)
	docTierRowRe  = regexp.MustCompile("(?m)^\\| `(viewer|operator|super_admin)` \\|[^|]*\\|([^\\n]*)\\|\\s*$")
	backtickPerm  = regexp.MustCompile("`([a-z_]+:[a-z_]+)`")
)

func readRepoFile(t *testing.T, rel ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{repoRoot(t)}, rel...)...))
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Join(rel...), err)
	}
	return string(b)
}

// rbacPermissionNames maps each Permission constant to its string.
func rbacPermissionNames(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, m := range rbacConstRe.FindAllStringSubmatch(readRepoFile(t, "internal", "rbac", "rbac.go"), -1) {
		out[m[1]] = m[2]
	}
	if len(out) == 0 {
		t.Fatal("no Permission constants found in internal/rbac/rbac.go; the pattern has drifted")
	}
	return out
}

// tierPermissions reads the permission strings one tier's map literal adds.
func tierPermissions(t *testing.T, src, mapName string, names map[string]string) []string {
	t.Helper()
	start := strings.Index(src, "var "+mapName+" = map[Permission]bool{")
	if start < 0 {
		t.Fatalf("internal/rbac/rbac.go has no %s map", mapName)
	}
	body := src[start:]
	body = body[:strings.Index(body, "\n}")]
	matches := regexp.MustCompile(`(?m)^\s*(\w+):\s*true,`).FindAllStringSubmatch(body, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		perm, ok := names[m[1]]
		if !ok {
			t.Fatalf("%s names %s, which is not a Permission constant", mapName, m[1])
		}
		out = append(out, perm)
	}
	sort.Strings(out)
	return out
}

func TestAdminGatewayDocsListEveryGuardedRouteWithItsPermission(t *testing.T) {
	names := rbacPermissionNames(t)
	router := readRepoFile(t, "internal", "adminapi", "router.go")
	doc := readRepoFile(t, "docs", "admin-gateway.md")

	code := map[string]string{}
	for _, m := range adminRouteRe.FindAllStringSubmatch(router, -1) {
		perm, ok := names[m[3]]
		if !ok {
			t.Fatalf("router.go gates %s %s on rbac.%s, which is not a Permission constant", m[1], m[2], m[3])
		}
		code[m[1]+" "+m[2]] = perm
	}
	if len(code) == 0 {
		t.Fatal("no guarded routes found in internal/adminapi/router.go; the pattern has drifted")
	}

	documented := map[string]string{}
	for _, m := range docRouteRowRe.FindAllStringSubmatch(doc, -1) {
		documented[m[1]+" "+m[2]] = m[3]
	}

	for route, perm := range code {
		got, ok := documented[route]
		switch {
		case !ok:
			t.Errorf("docs/admin-gateway.md has no row for %s (permission %s)", route, perm)
		case got != perm:
			t.Errorf("docs/admin-gateway.md says %s needs %s; the router gates it on %s", route, got, perm)
		}
	}
	for route := range documented {
		if _, ok := code[route]; !ok {
			t.Errorf("docs/admin-gateway.md documents %s, which the router does not register", route)
		}
	}
}

func TestAdminGatewayDocsStateThePermissionCountAndTiers(t *testing.T) {
	names := rbacPermissionNames(t)
	src := readRepoFile(t, "internal", "rbac", "rbac.go")
	doc := readRepoFile(t, "docs", "admin-gateway.md")

	m := docCountRe.FindStringSubmatch(doc)
	if m == nil {
		t.Fatal(`docs/admin-gateway.md does not state "N permissions total"`)
	}
	if n, _ := strconv.Atoi(m[1]); n != len(names) {
		t.Errorf("docs/admin-gateway.md says %d permissions total; internal/rbac/rbac.go defines %d", n, len(names))
	}

	want := map[string][]string{
		"viewer":      tierPermissions(t, src, "viewerPerms", names),
		"operator":    tierPermissions(t, src, "operatorPerms", names),
		"super_admin": tierPermissions(t, src, "superAdminPerms", names),
	}
	rows := docTierRowRe.FindAllStringSubmatch(doc, -1)
	if len(rows) != 3 {
		t.Fatalf("found %d role rows in the RBAC table, want 3", len(rows))
	}
	for _, row := range rows {
		var got []string
		for _, p := range backtickPerm.FindAllStringSubmatch(row[2], -1) {
			got = append(got, p[1])
		}
		sort.Strings(got)
		if strings.Join(got, " ") != strings.Join(want[row[1]], " ") {
			t.Errorf("the %s row lists %v; rbac.go grants that tier %v on top of the one below", row[1], got, want[row[1]])
		}
	}
}
