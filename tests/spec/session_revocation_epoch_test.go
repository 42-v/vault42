// Session revocation gate.
//
// Revoking a user's refresh tokens stops a session being rotated forward; it
// does nothing to the access tokens already issued, which keep working for the
// rest of their lifetime. Those are ended by the per-user epoch
// (sessions_valid_after, stamped by InvalidateSessions or
// revocation.EndSessions). Every path that tells somebody "the sessions are
// gone" needs both halves. Reset-mfa and the WebAuthn clone containment had the
// first and not the second, and the access token that had planted a factor
// planted it again after the operator's reset (R5-AUTH-1).
//
// This gate reads every function outside tests that revokes all of a user's
// refresh tokens and requires it to stamp the epoch too, unless it is listed
// below with the reason it may not.
package spec_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// refreshOnlyRevocations are the functions allowed to revoke refresh tokens
// without ending access tokens, keyed "dir/file.go:Func".
var refreshOnlyRevocations = map[string]string{
	// The repository method itself and its service wrapper: callers decide.
	"internal/service/auth.go:RevokeAllTokensForUser": "a wrapper; its callers are checked",
	// A factor change by the account's own holder, behind step-up. It must
	// leave the caller's access token alive: TOTP setup revokes here and the
	// same token then confirms the secret on /auth/2fa/totp/verify. It
	// documents itself as refresh-only.
	"internal/handler/mfa_revocation.go:revokeSessionsAfterFactorChange": "user's own factor change; setup->verify needs the caller's token",
}

func TestEveryFullRefreshRevocationAlsoEndsTheAccessTokens(t *testing.T) {
	root := repoRoot(t)
	revokes := []string{"RevokeAllForUser", "RevokeAllTokensForUser"}
	stamps := []string{"InvalidateSessions", "EndSessions"}

	fset := token.NewFileSet()
	checked := 0
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/repository/") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			called := map[string]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
						called[sel.Sel.Name] = true
					}
				}
				return true
			})
			revoking := false
			for _, name := range revokes {
				revoking = revoking || called[name]
			}
			if !revoking {
				continue
			}
			checked++
			key := rel + ":" + fn.Name.Name
			if _, ok := refreshOnlyRevocations[key]; ok {
				continue
			}
			stamping := false
			for _, name := range stamps {
				stamping = stamping || called[name]
			}
			if !stamping {
				t.Errorf("%s revokes every refresh token of a user and does not stamp the session epoch "+
					"(InvalidateSessions or revocation.EndSessions): the access tokens already issued keep working", key)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 6 {
		t.Fatalf("found only %d revoking functions; the gate is not reading the tree", checked)
	}
}

// The fleet-wide form of the same rule: a function that revokes every refresh
// token (tokens.RevokeAll) must also end every access token
// (InvalidateAllSessions). The CLI's revoke-all-sessions printed "All sessions
// revoked." after revoking the refresh tokens alone.
func TestEveryFleetWideRefreshRevocationAlsoEndsTheAccessTokens(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()
	checked := 0
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				var revokesAll, stamps bool
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "tokens" && sel.Sel.Name == "RevokeAll" {
						revokesAll = true
					}
					if sel.Sel.Name == "InvalidateAllSessions" {
						stamps = true
					}
					return true
				})
				if !revokesAll {
					continue
				}
				checked++
				if !stamps {
					rel, _ := filepath.Rel(root, path)
					t.Errorf("%s:%s revokes every refresh token and does not call InvalidateAllSessions: every access token keeps working",
						filepath.ToSlash(rel), fn.Name.Name)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 2 {
		t.Fatalf("found %d fleet-wide revocations, want at least the admin route and the CLI", checked)
	}
}
