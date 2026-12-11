// Every fuzz target has to reach shipped code.
//
// tests/fuzz/fuzz_email_test.go fuzzed an isValidEmail defined in the same file,
// under a comment reading "same logic as service/auth.go". Nothing enforced the
// equivalence, and it was not true: auth.go has never had an isValidEmail and
// has always called internal/sanitize.Email. The target's only assertion was
// that the local copy did not panic, so it ran green forever over code that
// ships nowhere while the real sanitiser went unfuzzed.
//
// The fix landed as a second target, FuzzSanitizeEmail, and left the dummy
// running. Adding a correct target does not make an incorrect one correct; both
// were counted by the fuzz job and only one of them tested the product.
//
// So this is the rule rather than the instance. A target that imports no vault42
// package cannot be fuzzing vault42, and a target that imports one and never
// calls through it is fuzzing its own helpers. Both fail here, by name, with the
// package they would have to reach.
//
// The tests are read-only. They never write to the source tree.
package spec_test

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const vaultModule = "github.com/42-v/vault42/"

func TestEveryFuzzTargetReachesShippedCode(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "tests", "fuzz")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read tests/fuzz: %v", err)
	}

	targets, offenders := 0, 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse tests/fuzz/%s: %v", entry.Name(), err)
		}

		// The local names under which shipped packages are reachable in this
		// file: the alias where one is given, the last path element otherwise.
		shipped := map[string]string{}
		for _, imp := range file.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil || !strings.HasPrefix(p, vaultModule) {
				continue
			}
			name := p[strings.LastIndexByte(p, '/')+1:]
			if imp.Name != nil {
				name = imp.Name.Name
			}
			shipped[name] = p
		}

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !strings.HasPrefix(fn.Name.Name, "Fuzz") || fn.Body == nil {
				continue
			}
			targets++

			if len(shipped) == 0 {
				t.Errorf("tests/fuzz/%s: %s imports no %s package, so whatever it fuzzes is "+
					"defined in the test tree and ships nowhere. Point it at the production "+
					"function, or delete it: a target over a local copy is a green tick with "+
					"no subject.", entry.Name(), fn.Name.Name, vaultModule)
				offenders++
				continue
			}

			var reached string
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				if imported, ok := shipped[pkg.Name]; ok {
					reached = imported + "." + sel.Sel.Name
					return false
				}
				return true
			})
			if reached == "" {
				names := make([]string, 0, len(shipped))
				for _, p := range shipped {
					names = append(names, p)
				}
				t.Errorf("tests/fuzz/%s: %s imports %s and never calls through it, so the "+
					"import satisfies a reader and the body fuzzes something else. Call the "+
					"production function the target is named for.",
					entry.Name(), fn.Name.Name, strings.Join(names, ", "))
				offenders++
			}
		}
	}

	// A floor. The suite has carried more than ten targets since 1.0.0, so a
	// count near zero means the directory moved or the parse stopped finding
	// them, and every assertion above passed by running on nothing.
	if targets < 10 {
		t.Fatalf("only %d fuzz targets were parsed under tests/fuzz. The suite has more; "+
			"this gate is reading the wrong directory or the wrong function shape, and it "+
			"would report a clean suite either way.", targets)
	}
	t.Logf("%d fuzz targets checked, %d do not reach shipped code", targets, offenders)
}

// A -fuzz= name that matches no target is a job step that fuzzes nothing.
//
// `go test -fuzz=FuzzEmailValidation` against a tree with no such function
// prints "testing: warning: no fuzz tests to fuzz", exits 0, and shows a green
// tick next to "Fuzz email". That is what the workflow did for as long as it
// took anyone to notice the dummy target had been deleted -- the same silent
// pass as the target it replaced, one layer further out.
func TestEveryFuzzNameAWorkflowRunsExists(t *testing.T) {
	root := repoRoot(t)

	declared := map[string]struct{}{}
	dir := filepath.Join(root, "tests", "fuzz")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read tests/fuzz: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		file, parseErr := parser.ParseFile(fset, filepath.Join(dir, entry.Name()), nil, 0)
		if parseErr != nil {
			t.Fatalf("parse tests/fuzz/%s: %v", entry.Name(), parseErr)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && strings.HasPrefix(fn.Name.Name, "Fuzz") {
				declared[fn.Name.Name] = struct{}{}
			}
		}
	}
	if len(declared) < 10 {
		t.Fatalf("only %d fuzz targets declared under tests/fuzz; this gate is reading the wrong "+
			"directory and would call every workflow name unresolvable or resolvable at random",
			len(declared))
	}

	workflows := filepath.Join(root, ".github", "workflows")
	files, err := os.ReadDir(workflows)
	if err != nil {
		t.Fatalf("read .github/workflows: %v", err)
	}
	named := 0
	for _, wf := range files {
		if wf.IsDir() || !strings.HasSuffix(wf.Name(), ".yml") {
			continue
		}
		raw, readErr := os.ReadFile(filepath.Join(workflows, wf.Name()))
		if readErr != nil {
			t.Fatalf("read %s: %v", wf.Name(), readErr)
		}
		for _, m := range fuzzFlag.FindAllStringSubmatch(string(raw), -1) {
			named++
			if _, ok := declared[m[1]]; !ok {
				t.Errorf(".github/workflows/%s runs -fuzz=%s, and no such target exists under "+
					"tests/fuzz. `go test` treats an unmatched -fuzz name as nothing to run, "+
					"exits 0, and the step reports the same green as a minute of real fuzzing.",
					wf.Name(), m[1])
			}
		}
	}
	if named == 0 {
		t.Fatal("no -fuzz= flag was found in any workflow. Either the fuzz job was deleted, or " +
			"this scan has stopped seeing it and would pass over any name at all.")
	}
	t.Logf("%d -fuzz= names across the workflows, all resolving to one of %d declared targets",
		named, len(declared))
}

// fuzzFlag matches the -fuzz= argument of a go test invocation in a workflow.
var fuzzFlag = regexp.MustCompile(`-fuzz=([A-Za-z0-9_]+)`)

// A fuzz target nothing fuzzes is its seed corpus and a name. go test runs the
// seeds and stops, with the same ok as a target that has been fuzzed for a week,
// and for a long time that was 24 of the 29 targets in this tree: ci.yml names
// five, and the rest ran nowhere. scripts/fuzz-all.sh discovers them instead, so
// this holds its discovery to the source, and the nightly to calling it.
func TestEveryFuzzTargetIsInTheNightlySweep(t *testing.T) {
	root := repoRoot(t)

	want := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "tmp", "bin", "obj":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Fuzz") {
				want[filepath.ToSlash(rel)+"\t"+fn.Name.Name] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the tree: %v", err)
	}
	if len(want) == 0 {
		t.Fatal("found no fuzz targets at all, so this test has stopped seeing what it guards")
	}

	cmd := exec.Command("bash", filepath.Join(root, "scripts", "fuzz-all.sh"), "--list")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("scripts/fuzz-all.sh --list: %v", err)
	}
	got := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		got[line] = true
	}
	for target := range want {
		if !got[target] {
			t.Errorf("%q is in the source and not in the sweep, so nothing ever fuzzes it", target)
		}
	}
	for target := range got {
		if !want[target] {
			t.Errorf("the sweep lists %q and the source has no such target", target)
		}
	}

	workflow, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "nightly-security.yml"))
	if err != nil {
		t.Fatalf("read the nightly workflow: %v", err)
	}
	if !strings.Contains(string(workflow), "run: scripts/fuzz-all.sh") {
		t.Error("nightly-security.yml no longer runs scripts/fuzz-all.sh, so the sweep runs nowhere")
	}
}

// TestFuzzSweepCannotPassWithoutFuzzing drives the script against a stub go.
// `go test -fuzz` exits 0 when the pattern matches nothing, so its exit status
// alone would let a target behind a build tag report green having done nothing.
func TestFuzzSweepCannotPassWithoutFuzzing(t *testing.T) {
	root := repoRoot(t)

	cases := []struct {
		name     string
		stub     string
		wantExit int
		wantText string
	}{
		{"every target fuzzes", `echo "fuzz: elapsed: 1s, execs: 10"; echo ok`, 0, "0 failed"},
		{"exit 0 without fuzzing", `echo "testing: warning: no fuzz tests to fuzz"; echo PASS`, 1, "exited 0 without fuzzing"},
		{"a crasher", `echo "--- FAIL: FuzzX"; echo "fuzz: elapsed: 1s"; exit 1`, 1, "exit 1"},
		{"a package that does not build", `echo "undefined: nope"; exit 2`, 1, "exit 2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stub := filepath.Join(t.TempDir(), "go")
			if err := os.WriteFile(stub, []byte("#!/usr/bin/env bash\n"+tc.stub+"\n"), 0o700); err != nil { // #nosec G306 -- the stub has to be executable
				t.Fatal(err)
			}
			cmd := exec.Command("bash", filepath.Join(root, "scripts", "fuzz-all.sh"), "--fuzztime", "1s") // #nosec G204 -- fixed script from this repository
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "GO="+stub)
			out, err := cmd.CombinedOutput()

			exit := 0
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				exit = exitErr.ExitCode()
			} else if err != nil {
				t.Fatalf("run the sweep: %v", err)
			}
			if exit != tc.wantExit {
				t.Errorf("exit %d, want %d\n%s", exit, tc.wantExit, out)
			}
			if !strings.Contains(string(out), tc.wantText) {
				t.Errorf("output does not mention %q\n%s", tc.wantText, out)
			}
		})
	}
}
