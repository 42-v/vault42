package spec_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Dockerfile.bridge copies the bridge's sources by name instead of the whole
// tree, so a package the bridge starts importing from this module is missing
// from the image build until it is named there too. `go build ./cmd/bridge`,
// the tests and the release archive all read the whole tree and stay green;
// only the image build fails, and only in CI. That is how internal/forwarded
// reached a release branch with "Build bridge image for scanning" red. This
// holds the COPY lines to the bridge's imports.

const bridgeModulePrefix = "github.com/42-v/vault42/"

var bridgeDirCopyRe = regexp.MustCompile(`(?m)^COPY (\S+)/ (\S+)/$`)

// collectModuleImports adds dir (repo-relative) and every package of this
// module it imports, directly or not, to seen. Test files are skipped: the
// image builds the program, not its tests. Build constraints are not
// evaluated, so the result can only be too large, never too small.
func collectModuleImports(t *testing.T, root, dir string, seen map[string]bool) {
	t.Helper()
	if seen[dir] {
		return
	}
	seen[dir] = true

	entries, err := os.ReadDir(filepath.Join(root, dir))
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(root, dir, name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s/%s: %v", dir, name, err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatalf("import path %s in %s/%s: %v", spec.Path.Value, dir, name, err)
			}
			if strings.HasPrefix(path, bridgeModulePrefix) {
				collectModuleImports(t, root, strings.TrimPrefix(path, bridgeModulePrefix), seen)
			}
		}
	}
}

func TestBridgeDockerfileCopiesWhatTheBridgeImports(t *testing.T) {
	root := repoRoot(t)

	imported := map[string]bool{}
	collectModuleImports(t, root, "cmd/bridge", imported)

	copyLines := bridgeDirCopyRe.FindAllStringSubmatch(readRepoFile(t, "Dockerfile.bridge"), -1)
	if len(copyLines) == 0 {
		t.Fatal("no `COPY dir/ dir/` line found in Dockerfile.bridge: the pattern no longer matches how it copies sources")
	}
	copied := make([]string, 0, len(copyLines))
	for _, m := range copyLines {
		if m[1] != m[2] {
			t.Errorf("Dockerfile.bridge copies %s/ to %s/: a package must land on its import path", m[1], m[2])
		}
		copied = append(copied, m[1])
	}
	covers := func(dir, pkg string) bool { return pkg == dir || strings.HasPrefix(pkg, dir+"/") }

	packages := make([]string, 0, len(imported))
	for pkg := range imported {
		packages = append(packages, pkg)
	}
	sort.Strings(packages)

	for _, pkg := range packages {
		found := false
		for _, dir := range copied {
			if covers(dir, pkg) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("cmd/bridge imports %s, and Dockerfile.bridge does not copy it: the image build fails with "+
				"\"no required module provides package\". Add `COPY %s/ %s/`.", pkg, pkg, pkg)
		}
	}

	// The other direction keeps the list honest: a directory nobody imports is
	// source in the builder that the bridge does not need, and a sign that an
	// import was removed and the line was not.
	for _, dir := range copied {
		used := false
		for _, pkg := range packages {
			if covers(dir, pkg) {
				used = true
				break
			}
		}
		if !used {
			t.Errorf("Dockerfile.bridge copies %s/, which cmd/bridge does not import", dir)
		}
	}
}
