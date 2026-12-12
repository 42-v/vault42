// local-ci.sh --at-tag creates v<VERSION> to reproduce what a release sees, and
// does it in a scratch clone precisely so the real tag is never touched. It copied
// the working tree over that clone with `rsync --exclude '.git/'`, and the trailing
// slash only matches a directory. In a linked worktree .git is a file, so rsync
// replaced the clone's repository with a pointer to the real one, and the "scratch"
// tag was written to the real repository. That happened: a run from a worktree left
// a stray v1.1.3 behind, with nothing printed, on the way to tagging that release.
package spec_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAtTagLeavesTheRealTagsAloneFromALinkedWorktree(t *testing.T) {
	requireTool(t, "rsync", "--at-tag copies the working tree with it, and that copy is what this test exercises")
	root := repoRoot(t)
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	linked := filepath.Join(base, "linked")
	now := time.Now().Format(time.RFC3339)

	if err := os.MkdirAll(filepath.Join(repo, "scripts"), 0o750); err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(root, "scripts", "local-ci.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "scripts", "local-ci.sh"), script, 0o700); err != nil { // #nosec G306 -- the script has to be executable
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "VERSION"), []byte("9.9.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	driftGit(t, repo, now, "init", "--quiet")
	driftGit(t, repo, now, "add", ".")
	driftGit(t, repo, now, "commit", "--quiet", "-m", "chore: seed")
	driftGit(t, repo, now, "worktree", "add", "--quiet", "--detach", linked)

	// The gates themselves are not under test, only where the tag lands.
	bin := filepath.Join(base, "bin")
	if err := os.MkdirAll(bin, 0o750); err != nil {
		t.Fatal(err)
	}
	stub := "#!/usr/bin/env bash\n[ \"$1\" = env ] && echo /nonexistent\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(stub), 0o700); err != nil { // #nosec G306 -- the stub has to be executable
		t.Fatal(err)
	}

	cmd := exec.Command("bash", "scripts/local-ci.sh", "--at-tag")
	cmd.Dir = linked
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("--at-tag from a linked worktree failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "passed 2, failed 0") {
		t.Fatalf("--at-tag did not run its gates, so this proves nothing:\n%s", out)
	}

	tags := exec.Command("git", "tag", "--list")
	tags.Dir = repo
	got, err := tags.CombinedOutput()
	if err != nil {
		t.Fatalf("git tag: %v\n%s", err, got)
	}
	if s := strings.TrimSpace(string(got)); s != "" {
		t.Errorf("--at-tag wrote %q to the real repository; it may only tag its scratch clone", s)
	}
}
