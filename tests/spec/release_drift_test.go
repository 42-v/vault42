// A cut version with no tag ships nothing.
//
// 1.1.3 was cut on 2026-10-27 to carry the Go 1.27.3 crypto/x509 fix and its tag
// was never pushed. Everything stayed green for a week, because nothing in CI
// asks whether what main says it is has actually been released. The nightly's
// release-drift job asks that, through scripts/check-release-drift.sh, and these
// run that script against a throwaway repository in each state it must tell apart.
package spec_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// driftRepo builds a repository holding the script and a VERSION committed at
// the given age, and returns the script's path inside it.
func driftRepo(t *testing.T, age time.Duration) (dir, script string) {
	t.Helper()
	dir = t.TempDir()
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "check-release-drift.sh"))
	if err != nil {
		t.Fatalf("read the script: %v", err)
	}
	script = filepath.Join(dir, "scripts", "check-release-drift.sh")
	if err := os.MkdirAll(filepath.Dir(script), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, src, 0o700); err != nil { // #nosec G306 -- the script has to be executable
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte("9.9.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	stamp := time.Now().Add(-age).Format(time.RFC3339)
	driftGit(t, dir, stamp, "init", "--quiet")
	driftGit(t, dir, stamp, "add", ".")
	driftGit(t, dir, stamp, "commit", "--quiet", "-m", "chore(release): cut 9.9.9")
	return dir, script
}

// driftGit runs git in dir with an identity and clock of its own, so neither the
// machine's git config nor the wall clock decides what the commit looks like.
func driftGit(t *testing.T, dir, stamp string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...) // #nosec G204 -- fixed arguments in a test
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_AUTHOR_DATE="+stamp, "GIT_COMMITTER_DATE="+stamp,
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func runDrift(t *testing.T, dir, script string, env ...string) (int, string) {
	t.Helper()
	cmd := exec.Command("bash", script) // #nosec G204 -- the script this test wrote
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), string(out)
	default:
		t.Fatalf("run the drift check: %v", err)
		return -1, ""
	}
}

func TestReleaseDriftCheck(t *testing.T) {
	const overdue = 10 * 24 * time.Hour

	t.Run("an overdue untagged version fails and names the tag", func(t *testing.T) {
		dir, script := driftRepo(t, overdue)
		exit, out := runDrift(t, dir, script)
		if exit != 1 {
			t.Errorf("exit %d, want 1: a week-old cut with no tag is the case this exists for\n%s", exit, out)
		}
		if !strings.Contains(out, "v9.9.9") {
			t.Errorf("the failure should name the missing tag\n%s", out)
		}
	})

	t.Run("a fresh cut has the allowance", func(t *testing.T) {
		dir, script := driftRepo(t, time.Hour)
		if exit, out := runDrift(t, dir, script); exit != 0 {
			t.Errorf("exit %d, want 0: the tag follows main's CI, so a new cut is not overdue\n%s", exit, out)
		}
	})

	t.Run("the allowance is the boundary", func(t *testing.T) {
		dir, script := driftRepo(t, 2*time.Hour)
		if exit, out := runDrift(t, dir, script, "RELEASE_DRIFT_GRACE_HOURS=1"); exit != 1 {
			t.Errorf("exit %d, want 1: two hours is past a one hour allowance\n%s", exit, out)
		}
		if exit, out := runDrift(t, dir, script, "RELEASE_DRIFT_GRACE_HOURS=3"); exit != 0 {
			t.Errorf("exit %d, want 0: two hours is inside a three hour allowance\n%s", exit, out)
		}
	})

	t.Run("a tagged version passes however old", func(t *testing.T) {
		dir, script := driftRepo(t, overdue)
		driftGit(t, dir, time.Now().Format(time.RFC3339), "tag", "v9.9.9")
		if exit, out := runDrift(t, dir, script); exit != 0 {
			t.Errorf("exit %d, want 0: the release shipped\n%s", exit, out)
		}
	})

	// git log succeeds and prints nothing, so without the guard the age is computed
	// from an empty string and the answer is whatever that arithmetic happens to be.
	t.Run("history that never touched VERSION is an error, not a pass", func(t *testing.T) {
		dir, script := driftRepo(t, time.Hour)
		now := time.Now().Format(time.RFC3339)
		driftGit(t, dir, now, "rm", "--quiet", "--cached", "VERSION")
		driftGit(t, dir, now, "commit", "--quiet", "--amend", "-m", "chore: no version here")
		exit, out := runDrift(t, dir, script)
		if exit != 2 {
			t.Errorf("exit %d, want 2: there is no cut to measure from\n%s", exit, out)
		}
	})
}

// The script is only worth anything if the job that runs it can see history: a
// shallow clone has one commit, so VERSION would always look freshly cut.
func TestReleaseDriftJobChecksOutHistory(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "nightly-security.yml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	start := strings.Index(s, "\n  release-drift:\n")
	if start < 0 {
		t.Fatal("nightly-security.yml has no release-drift job")
	}
	job := s[start:]
	if !strings.Contains(job, "run: scripts/check-release-drift.sh") {
		t.Error("the release-drift job does not run the script")
	}
	if !strings.Contains(job, "fetch-depth: 0") {
		t.Error("the release-drift job has a shallow checkout, so a week-old cut reads as new")
	}
}
