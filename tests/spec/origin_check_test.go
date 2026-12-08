// A pull request has to say who made it.
//
// Every author pushes as 42-v, so GitHub shows the maintainer, the local Claude
// sessions, the tend loop, cloud Claude sessions and the grok fleet as one
// account. The branch prefix declares which of them made a pull request and the
// Co-Authored-By trailers have to agree; scripts/check-origin.sh is that gate.
// These run it against a throwaway repository in each state it must tell apart.
package spec_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	trailerOpus   = "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
	trailerMythos = "Co-authored-by: Claude Mythos 5.2 <noreply@anthropic.com>"
)

// originCommit is one commit for originRepo. Each paragraph is passed as its
// own -m, so a trailer is a paragraph of its own exactly as git writes one.
type originCommit struct {
	paragraphs []string
	// web commits as GitHub does when a review suggestion is applied or a file
	// is edited in the browser: committer GitHub <noreply@github.com>.
	web bool
}

func originMsg(paragraphs ...string) originCommit {
	return originCommit{paragraphs: paragraphs}
}

// originRepo builds a repository holding the script and one base commit, then
// the given commits on top of it. It returns the repository, the script inside
// it, and the base and head of the range a pull request would cover.
func originRepo(t *testing.T, commits ...originCommit) (dir, script, base, head string) {
	t.Helper()
	dir = t.TempDir()
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "check-origin.sh"))
	if err != nil {
		t.Fatalf("read the script: %v", err)
	}
	script = filepath.Join(dir, "scripts", "check-origin.sh")
	if err := os.MkdirAll(filepath.Dir(script), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, src, 0o700); err != nil { // #nosec G306 -- the script has to be executable
		t.Fatal(err)
	}

	originGit(t, dir, "init", "--quiet")
	originGit(t, dir, "add", ".")
	originGit(t, dir, "commit", "--quiet", "-m", "chore: base")
	base = originGit(t, dir, "rev-parse", "HEAD")
	for _, c := range commits {
		originCommitTo(t, dir, c)
	}
	head = originGit(t, dir, "rev-parse", "HEAD")
	return dir, script, base, head
}

func originCommitTo(t *testing.T, dir string, c originCommit) {
	t.Helper()
	args := make([]string, 0, 3+2*len(c.paragraphs))
	args = append(args, "commit", "--quiet", "--allow-empty")
	for _, p := range c.paragraphs {
		args = append(args, "-m", p)
	}
	var env []string
	if c.web {
		env = []string{"GIT_COMMITTER_NAME=GitHub", "GIT_COMMITTER_EMAIL=noreply@github.com"}
	}
	originGitEnv(t, dir, env, args...)
}

// originGit runs git in dir with an identity of its own, so the machine's git
// config cannot add a trailer or a signature the test did not ask for.
func originGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return originGitEnv(t, dir, nil, args...)
}

// originGitEnv is originGit with extra environment, which wins over the
// defaults because exec keeps the last value of a repeated key.
func originGitEnv(t *testing.T, dir string, extra []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...) // #nosec G204 -- fixed arguments in a test
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	cmd.Env = append(cmd.Env, extra...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// runOrigin runs the check and returns its exit code, its stdout (the label)
// and its stderr (the reasons), kept apart because the workflow reads stdout
// alone as the label.
func runOrigin(t *testing.T, dir, script string, args ...string) (exit int, stdout, stderr string) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{script}, args...)...) // #nosec G204 -- the script this test wrote
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, strings.TrimSpace(out.String()), errOut.String()
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), strings.TrimSpace(out.String()), errOut.String()
	default:
		t.Fatalf("run the origin check: %v", err)
		return -1, "", ""
	}
}

// runOriginBy42v runs the check on a branch of this repository opened by 42-v,
// which is how every author but Dependabot and an outside fork arrives.
func runOriginBy42v(t *testing.T, dir, script, branch, base, head string) (exit int, stdout, stderr string) {
	t.Helper()
	return runOrigin(t, dir, script, branch, "42-v", "true", base, head)
}

func TestOriginCheck(t *testing.T) {
	claude := originMsg("fix(auth): one", "Body.", trailerOpus)
	mythos := originMsg("fix(auth): two", "Body.", trailerMythos)
	byHand := originMsg("fix(auth): three", "Body.")
	// GitHub writes no trailer of the applier's own when a suggestion is applied.
	suggestion := originCommit{paragraphs: []string{"Apply suggestions from code review"}, web: true}
	pair := originMsg("fix(auth): five", "Body.", trailerOpus+"\nCo-authored-by: v <v@example.invalid>")

	agree := []struct {
		name, branch, label string
		commits             []originCommit
	}{
		{"a local session names Claude on every commit", "local/x", "by:local", []originCommit{claude, mythos}},
		{"the tend loop names Claude on every commit", "tend/x", "by:tend", []originCommit{claude}},
		// The key is matched as git matches it, case-insensitively: Co-authored-by
		// is the spelling GitHub's own web editor writes.
		{"a cloud session's trailer in GitHub's spelling counts", "claude/x", "by:cloud", []originCommit{mythos}},
		{"the maintainer's own commits name nobody", "v/x", "by:v", []originCommit{byHand}},
		{"the grok fleet's commits name nobody", "grok/x", "by:grok", []originCommit{byHand}},
		{"Claude beside a human co-author still names Claude", "local/x", "by:local", []originCommit{pair}},
		{"a suggestion applied on GitHub may sit on a session's branch", "claude/x", "by:cloud", []originCommit{mythos, suggestion}},
	}
	for _, c := range agree {
		t.Run(c.name, func(t *testing.T) {
			dir, script, base, head := originRepo(t, c.commits...)
			exit, label, reasons := runOriginBy42v(t, dir, script, c.branch, base, head)
			if exit != 0 || label != c.label {
				t.Errorf("exit %d, label %q; want 0 and %q\n%s", exit, label, c.label, reasons)
			}
		})
	}

	disagree := []struct {
		name, branch, culprit string
		commits               []originCommit
	}{
		{"a local branch with one hand-made commit", "local/x", "fix(auth): three", []originCommit{claude, byHand}},
		{"a cloud branch with no trailer", "claude/x", "fix(auth): three", []originCommit{byHand}},
		{"the maintainer's branch carrying a Claude commit", "v/x", "fix(auth): one", []originCommit{byHand, claude}},
		{"a grok branch carrying a Claude commit", "grok/x", "fix(auth): two", []originCommit{mythos}},
		{"a Claude co-author beside a human one is still refused on v/", "v/x", "fix(auth): five", []originCommit{pair}},
		// Git reads trailers from the last paragraph only. A trailer-shaped line
		// above it is prose, or any message could talk its way into a label.
		{
			"a Claude trailer above the last paragraph is prose", "local/x", "fix(auth): four",
			[]originCommit{originMsg("fix(auth): four", trailerOpus, "Body after it.")},
		},
		// The address makes the co-author Claude, not the first name.
		{
			"a person named Claude is not Claude", "local/x", "fix(auth): six",
			[]originCommit{originMsg("fix(auth): six", "Body.", "Co-authored-by: Claude Martin <cm@example.org>")},
		},
		// The web exemption covers a missing trailer only; a commit GitHub made
		// that names Claude still contradicts a v/ branch.
		{
			"a GitHub-made commit naming Claude is refused on v/", "v/x", "fix(auth): seven",
			[]originCommit{{paragraphs: []string{"fix(auth): seven", "Body.", trailerOpus}, web: true}},
		},
	}
	for _, c := range disagree {
		t.Run(c.name, func(t *testing.T) {
			dir, script, base, head := originRepo(t, c.commits...)
			exit, label, reasons := runOriginBy42v(t, dir, script, c.branch, base, head)
			if exit != 1 {
				t.Errorf("exit %d, want 1\n%s", exit, reasons)
			}
			if label != "" {
				t.Errorf("printed label %q on a mismatch; the workflow would label the PR anyway", label)
			}
			if !strings.Contains(reasons, c.culprit) {
				t.Errorf("the failure should name the commit %q\n%s", c.culprit, reasons)
			}
		})
	}

	t.Run("a branch that names no author fails and lists the prefixes", func(t *testing.T) {
		dir, script, base, head := originRepo(t, claude)
		exit, label, reasons := runOriginBy42v(t, dir, script, "fix/x", base, head)
		if exit != 1 || label != "" {
			t.Errorf("exit %d, label %q; want 1 and none\n%s", exit, label, reasons)
		}
		for _, p := range []string{"v/", "local/", "tend/", "claude/", "grok/"} {
			if !strings.Contains(reasons, p) {
				t.Errorf("the failure should offer %s\n%s", p, reasons)
			}
		}
	})

	// Fixups land on Dependabot's branches from everyone, so they are not judged.
	t.Run("a dependabot branch Dependabot opened is not judged", func(t *testing.T) {
		dir, script, base, head := originRepo(t, claude, byHand)
		exit, label, reasons := runOrigin(t, dir, script, "dependabot/go_modules/x", "dependabot[bot]", "true", base, head)
		if exit != 0 || label != "by:dependabot" {
			t.Errorf("exit %d, label %q; want 0 and by:dependabot\n%s", exit, label, reasons)
		}
	})

	// The exemption is Dependabot's, not the prefix's, or dependabot/ would pass
	// anyone's branch without reading a commit.
	t.Run("a dependabot branch anyone else opened fails", func(t *testing.T) {
		dir, script, base, head := originRepo(t, byHand)
		exit, label, reasons := runOriginBy42v(t, dir, script, "dependabot/fix", base, head)
		if exit != 1 || label != "" {
			t.Errorf("exit %d, label %q; want 1 and none\n%s", exit, label, reasons)
		}
		if !strings.Contains(reasons, "42-v") {
			t.Errorf("the failure should name who opened it\n%s", reasons)
		}
	})

	// A fork names its own branches; v/ there would otherwise claim the maintainer.
	t.Run("a pull request from a fork is external whatever its branch", func(t *testing.T) {
		dir, script, base, head := originRepo(t, claude)
		for _, branch := range []string{"v/x", "patch-1"} {
			exit, label, reasons := runOrigin(t, dir, script, branch, "someone", "false", base, head)
			if exit != 0 || label != "by:external" {
				t.Errorf("%s: exit %d, label %q; want 0 and by:external\n%s", branch, exit, label, reasons)
			}
		}
	})

	// "Update branch" on GitHub and a local merge of main both add a merge commit
	// with no trailer; it is nobody's authorship claim.
	t.Run("a merge commit is not judged", func(t *testing.T) {
		dir, script, base, _ := originRepo(t, claude)
		branch := originGit(t, dir, "rev-parse", "--abbrev-ref", "HEAD")
		originGit(t, dir, "checkout", "--quiet", "-b", "side", base)
		originCommitTo(t, dir, originMsg("fix(auth): side", "Body.", trailerOpus))
		originGit(t, dir, "checkout", "--quiet", branch)
		originGit(t, dir, "merge", "--quiet", "--no-ff", "--no-edit", "-m", "Merge branch 'side'", "side")
		head := originGit(t, dir, "rev-parse", "HEAD")
		if exit, label, reasons := runOriginBy42v(t, dir, script, "local/x", base, head); exit != 0 || label != "by:local" {
			t.Errorf("exit %d, label %q; want 0 and by:local\n%s", exit, label, reasons)
		}
	})

	// A label from an empty range would mark a pull request on no evidence.
	t.Run("an empty range is an error, not a pass", func(t *testing.T) {
		dir, script, base, _ := originRepo(t, claude)
		if exit, label, reasons := runOriginBy42v(t, dir, script, "local/x", base, base); exit != 2 || label != "" {
			t.Errorf("exit %d, label %q; want 2 and none\n%s", exit, label, reasons)
		}
	})

	t.Run("a range git cannot resolve is an error", func(t *testing.T) {
		dir, script, base, _ := originRepo(t, claude)
		missing := strings.Repeat("0", 40)
		if exit, label, reasons := runOriginBy42v(t, dir, script, "local/x", base, missing); exit != 2 || label != "" {
			t.Errorf("exit %d, label %q; want 2 and none\n%s", exit, label, reasons)
		}
	})

	t.Run("a wrong argument count is a usage error", func(t *testing.T) {
		dir, script, base, head := originRepo(t, claude)
		if exit, _, reasons := runOrigin(t, dir, script, "local/x", base, head); exit != 2 {
			t.Errorf("exit %d, want 2\n%s", exit, reasons)
		}
	})

	t.Run("a same-repo value other than true or false is a usage error", func(t *testing.T) {
		dir, script, base, head := originRepo(t, claude)
		if exit, label, reasons := runOrigin(t, dir, script, "local/x", "42-v", "", base, head); exit != 2 || label != "" {
			t.Errorf("exit %d, label %q; want 2 and none\n%s", exit, label, reasons)
		}
	})
}

// The check reads every commit in the pull request, and a shallow clone has only
// the merge commit, so a shallow checkout would fail every PR with a range error.
// The script it runs is the base branch's, so a PR cannot judge itself by editing
// it. The branch name is attacker-chosen and must reach the shell through env.
func TestOriginWorkflowRunsTheBaseCheckOverFullHistory(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "origin.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(data)
	if !strings.Contains(wf, "fetch-depth: 0") {
		t.Error("origin.yml must check out full history: the check lists base..head")
	}
	if !strings.Contains(wf, `git show "$BASE_SHA:scripts/check-origin.sh"`) {
		t.Error("origin.yml must run the base branch's copy of scripts/check-origin.sh")
	}
	if !strings.Contains(wf, "OPENED_BY: ${{ github.event.pull_request.user.login }}") {
		t.Error("origin.yml must name the PR's author from the event, not github.actor")
	}
	if !strings.Contains(wf, "BRANCH: ${{ github.head_ref }}") {
		t.Error("origin.yml must pass the branch name through env, never into the run body")
	}
	for _, line := range strings.Split(wf, "\n") {
		if strings.Contains(line, "github.head_ref") && !strings.Contains(line, "BRANCH:") {
			t.Errorf("github.head_ref is interpolated outside env: %q", strings.TrimSpace(line))
		}
	}
}
