package spec_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// L-72 / R2-SUP-3: scripts/generate-secrets.sh wrote every secret under the
// caller's umask and only chmod-ed them 400 as its last step, so each sat
// world-readable (0644 under umask 022) while the rest were generated, and for
// good if a later step failed. The test runs the real script under umask 022
// with an openssl stand-in that records the mode of every file and of the
// directory each time it is called, and requires nothing group- or
// world-accessible at any point.
func TestGenerateSecretsNeverLeavesASecretReadable_L72(t *testing.T) {
	root := repoRoot(t)
	bin := t.TempDir()
	log := filepath.Join(t.TempDir(), "modes")
	out := filepath.Join(t.TempDir(), "secrets")
	// Pre-existing, too open: the script must close it rather than inherit it.
	if err := os.Mkdir(out, 0o755); err != nil { // #nosec G301 -- the loose mode is the point
		t.Fatal(err)
	}
	stub := "#!/bin/bash\n" +
		"for f in \"$OUT\" \"$OUT\"/*; do [ -e \"$f\" ] && stat -c '%a %n' \"$f\" >> \"$LOG\"; done\n" +
		"echo 0123456789abcdef0123456789abcdef\n"
	if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte(stub), 0o700); err != nil { // #nosec G306 -- test stub
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", "umask 022 && exec bash scripts/generate-secrets.sh \"$OUT\"")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "OUT="+out, "LOG="+log)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generate-secrets.sh: %v\n%s", err, b)
	}
	raw, err := os.ReadFile(log) // #nosec G304 -- test temp file
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 9 {
		t.Fatalf("openssl stand-in saw too little (%d lines); the test is not observing the script", len(lines))
	}
	for _, line := range lines {
		mode, name, _ := strings.Cut(line, " ")
		m, err := strconv.ParseUint(mode, 8, 32)
		if err != nil {
			t.Fatalf("bad stat line %q", line)
		}
		if m&0o077 != 0 {
			t.Errorf("%s was mode %s while the script ran: readable by other users", name, mode)
		}
	}
}
