package config

import (
	"os"
	"path/filepath"
	"testing"
)

// L5: by default LoadSecret must NOT destroy the secret file (read-only mount is
// the canonical deployment; destroying a writable keyfile on first read was the bug).
func TestLoadSecret_DefaultDoesNotConsumeFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "secret")
	if err := os.WriteFile(f, []byte("keep-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEEP_KEY_FILE", f)
	// VAULT_SECRET_FILE_CONSUME deliberately unset.

	val, err := LoadSecret("KEEP_KEY")
	if err != nil || val != "keep-me" {
		t.Fatalf("LoadSecret = %q, %v", val, err)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatalf("secret file must survive by default, stat err: %v", err)
	}
}

// VAULT_SECRET_FILE_CONSUME makes reading a secret destructive, and Load's own
// comment says a config that is going to be refused must be refused first. It read
// the master key and the HMAC secret and only then ran its later checks, so a typo in
// an unrelated setting destroyed the key material. Nothing is consumed until the
// process has decided to run.
func TestAConfigThatIsRefusedConsumesNothing(t *testing.T) {
	dir := t.TempDir()
	master := filepath.Join(dir, "master")
	hmac := filepath.Join(dir, "hmac")
	for _, f := range []string{master, hmac} {
		if err := os.WriteFile(f, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("VAULT_PROFILE", "dev")
	t.Setenv("VAULT_SECRET_FILE_CONSUME", "true")
	t.Setenv("VAULT_MASTER_KEY_FILE", master)
	t.Setenv("HMAC_SECRET_FILE", hmac)
	t.Setenv("VAULT_PRIMARY_COLOR", "not-a-color")

	if _, err := Load(); err == nil {
		t.Fatal("Load accepted an invalid VAULT_PRIMARY_COLOR, so this proves nothing")
	}
	for _, f := range []string{master, hmac} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("a refused config destroyed %s: %v", filepath.Base(f), err)
		}
	}
}

func TestLoadedSecretsAreConsumedOnceTheProcessCommits(t *testing.T) {
	dir := t.TempDir()
	hmac := filepath.Join(dir, "hmac")
	if err := os.WriteFile(hmac, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VAULT_PROFILE", "dev")
	t.Setenv("VAULT_SECRET_FILE_CONSUME", "true")
	t.Setenv("HMAC_SECRET_FILE", hmac)

	if _, err := Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := os.Stat(hmac); err != nil {
		t.Fatalf("Load consumed the file before validation could refuse: %v", err)
	}
	ConsumeLoadedSecrets()
	if _, err := os.Stat(hmac); !os.IsNotExist(err) {
		t.Errorf("the file survived ConsumeLoadedSecrets: %v", err)
	}
	// Consuming twice has nothing left to do and must not complain.
	ConsumeLoadedSecrets()
}

// A read after Load is not waiting on any validation, so it stays immediate.
func TestAReadOutsideLoadStillConsumesImmediately(t *testing.T) {
	f := filepath.Join(t.TempDir(), "later")
	if err := os.WriteFile(f, []byte("value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VAULT_SECRET_FILE_CONSUME", "true")
	t.Setenv("LATER_KEY_FILE", f)
	if _, err := LoadSecret("LATER_KEY"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Errorf("a read outside Load did not consume: %v", err)
	}
}
