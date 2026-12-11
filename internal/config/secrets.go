package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// LoadSecret reads a secret from the file path specified in the env var
// (envKey + "_FILE") and trims whitespace. When VAULT_SECRET_FILE_CONSUME=true it
// also zeroes + removes the file (defense in depth). That destruction is opt-in
// (audit L5): the canonical deployment mounts secrets read-only where it is a
// silent no-op, while on a writable real keyfile it would destroy the operator's
// secret on first read — so failures are now surfaced rather than swallowed.
func LoadSecret(envKey string) (string, error) {
	path := os.Getenv(envKey + "_FILE")
	if path == "" {
		return "", fmt.Errorf("%s_FILE not set", envKey)
	}
	path = filepath.Clean(path)
	data, err := os.ReadFile(path) // #nosec G304,G703 -- path from operator env var (_FILE convention), cleaned with filepath.Clean
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	consumeSecretFile(path, len(data))
	return strings.TrimSpace(string(data)), nil
}

// LoadSecretBinary reads a fixed-length binary secret without trimming it.
//
// LoadSecret trims whitespace, which is right for the text secrets written by
// `openssl rand -hex` and wrong for a key that is raw bytes. scripts/generate-secrets.sh
// writes the master key as 32 raw bytes from `openssl rand 32`. Six of the 256
// possible byte values are ASCII whitespace, so a correctly generated key whose
// first or last byte happens to be one of them lost that byte to the trim: about
// one key in twenty-two. The file on disk was exactly 32 bytes and exactly right,
// and the process refused to start with "MASTER_KEY_FILE is required (32 bytes
// for AES-256)", which reads as a missing mount rather than a mangled read.
//
// A trailing newline is still tolerated, because an operator who writes a key
// with a shell redirect or an editor gets one and their key is not wrong. Exactly
// one is stripped, and only when doing so produces the expected length, so a raw
// key that genuinely ends in 0x0A is kept rather than truncated.
//
// The consume-on-read behavior is identical to LoadSecret.
func LoadSecretBinary(envKey string, wantLen int) ([]byte, error) {
	path := os.Getenv(envKey + "_FILE")
	if path == "" {
		return nil, fmt.Errorf("%s_FILE not set", envKey)
	}
	path = filepath.Clean(path)
	data, err := os.ReadFile(path) // #nosec G304,G703 -- path from operator env var (_FILE convention), cleaned with filepath.Clean
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	consumeSecretFile(path, len(data))

	switch {
	case len(data) == wantLen:
		return data, nil
	case len(data) == wantLen+1 && data[len(data)-1] == '\n':
		return data[:wantLen], nil
	case len(data) == wantLen+2 && data[len(data)-2] == '\r' && data[len(data)-1] == '\n':
		return data[:wantLen], nil
	default:
		return nil, fmt.Errorf("%s_FILE holds %d bytes, want %d", envKey, len(data), wantLen)
	}
}

// SecretFilesAreConsumed reports whether a secret file is destroyed by the read
// that consumes it.
//
// The one boolean in this package that is deliberately not resolved through
// parseBoolEnv, and so the one where an unrecognized spelling is silently false.
// Every other setting is a control whose absence is the hazard, so guessing
// wrong there costs a security property; this one destroys the operator's key
// material on a writable mount, so guessing wrong costs the deployment. Exactly
// "true" is what docs/config.md documents and what cmd/vault/startup_test.go
// pins in both directions.
//
// Exported because the answer decides more than whether to wipe: a file that
// this process is expected to have destroyed cannot also be a file whose absence
// means a broken mount, and the two readers of that distinction are in different
// packages.
func SecretFilesAreConsumed() bool {
	return os.Getenv("VAULT_SECRET_FILE_CONSUME") == "true"
}

// consumeSecretFile applies the opt-in zero-and-remove wipe shared by LoadSecret
// and LoadSecretBinary.
func consumeSecretFile(path string, size int) {
	if !SecretFilesAreConsumed() {
		return
	}
	consume.mu.Lock()
	if consume.deferring {
		consume.pending = append(consume.pending, pendingConsume{path, size})
		consume.mu.Unlock()
		return
	}
	consume.mu.Unlock()
	wipeSecretFile(path, size)
}

// pendingConsume is a secret file read during Load, waiting to be wiped.
type pendingConsume struct {
	path string
	size int
}

// consume is what Load has read and not yet wiped. deferring is true only inside
// Load, so a secret read later is consumed on the spot as it always was.
var consume struct {
	mu        sync.Mutex
	deferring bool
	pending   []pendingConsume
}

func deferSecretConsumption() (stop func()) {
	consume.mu.Lock()
	defer consume.mu.Unlock()
	consume.deferring = true
	consume.pending = nil
	return func() {
		consume.mu.Lock()
		defer consume.mu.Unlock()
		consume.deferring = false
	}
}

// ConsumeLoadedSecrets wipes the secret files Load read, under
// VAULT_SECRET_FILE_CONSUME. Call it once the configuration has passed validation:
// a process that refuses to start must leave the operator's key material where it was.
func ConsumeLoadedSecrets() {
	consume.mu.Lock()
	pending := consume.pending
	consume.pending = nil
	consume.mu.Unlock()
	for _, p := range pending {
		wipeSecretFile(p.path, p.size)
	}
}

func wipeSecretFile(path string, size int) {
	// path comes from an operator-controlled env var. Quote it, and the error
	// text repeating it, so CR/LF cannot forge extra log records (CWE-117).
	safePath := strconv.Quote(path)
	if werr := os.WriteFile(path, make([]byte, size), 0o400); werr != nil { // #nosec G104,G306,G703 -- best-effort zeroing; path from operator env var
		log.Printf("WARNING: failed to zero secret file %s (defense-in-depth wipe skipped): %s", safePath, strconv.Quote(werr.Error()))
	}
	if rerr := os.Remove(path); rerr != nil { // #nosec G703 -- the same operator env var path zeroed above
		log.Printf("WARNING: failed to remove secret file %s (defense-in-depth wipe skipped): %s", safePath, strconv.Quote(rerr.Error()))
	}
}

// LoadSecretOptional is like LoadSecret but returns empty string if not set.
func LoadSecretOptional(envKey string) string {
	val, _ := LoadSecret(envKey)
	return val
}

// ZeroBytes overwrites a byte slice with zeros.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ZeroString clears a string pointer. Note: Go strings are immutable, so the
// original string data cannot be zeroed in place — it remains in memory until
// garbage collected. For true secret zeroing, use []byte throughout.
// This function only clears the pointer to reduce the window of exposure.
func ZeroString(s *string) {
	*s = ""
}
