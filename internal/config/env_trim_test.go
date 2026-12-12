package config

import (
	"testing"
	"time"
)

// A value with a trailing newline, which is what a Secret mounted from a file or a
// careless heredoc produces, passed the validator because it trims and then failed
// to parse where it was read, because that did not. The setting silently became the
// default: an access token TTL of 15m where the operator asked for 24h.
func TestEnvParsersAcceptWhatTheValidatorAccepted(t *testing.T) {
	for _, value := range []string{"\n", "\r\n", " ", "\t"} {
		t.Run("trailing "+quoteRunes(value), func(t *testing.T) {
			t.Setenv("VAULT_TEST_DURATION", "24h"+value)
			if got := envDuration("VAULT_TEST_DURATION", time.Minute); got != 24*time.Hour {
				t.Errorf("envDuration = %s, want 24h", got)
			}
			t.Setenv("VAULT_TEST_INT", "30"+value)
			if got := envInt("VAULT_TEST_INT", 15); got != 30 {
				t.Errorf("envInt = %d, want 30", got)
			}
			t.Setenv("VAULT_TEST_STRING", "sendgrid"+value)
			if got := envOr("VAULT_TEST_STRING", "smtp"); got != "sendgrid" {
				t.Errorf("envOr = %q, want sendgrid", got)
			}
		})
	}
}

func TestEnvParsersTreatWhitespaceAsUnset(t *testing.T) {
	t.Setenv("VAULT_TEST_BLANK", "  \n")
	if got := envOr("VAULT_TEST_BLANK", "fallback"); got != "fallback" {
		t.Errorf("envOr = %q, want the fallback", got)
	}
	if got := envInt("VAULT_TEST_BLANK", 7); got != 7 {
		t.Errorf("envInt = %d, want the default", got)
	}
	if got := envDuration("VAULT_TEST_BLANK", time.Minute); got != time.Minute {
		t.Errorf("envDuration = %s, want the default", got)
	}
}

func TestLoadTrimsTheCacheBackend(t *testing.T) {
	t.Setenv("VAULT_PROFILE", "dev")
	t.Setenv("CACHE_BACKEND", "redis\r")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.CacheBackend != "redis" {
		t.Errorf("CacheBackend = %q, want redis: anything else falls back to a per-pod memory cache", cfg.CacheBackend)
	}
}

func quoteRunes(s string) string {
	out := ""
	for _, r := range s {
		switch r {
		case '\n':
			out += "LF"
		case '\r':
			out += "CR"
		case ' ':
			out += "SP"
		case '\t':
			out += "TAB"
		}
	}
	return out
}
