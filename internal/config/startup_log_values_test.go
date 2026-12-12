package config

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The floor refusal reaches log.Fatalf in cmd/vault. It names the setting and
// the rule, and never the value that was configured: a value read from a
// password-named setting does not belong in a log line, and the operator
// already knows what they set. The figure in the text is fixed per profile, so
// this also holds the text to the constants it restates.
func TestPasswordFloorRefusalStatesTheRuleNotTheValue(t *testing.T) {
	for _, p := range []Profile{ProfileEmbedded, ProfileDev} {
		t.Run(string(p), func(t *testing.T) {
			t.Setenv("VAULT_PROFILE", string(p))
			// 3 is under both floors and over envcheck's lower bound of 1, so the
			// refusal comes from the floor check and not from the parser.
			t.Setenv("VAULT_PASSWORD_MIN_LENGTH", "3")

			_, err := Load()
			if err == nil {
				t.Fatalf("Load accepted VAULT_PASSWORD_MIN_LENGTH=3 in %s profile", p)
			}
			msg := err.Error()
			want := "VAULT_PASSWORD_MIN_LENGTH must be at least " + strconv.Itoa(passwordFloorFor(p))
			if !strings.Contains(msg, want) {
				t.Errorf("refusal %q does not state the rule %q", msg, want)
			}
			if strings.Contains(msg, "3") || strings.Contains(msg, "got") {
				t.Errorf("refusal %q carries the configured value", msg)
			}
		})
	}
}

// Validate's secret-length refusals say whether the secret is missing or
// short, never how long it is.
func TestValidateSecretRefusalsDoNotPrintTheLength(t *testing.T) {
	seventeen := "abcdefghijklmnopq" // 17 bytes: under every rule, and a length no fixed text here contains
	for name, tc := range map[string]struct {
		mutate func(*Config)
		want   []string
	}{
		"HMAC secret short": {
			func(c *Config) { c.HMACSecret = []byte(seventeen) },
			[]string{"HMAC_SECRET_FILE", "too short"},
		},
		"HMAC secret absent": {
			func(c *Config) { c.HMACSecret = nil },
			[]string{"HMAC_SECRET_FILE", "not set"},
		},
		"pepper short": {
			func(c *Config) { c.Pepper = seventeen },
			[]string{"VAULT_PEPPER_FILE", "too short"},
		},
		"master key wrong length": {
			func(c *Config) { c.MasterKey = []byte(seventeen) },
			[]string{"MASTER_KEY_FILE", "not 32 bytes"},
		},
		"master key absent": {
			func(c *Config) { c.MasterKey = nil },
			[]string{"MASTER_KEY_FILE", "not set"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := prodConfig()
			tc.mutate(c)
			err := c.Validate()
			if err == nil {
				t.Fatal("Validate accepted the configuration")
			}
			msg := err.Error()
			for _, w := range tc.want {
				if !strings.Contains(msg, w) {
					t.Errorf("refusal %q does not contain %q", msg, w)
				}
			}
			if strings.Contains(msg, "17") || strings.Contains(msg, "got") {
				t.Errorf("refusal %q carries the secret's length", msg)
			}
		})
	}
}

// marker returns a distinctive made-up value for one field: "summary-<field>",
// padded to size bytes when a size is given (the 32-byte secrets). The values
// are what the test searches the summary for, not credentials, and they are
// built at run time so that no credential-named field is assigned a string
// literal: the static analysis that looks for hardcoded credentials would
// otherwise report this fixture, and a real finding there must stay visible.
func marker(field string, size int) string {
	s := "summary-" + field
	if size == 0 {
		return s
	}
	for len(s) < size {
		s += "-0123456789abcdefghijklmnopqrstuvwxyz"
	}
	return s[:size]
}

// summaryConfig holds a distinctive value in every secret-bearing field and in
// every field whose name a log scanner treats as sensitive.
func summaryConfig() *Config {
	return &Config{
		Profile:                   ProfileProduction,
		ListenAddr:                ":8443",
		Origin:                    "https://vault.test",
		TLSEnabled:                true,
		TLSCertFile:               "/tls/" + marker("cert-path", 0) + ".pem",
		DBHost:                    "db.internal",
		DBPort:                    "5432",
		DBName:                    "vault",
		CacheBackend:              "redis",
		MasterKey:                 []byte(marker("master-key", 32)),
		KMSRootKey:                []byte(marker("kms-root", 32)),
		Pepper:                    marker("pepper", 32),
		HMACSecret:                []byte(marker("hmac", 32)),
		DBMigPassword:             marker("mig", 0),
		DBAppPassword:             marker("app", 0),
		RedisPass:                 marker("redis", 0),
		SendGridAPIKey:            marker("sendgrid", 0),
		SMTPUser:                  marker("smtp-user", 0),
		SMTPPass:                  marker("smtp", 0),
		OAuthGoogleClientSecret:   marker("google", 0),
		OAuthGitHubClientSecret:   marker("github", 0),
		OAuthFacebookClientSecret: marker("facebook", 0),
		OIDCProviders:             []OIDCProviderConfig{{Name: "okta", ClientSecret: marker("oidc", 0)}},
		AccessTokenTTL:            15 * time.Minute,
		RefreshTokenTTL:           168 * time.Hour,
		RememberMeTTL:             720 * time.Hour,
		PasswordMinLength:         23,
		HIBPCheck:                 true,
	}
}

// The startup summary names no secret, and none of the values held in a field
// whose name marks it sensitive, the password policy's minimum included.
func TestSummaryContainsNoSecretAndNoSensitiveValue(t *testing.T) {
	c := summaryConfig()
	s := c.Summary()

	for _, v := range []string{
		string(c.MasterKey), string(c.KMSRootKey), c.Pepper, string(c.HMACSecret),
		c.DBMigPassword, c.DBAppPassword, c.RedisPass, c.SendGridAPIKey, c.SMTPUser, c.SMTPPass,
		c.OAuthGoogleClientSecret, c.OAuthGitHubClientSecret, c.OAuthFacebookClientSecret,
		c.OIDCProviders[0].ClientSecret, c.TLSCertFile, "summary-",
		strconv.Itoa(c.PasswordMinLength),
	} {
		if strings.Contains(s, v) {
			t.Errorf("summary contains %q:\n%s", v, s)
		}
	}
	if strings.Contains(s, "<redacted>") {
		t.Errorf("summary renders a redaction; it should only say set or not set:\n%s", s)
	}
	for _, want := range []string{
		"profile=production", "origin=https://vault.test", "db=db.internal:5432/vault", "cache=redis",
		"master_key=set", "pepper=set", "hmac=set", "db_mig_pass=set", "smtp_pass=set",
		"oauth_secrets=google:set github:set facebook:set", "recovery_pubkey=<not set>",
		"access_ttl=15m0s", "password_min_length=above 15", "hibp=true",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %q:\n%s", want, s)
		}
	}
}

// The password minimum is reported against the profile's floor. The floor in
// the text is fixed per profile, so this holds it to the constants.
func TestSummaryReportsThePasswordFloorNotTheValue(t *testing.T) {
	for _, tc := range []struct {
		profile Profile
		value   int
		want    string
	}{
		{ProfileProduction, passwordMinLengthFloor, strconv.Itoa(passwordMinLengthFloor) + " (the floor)"},
		{ProfileProduction, passwordMinLengthFloor + 9, "above " + strconv.Itoa(passwordMinLengthFloor)},
		{ProfileProduction, passwordMinLengthFloor - 1, "below " + strconv.Itoa(passwordMinLengthFloor)},
		{ProfileEmbedded, passwordMinLengthFloor, strconv.Itoa(passwordMinLengthFloor) + " (the floor)"},
		{ProfileDev, devPasswordMinLengthFloor, strconv.Itoa(devPasswordMinLengthFloor) + " (the floor)"},
		{ProfileDev, devPasswordMinLengthFloor + 9, "above " + strconv.Itoa(devPasswordMinLengthFloor)},
	} {
		c := &Config{Profile: tc.profile, PasswordMinLength: tc.value}
		if got := c.minLengthAgainstFloor(); got != tc.want {
			t.Errorf("%s profile, minimum %d: %q, want %q", tc.profile, tc.value, got, tc.want)
		}
	}
}

// cmd/vault logs Summary, not the Config. Formatting the struct makes the line
// only as safe as String's redaction of every field, and %#v bypasses String.
func TestStartupLogUsesSummary(t *testing.T) {
	src, err := os.ReadFile("../../cmd/vault/main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if !strings.Contains(text, `log.Printf("Configuration loaded:\n%s", cfg.Summary())`) {
		t.Error("cmd/vault no longer logs cfg.Summary() at startup")
	}
	if strings.Contains(text, `log.Printf("Configuration loaded:\n%s", cfg)`) {
		t.Error("cmd/vault hands the whole Config to the startup log again")
	}
}

// String keeps redacting for the callers that still format a Config.
func TestStringStillRedacts(t *testing.T) {
	c := summaryConfig()
	s := c.String()
	for _, v := range []string{c.Pepper, string(c.HMACSecret), c.DBMigPassword, c.SMTPPass, c.OAuthGoogleClientSecret} {
		if strings.Contains(s, v) {
			t.Errorf("String() contains %q", v)
		}
	}
	if !strings.Contains(s, "pepper=<redacted>") {
		t.Errorf("String() no longer redacts the pepper:\n%s", s)
	}
}
