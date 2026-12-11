package config

import (
	"strings"
	"testing"
)

// R6 V2-8. A generic OIDC provider named google, github or facebook replaced
// the built-in provider in cmd/vault and inherited its first-party link
// treatment. Such a name is now refused at load, in every profile.
func TestAGenericOIDCProviderMayNotTakeABuiltInName(t *testing.T) {
	for _, name := range []string{"google", "github", "facebook"} {
		for _, profile := range []Profile{ProfileDev, ProfileProduction} {
			c := &Config{Profile: profile, OIDCProviders: []OIDCProviderConfig{{Name: name, Issuer: "https://idp.partner.example", ClientID: "x"}}}
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), "built-in provider") {
				t.Errorf("%s profile, VAULT_OIDC_PROVIDERS=%s: Validate() = %v, want a refusal naming the built-in provider", profile, name, err)
			}
		}
	}

	// Loaded from the environment the same way.
	t.Setenv("VAULT_OIDC_PROVIDERS", "okta, GitHub")
	t.Setenv("VAULT_OIDC_OKTA_ISSUER", "https://okta.example")
	t.Setenv("VAULT_OIDC_OKTA_CLIENT_ID", "a")
	t.Setenv("VAULT_OIDC_GITHUB_ISSUER", "https://git.partner.example")
	t.Setenv("VAULT_OIDC_GITHUB_CLIENT_ID", "b")
	c := &Config{Profile: ProfileDev}
	c.loadOIDCProviders()
	if err := c.checkOIDCProviderNames(); err == nil {
		t.Error("VAULT_OIDC_PROVIDERS=okta,GitHub was accepted")
	}

	// Any other name is unaffected.
	c = &Config{Profile: ProfileDev, OIDCProviders: []OIDCProviderConfig{{Name: "github-enterprise"}, {Name: "okta"}}}
	if err := c.checkOIDCProviderNames(); err != nil {
		t.Errorf("a non-built-in name was refused: %v", err)
	}
}
