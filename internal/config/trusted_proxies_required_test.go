package config

import (
	"strings"
	"testing"
)

// The chart shipped trustedProxies empty behind a ClusterIP Service, so every
// internet-facing install resolved every client to the ingress pod: five junk
// logins from anyone answered the next correct password with 429 for fifteen
// minutes. The only signal was one SECURITY WARNING at boot. Production now
// refuses to start until it has been told what is in front of it.
func TestProductionRefusesAnUnsetTrustedProxies(t *testing.T) {
	c := prodConfig()
	c.TrustedProxiesNone = false

	err := c.Validate()
	if err == nil {
		t.Fatal("production validated with TRUSTED_PROXIES unset; behind an ingress every client is one rate-limit bucket")
	}
	for _, want := range []string{"TRUSTED_PROXIES", "none"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q; the operator has to learn both ways out from it", err, want)
		}
	}
}

func TestProductionAcceptsAListOrTheExplicitNone(t *testing.T) {
	t.Run("list", func(t *testing.T) {
		c := prodConfig()
		c.TrustedProxiesNone = false
		c.TrustedProxies = []string{"10.42.0.17"}
		if err := c.Validate(); err != nil {
			t.Fatalf("a trusted proxy list must validate: %v", err)
		}
	})
	t.Run("none", func(t *testing.T) {
		c := prodConfig()
		if err := c.Validate(); err != nil {
			t.Fatalf("TRUSTED_PROXIES=none must validate: %v", err)
		}
	})
}

// The embedded sidecar and the honeypot keep booting with it empty: their
// trust comes from elsewhere and they are not what an ingress fronts.
func TestOtherProfilesStillBootWithNoTrustedProxies(t *testing.T) {
	for _, p := range []Profile{ProfileEmbedded, ProfileHoneypot} {
		c := prodConfig()
		c.Profile = p
		c.TrustedProxiesNone = false
		if err := c.Validate(); err != nil {
			t.Errorf("%s profile refused an empty TRUSTED_PROXIES: %v", p, err)
		}
	}
}

// none is an acknowledgement, not an address: it empties the list, is
// accepted by the value check on its own, and is a typo beside anything else.
func TestTrustedProxiesNoneIsParsedAsTheAcknowledgement(t *testing.T) {
	t.Run("alone", func(t *testing.T) {
		t.Setenv("TRUSTED_PROXIES", " None ")
		if err := checkEnvValues(); err != nil {
			t.Fatalf("TRUSTED_PROXIES=none was refused by the value check: %v", err)
		}
		if !isTrustedProxiesNone(envList("TRUSTED_PROXIES")) {
			t.Fatal("TRUSTED_PROXIES=None was not recognised")
		}
	})
	t.Run("beside an address", func(t *testing.T) {
		t.Setenv("TRUSTED_PROXIES", "none,10.0.0.1")
		err := checkEnvValues()
		if err == nil || !strings.Contains(err.Error(), `"none"`) {
			t.Fatalf("none beside an address must be reported as a bad entry, got %v", err)
		}
	})
}

// An acknowledged empty list does not print the "is empty" warning the
// operator has just answered.
func TestTrustedProxiesNoneSilencesTheEmptyWarning(t *testing.T) {
	c := &Config{TrustedProxiesNone: true}
	out := cliconfigCaptureLog(t, c.warnOnDegradedControls)
	if strings.Contains(out, "TRUSTED_PROXIES is empty, so every client") {
		t.Errorf("TRUSTED_PROXIES=none still warned that the list is empty:\n%s", out)
	}
}

// R5-PLAT-4: 0.0.0.0/0 and ::/0 satisfied "TRUSTED_PROXIES is set" and trusted
// every client's own X-Forwarded-For, so the leftmost entry an attacker wrote
// became their address. Production refuses any range wider than an IPv4 /8 or
// an IPv6 /32, and any range that holds the whole IPv4-mapped block.
func TestProductionRefusesATrustedProxyRangeThatTrustsEveryone(t *testing.T) {
	for _, wide := range []string{"0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96", "0.0.0.0/1", "128.0.0.0/7", "2000::/3", "::/80", "::ffff:0:0/100"} {
		c := prodConfig()
		c.TrustedProxiesNone = false
		c.TrustedProxies = []string{"10.42.0.17", wide}
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), wide) {
			t.Errorf("production validated TRUSTED_PROXIES containing %s (err %v)", wide, err)
		}
	}
	for _, narrow := range []string{"10.0.0.0/8", "172.16.0.0/12", "::ffff:10.0.0.0/104", "2001:db8::/32", "fd00::/48", "10.42.0.17"} {
		c := prodConfig()
		c.TrustedProxiesNone = false
		c.TrustedProxies = []string{narrow}
		if err := c.Validate(); err != nil {
			t.Errorf("production refused TRUSTED_PROXIES=%s: %v", narrow, err)
		}
	}
	// Dev keeps its freedom: a laptop behind Docker's NAT may trust anything.
	c := prodConfig()
	c.Profile = ProfileDev
	c.TrustedProxies = []string{"0.0.0.0/0"}
	if err := c.checkTrustedProxies(); err != nil {
		t.Errorf("dev refused a wide TRUSTED_PROXIES: %v", err)
	}
}
