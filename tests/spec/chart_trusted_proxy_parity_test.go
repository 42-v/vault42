package spec_test

import (
	"strings"
	"testing"

	"github.com/42-v/vault42/internal/config"
	"github.com/42-v/vault42/internal/forwarded"
)

// trustedProxyParityEntries are TRUSTED_PROXIES entries in the spellings the
// chart and the binary used to read differently (R6 V2-4): leading-zero
// prefix lengths, IPv4-mapped ranges written without a literal "::ffff:"
// prefix, IPv6 ranges that hold the mapped block, and malformed values.
var trustedProxyParityEntries = []string{
	"0.0.0.0/0", "0.0.0.0/00", "0.0.0.0/000", "128.0.0.0/01", "10.0.0.0/7", "10.0.0.0/8", "10.42.0.0/16",
	"10.0.0.1", "192.168.1.0/24", "10.0.0.0/08", "10.0.0.0/33", "010.0.0.0/8", "10.0.0.300/16", "not-an-ip",
	"::/0", "::/00", "::/80", "::/129", "::", "::1", "1::", "2001:db8::/31", "2001:db8::/32", "2001:DB8::/32",
	"2001:db8:ffff::/48", "2001:db8::1", "1::2::3", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::", "fe80::1%eth0",
	"::ffff:0:0/96", "::ffff:0.0.0.0/96", "::ffff:0:0/097", "0::ffff:0:0/097", "0:0:0:0:0:ffff:0:0/96",
	"0:0:0:0:0:ffff:0:0/97", "::ffff:0.0.0.0/0096", "0::ffff:0.0.0.0/096", "::ffff:0:0/0100",
	"::ffff:10.0.0.0/103", "::ffff:10.0.0.0/104", "0:0:0:0:0:ffff:a00:0/104", "::ffff:192.0.2.1",
	"::ffff:0:0/90", "::fffe:0:0/96", "0:0:0:0:1:ffff:0:0/96",
}

// The chart's trustedProxies check renders exactly the entries the binary
// starts on in production, so a value the chart renders cannot CrashLoop on
// Config.Validate and a value the binary refuses as over-wide cannot render.
func TestTheChartAndTheBinaryAgreeOnTrustedProxyEntries(t *testing.T) {
	for _, e := range trustedProxyParityEntries {
		binary := config.TrustedProxyEntryProblem(e)
		_, stderr, err := helmTemplate(t, "--set-string", "trustedProxies="+e)
		if (err == nil) != (binary == nil) {
			t.Errorf("%q: chart rendered=%v, binary accepts=%v (%v)\n%s", e, err == nil, binary == nil, binary, firstLine(stderr))
		}
	}
}

// R7 V3-2. The bridge's BRIDGE_TRUSTED_PROXIES check (cmd/bridge
// trustedProxyEntry: forwarded.ParseTrustedPrefix, then
// forwarded.WideTrustedPrefix, in every profile) and the chart's check on
// bridge.trustedProxies agree entry for entry. Before, the bridge loaded
// 0.0.0.0/0 and 0.0.0.0/00 and the chart passed bridge.trustedProxies through
// unchecked.
func TestTheChartAndTheBridgeAgreeOnTrustedProxyEntries(t *testing.T) {
	for _, e := range trustedProxyParityEntries {
		p, perr := forwarded.ParseTrustedPrefix(e)
		bridgeAccepts := perr == nil && !forwarded.WideTrustedPrefix(p)
		_, stderr, err := helmTemplate(t, "--set", "bridge.enabled=true", "--set-string", "bridge.trustedProxies="+e)
		if (err == nil) != bridgeAccepts {
			t.Errorf("%q: chart rendered=%v, bridge accepts=%v\n%s", e, err == nil, bridgeAccepts, firstLine(stderr))
		}
	}
	// Empty is legitimate (the bridge exposed directly), and so is a list.
	for _, v := range []string{"", "10.0.0.0/8\\,2001:db8::/32"} {
		if _, stderr, err := helmTemplate(t, "--set", "bridge.enabled=true", "--set-string", "bridge.trustedProxies="+v); err != nil {
			t.Errorf("bridge.trustedProxies=%q did not render: %s", v, firstLine(stderr))
		}
	}
	if _, _, err := helmTemplate(t, "--set", "bridge.enabled=true", "--set-string", "bridge.trustedProxies=10.0.0.0/8\\,0.0.0.0/0"); err == nil {
		t.Error("bridge.trustedProxies with one over-wide entry in a list rendered")
	}
}

// R6 V2-10. The binary reads TRUSTED_PROXIES as a comma list with empty
// entries dropped, so "none," and ",none" are "none". The chart compared the
// whole string, and "none," with an ingress rendered.
func TestTheChartReadsNoneAsTheBinaryDoes(t *testing.T) {
	for _, v := range []string{"none", "NONE", "none\\,", "\\,none", " none \\, ", "\\,\\,none\\,"} {
		for _, proxy := range []string{"ingress.enabled=true", "bridge.enabled=true", "cloudflared.enabled=true"} {
			if _, _, err := helmTemplate(t, "--set-string", "trustedProxies="+v, "--set", proxy); err == nil {
				t.Errorf("trustedProxies=%q rendered with %s", v, proxy)
			}
		}
		if _, stderr, err := helmTemplate(t, "--set-string", "trustedProxies="+v); err != nil {
			t.Errorf("trustedProxies=%q without a proxy was refused: %s", v, firstLine(stderr))
		}
	}
	// Commas alone are empty to the binary, which refuses to start.
	if _, stderr, err := helmTemplate(t, "--set-string", "trustedProxies=\\, \\,"); err == nil || !strings.Contains(stderr, "trustedProxies is empty") {
		t.Errorf("trustedProxies of commas alone: err=%v %s", err, firstLine(stderr))
	}
	// Beside an address "none" is a typo the binary refuses.
	if _, _, err := helmTemplate(t, "--set-string", "trustedProxies=none\\,10.0.0.0/8"); err == nil {
		t.Error("trustedProxies=none,10.0.0.0/8 rendered; the binary refuses it")
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// R6 V2-8. The binary refuses a generic OIDC provider named after a built-in
// one; the chart refuses to render it rather than ship a CrashLoop.
func TestTheChartRefusesAGenericOIDCProviderWithABuiltInName(t *testing.T) {
	for _, name := range []string{"google", "github", "facebook", "GitHub"} {
		if _, _, err := helmTemplate(t, "--set", "oidcProviders[0].name="+name+",oidcProviders[0].issuer=https://idp.example,oidcProviders[0].clientID=a"); err == nil {
			t.Errorf("oidcProviders name %q rendered", name)
		}
	}
	if _, stderr, err := helmTemplate(t, "--set", "oidcProviders[0].name=okta,oidcProviders[0].issuer=https://idp.example,oidcProviders[0].clientID=a"); err != nil {
		t.Errorf("oidcProviders name okta was refused: %s", firstLine(stderr))
	}
}
