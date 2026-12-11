package spec_test

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

// M-23: the shipped non-default values files trusted 10.0.0.0/8 (values-bridge
// also 172.16.0.0/12 and 192.168.0.0/16) for X-Forwarded-For. Inside a cluster
// that is every pod, so any neighbor pod could name its own client address and
// get an unlimited supply of rate-limit buckets and lockout counters. The
// examples an operator copies now name nothing wider than one cluster's pod
// CIDR (/16) for IPv4 or a /48 for IPv6, and say to narrow it further.
func TestShippedValuesTrustNoWholePrivateNetwork_M23(t *testing.T) {
	root := repoRoot(t)
	for _, f := range []string{"values-bridge.yaml", "values-dev.yaml", "values-embedded.yaml", "values-honeypot.yaml", "values-local.yaml"} {
		values := loadValues(t, filepath.Join(root, chartDir, f))
		lists := map[string]any{"trustedProxies": values["trustedProxies"]}
		if bridge, ok := values["bridge"].(map[string]any); ok {
			lists["bridge.trustedProxies"] = bridge["trustedProxies"]
		}
		for key, raw := range lists {
			s, _ := raw.(string)
			for _, entry := range strings.Split(s, ",") {
				entry = strings.TrimSpace(entry)
				if entry == "" || entry == "none" {
					continue
				}
				prefix, err := netip.ParsePrefix(entry)
				if err != nil {
					addr, aerr := netip.ParseAddr(entry)
					if aerr != nil {
						t.Errorf("%s %s: %q is neither an address nor a CIDR", f, key, entry)
						continue
					}
					prefix = netip.PrefixFrom(addr, addr.BitLen())
				}
				narrowest := 16
				if prefix.Addr().Is6() && !prefix.Addr().Is4In6() {
					narrowest = 48
				}
				if prefix.Bits() < narrowest {
					t.Errorf("%s %s trusts %s: every pod in it can forge X-Forwarded-For. "+
						"Ship nothing wider than a /%d as the example.", f, key, entry, narrowest)
				}
			}
		}
	}
}
