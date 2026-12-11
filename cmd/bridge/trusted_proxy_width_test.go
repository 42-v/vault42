package main

import (
	"strings"
	"testing"
)

// R7 V3-2. BRIDGE_TRUSTED_PROXIES was read with net.ParseCIDR and no width
// check, so an entry that trusts every client (or a leading-zero spelling the
// vault refuses) loaded, and one host could name any address -- and with the
// /48 collapse, any IPv6 /48 -- for the bridge to flag.
func TestBridgeRefusesWideOrNonCanonicalTrustedProxies(t *testing.T) {
	for _, v := range []string{
		"0.0.0.0/0", "0.0.0.0/00", "::/0", "::/000", "10.0.0.0/7",
		"2001:db8::/31", "::ffff:0.0.0.0/96", "0::ffff:0.0.0.0/096",
		"10.0.0.0/08", "010.0.0.0/8", "10.0.0.0/8,0.0.0.0/0", "fe80::1%eth0",
	} {
		t.Run(v, func(t *testing.T) {
			clearBridgeEnv(t)
			setRequiredUpstreams(t)
			t.Setenv("BRIDGE_TRUSTED_PROXIES", v)
			if cfg, err := LoadConfig(); err == nil {
				t.Fatalf("LoadConfig accepted BRIDGE_TRUSTED_PROXIES=%q: %v", v, cfg.TrustedProxies)
			} else if !strings.Contains(err.Error(), "BRIDGE_TRUSTED_PROXIES entry") {
				t.Fatalf("error does not name the entry: %v", err)
			}
		})
	}
	for _, v := range []string{"", "10.0.0.0/8", "2001:db8::/32", "::ffff:10.0.0.0/104", "203.0.113.7"} {
		t.Run("ok "+v, func(t *testing.T) {
			clearBridgeEnv(t)
			setRequiredUpstreams(t)
			t.Setenv("BRIDGE_TRUSTED_PROXIES", v)
			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig refused BRIDGE_TRUSTED_PROXIES=%q: %v", v, err)
			}
			if v == "" && len(cfg.TrustedProxies) != 0 {
				t.Fatalf("empty value trusts %v; it must trust nothing (bridge exposed directly)", cfg.TrustedProxies)
			}
		})
	}
}
