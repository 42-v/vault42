package config

import (
	"net"
	"testing"

	"github.com/42-v/vault42/internal/forwarded"
)

// trustedProxyVerdicts is what production must do with each TRUSTED_PROXIES
// entry. tests/spec TestTheChartAndTheBinaryAgreeOnTrustedProxyEntries holds
// the chart to the same table.
var trustedProxyVerdicts = []struct {
	entry    string
	accepted bool
}{
	// Wide, in every spelling the two parsers used to read differently.
	{"0.0.0.0/0", false},
	{"0.0.0.0/00", false},
	{"0.0.0.0/000", false},
	{"128.0.0.0/01", false},
	{"10.0.0.0/7", false},
	{"::/0", false},
	{"::/00", false},
	{"::/80", false},
	{"2001:db8::/31", false},
	{"::ffff:0:0/96", false},
	{"::ffff:0.0.0.0/96", false},
	{"::ffff:0:0/097", false},
	{"0::ffff:0:0/097", false},
	{"0:0:0:0:0:ffff:0:0/96", false},
	{"0:0:0:0:0:ffff:0:0/97", false},
	{"::ffff:0.0.0.0/0096", false},
	{"0::ffff:0.0.0.0/096", false},
	{"::ffff:0:0/0100", false},
	{"::ffff:10.0.0.0/103", false},
	// Malformed: refused rather than read some other way.
	{"10.0.0.0/08", false},
	{"10.0.0.0/33", false},
	{"::/129", false},
	{"010.0.0.0/8", false},
	{"10.0.0.300/16", false},
	{"fe80::1%eth0", false},
	{"not-an-ip", false},
	// Proxy hops.
	{"10.0.0.0/8", true},
	{"10.42.0.0/16", true},
	{"10.0.0.1", true},
	{"192.168.1.0/24", true},
	{"2001:db8::/32", true},
	{"2001:db8:ffff::/48", true},
	{"2001:db8::1", true},
	{"::1", true},
	{"::ffff:10.0.0.0/104", true},
	{"0:0:0:0:0:ffff:a00:0/104", true},
	{"::ffff:192.0.2.1", true},
}

// R6 V2-4. The guard parsed with netip and called anything netip refused "not
// wide"; the matcher parsed with net.ParseCIDR, which reads leading-zero
// lengths. 0.0.0.0/00 and 0::ffff:0.0.0.0/096 passed production and trusted
// every IPv4 client. All three now use forwarded.ParseTrustedPrefix.
func TestTrustedProxyGuardAndMatcherReadEntriesTheSameWay(t *testing.T) {
	for _, tc := range trustedProxyVerdicts {
		c := &Config{Profile: ProfileProduction, TrustedProxies: []string{tc.entry}}
		guard := c.checkTrustedProxies()
		syntax := isAddressOrRange(tc.entry)
		accepted := syntax && guard == nil
		if accepted != tc.accepted {
			t.Errorf("%q: accepted=%v (env syntax=%v, production guard=%v), want %v", tc.entry, accepted, syntax, guard, tc.accepted)
		}
		cidr, err := forwarded.ParseTrusted(tc.entry)
		if (err == nil) != syntax {
			t.Errorf("%q: the matcher parses it (%v) and the env check says %v", tc.entry, err, syntax)
		}
		if accepted && wideTrustedProxyReach(t, tc.entry) {
			t.Errorf("%q: accepted, but the matcher trusts %v, which reaches past an IPv4 /8 or an IPv6 /32", tc.entry, cidr)
		}
	}
}

// wideTrustedProxyReach judges an entry by what the matcher actually trusts,
// independently of wideTrustedProxy: IPv4 clients in two different /8s, or an
// IPv6 range shorter than /32.
func wideTrustedProxyReach(t *testing.T, entry string) bool {
	t.Helper()
	cidr, err := forwarded.ParseTrusted(entry)
	if err != nil {
		return false
	}
	eights := 0
	for a := range 256 {
		if cidr.Contains(net.IPv4(byte(a), 1, 2, 3)) || cidr.Contains(net.IPv4(byte(a), 0, 0, 0)) {
			eights++
		}
	}
	if eights > 1 {
		return true
	}
	ones, bits := cidr.Mask.Size()
	return bits == 128 && ones < 32
}

// A mapped client address matches the IPv4 range a mapped entry names, and
// nothing outside it.
func TestTrustedProxyMappedEntryMatchesAsIPv4(t *testing.T) {
	cidr, err := forwarded.ParseTrusted("::ffff:10.0.0.0/104")
	if err != nil {
		t.Fatal(err)
	}
	if !cidr.Contains(net.ParseIP("10.1.2.3")) || !cidr.Contains(net.ParseIP("::ffff:10.1.2.3")) {
		t.Errorf("%v does not match 10.1.2.3", cidr)
	}
	if cidr.Contains(net.ParseIP("11.1.2.3")) {
		t.Errorf("%v matches 11.1.2.3", cidr)
	}
}

// R6 V2-10 (binary side). Empty list entries are dropped, so every one of
// these is the "none" acknowledgement; the chart now reads them the same way
// (tests/spec TestTheChartReadsNoneAsTheBinaryDoes).
func TestTrustedProxiesNoneIgnoresEmptyEntries(t *testing.T) {
	for _, v := range []string{"none", "NONE", "none,", ",none", " none , ", ",,none,"} {
		t.Setenv("TRUSTED_PROXIES", v)
		if entries := envList("TRUSTED_PROXIES"); !isTrustedProxiesNone(entries) {
			t.Errorf("TRUSTED_PROXIES=%q -> %q is not read as none", v, entries)
		}
	}
}
