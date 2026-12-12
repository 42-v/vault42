package httputil

import "testing"

func TestLimiterIP(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"IPv4 keeps its exact text, so no live counter moves", "203.0.113.7", "203.0.113.7"},
		{"an IPv4-mapped address is the IPv4 client", "::ffff:203.0.113.7", "203.0.113.7"},
		{"IPv6 keeps its /64", "2001:db8:1:3::a", "2001:db8:1:3::"},
		{"the whole interface identifier is masked", "2001:db8:1:3:ffff:ffff:ffff:ffff", "2001:db8:1:3::"},
		{"the next /64 is a different allocation", "2001:db8:1:4::a", "2001:db8:1:4::"},
		{"an empty address stays empty", "", ""},
		{"text that is not an address passes through", "not-an-ip", "not-an-ip"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := LimiterIP(tc.in); got != tc.want {
				t.Errorf("LimiterIP(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
