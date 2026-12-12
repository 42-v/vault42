package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A flag lasts a day and covers a whole NAT, and any web page can make a visitor's
// browser request a decoy. So every request shape a page can force has to be exempt,
// not just the one <img> the check was written against. Top-level navigation stays
// out: the visitor sees it, and it is what a scanner following links produces, which
// TestBridgeDoesNotFlagACoercedBrowser pins.
func TestBridgeDoesNotFlagAnyRequestAPageCanForce(t *testing.T) {
	shapes := []struct{ name, site, mode, dest string }{
		{"img", "cross-site", "no-cors", "image"},
		{"fetch with no-cors, or sendBeacon", "cross-site", "no-cors", "empty"},
		{"img with crossorigin", "cross-site", "cors", "image"},
		{"fetch with cors", "cross-site", "cors", "empty"},
		{"module script", "cross-site", "cors", "script"},
		{"stylesheet link with crossorigin", "cross-site", "cors", "style"},
		{"iframe", "cross-site", "navigate", "iframe"},
		{"frame", "cross-site", "navigate", "frame"},
		{"object", "cross-site", "navigate", "object"},
		{"embed", "cross-site", "navigate", "embed"},
		{"img from a sibling subdomain", "same-site", "no-cors", "image"},
		{"iframe from a sibling subdomain", "same-site", "navigate", "iframe"},
	}
	for _, s := range shapes {
		t.Run(s.name, func(t *testing.T) {
			b, _ := testBridge(t, nil)
			r := httptest.NewRequest(http.MethodGet, "/wp-admin/x.png", nil)
			r.RemoteAddr = "203.0.113.20:5000"
			r.Header.Set("User-Agent", "Mozilla/5.0")
			r.Header.Set("Sec-Fetch-Site", s.site)
			r.Header.Set("Sec-Fetch-Mode", s.mode)
			r.Header.Set("Sec-Fetch-Dest", s.dest)
			b.ServeHTTP(httptest.NewRecorder(), r)
			if b.flags.IsFlagged("203.0.113.20") {
				t.Errorf("site=%s mode=%s dest=%s flagged the visitor, so any web page can send them to the honeypot",
					s.site, s.mode, s.dest)
			}
		})
	}
}

// Only a real page's own request is same-origin, and nothing forced it.
func TestBridgeStillFlagsAShapeNoPageForced(t *testing.T) {
	for _, s := range []struct{ name, site, mode, dest string }{
		{"top-level navigation", "cross-site", "navigate", "document"},
		{"no-cors document", "cross-site", "no-cors", "document"},
		{"same-origin subresource", "same-origin", "no-cors", "image"},
		{"no fetch metadata at all", "", "", ""},
	} {
		t.Run(s.name, func(t *testing.T) {
			b, _ := testBridge(t, nil)
			r := httptest.NewRequest(http.MethodGet, "/wp-admin/x.png", nil)
			r.RemoteAddr = "203.0.113.21:5000"
			r.Header.Set("User-Agent", "Mozilla/5.0")
			if s.site != "" {
				r.Header.Set("Sec-Fetch-Site", s.site)
				r.Header.Set("Sec-Fetch-Mode", s.mode)
				r.Header.Set("Sec-Fetch-Dest", s.dest)
			}
			b.ServeHTTP(httptest.NewRecorder(), r)
			if !b.flags.IsFlagged("203.0.113.21") {
				t.Error("a decoy hit that no page forced was not flagged")
			}
		})
	}
}

// The default User-Agents of Go, Python and Java are what a relying party's backend
// sends when it fetches keys or asks for a token. Scoring those as automation served
// it the honeypot's JWKS on the fourth request, for a day: it would then reject real
// tokens and accept honeypot-signed ones.
func TestBridgeDoesNotScoreAMachineClientOnAMachineRoute(t *testing.T) {
	routes := []struct{ method, path string }{
		{http.MethodGet, "/.well-known/jwks.json"},
		{http.MethodGet, "/.well-known/openid-configuration"},
		{http.MethodPost, "/client/token"},
		{http.MethodPost, "/mint"},
		{http.MethodPost, "/kms/unwrap"},
		{http.MethodGet, "/service/documents/alice/profile"},
	}
	for _, route := range routes {
		for _, ua := range []string{"Go-http-client/1.1", "python-requests/2.32.3", "Java/21.0.2", "curl/8.5.0"} {
			t.Run(fmt.Sprintf("%s %s", route.path, ua), func(t *testing.T) {
				b, _ := testBridge(t, nil)
				for range 10 {
					r := httptest.NewRequest(route.method, route.path, nil)
					r.RemoteAddr = "203.0.113.10:5000"
					r.Header.Set("User-Agent", ua)
					b.ServeHTTP(httptest.NewRecorder(), r)
				}
				if b.flags.IsFlagged("203.0.113.10") {
					t.Errorf("%q was flagged for requesting %s", ua, route.path)
				}
			})
		}
	}
}

func TestBridgeStillScoresAutomationEverywhereElse(t *testing.T) {
	b, _ := testBridge(t, nil)
	for range 10 {
		r := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		r.RemoteAddr = "203.0.113.11:5000"
		r.Header.Set("User-Agent", "python-requests/2.32.3")
		b.ServeHTTP(httptest.NewRecorder(), r)
	}
	if !b.flags.IsFlagged("203.0.113.11") {
		t.Error("automation hammering the login route was not flagged, so the exemption reaches too far")
	}
}

// A machine route is exempt from the guess about what is calling, not from what the
// caller does: rate is still measured, or naming the route buys a flood.
func TestBridgeStillRateLimitsAMachineRoute(t *testing.T) {
	b, _ := testBridge(t, func(c *Config) { c.RateThreshold = 5 })
	for range 30 {
		r := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
		r.RemoteAddr = "203.0.113.12:5000"
		r.Header.Set("User-Agent", "Go-http-client/1.1")
		b.ServeHTTP(httptest.NewRecorder(), r)
	}
	if !b.flags.IsFlagged("203.0.113.12") {
		t.Error("a flood of a machine route was not flagged on rate")
	}
}

// A lookalike path must not borrow the exemption.
func TestMachineRouteMatchIsExact(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/.well-known/jwks.json", true},
		{"/service/documents/alice", true},
		{"/service/documents/alice/profile", true},
		{"/.well-known/jwks.json.bak", false},
		{"/mint/../auth/login", false},
		{"/minty", false},
		{"/client/token/x", false},
		{"/service/documentsx", false},
		{"/service/documents", false},
		{"/service/documents/../auth/login", false},
		{"/auth/login", false},
	} {
		if got := machineRoute(tc.path); got != tc.want {
			t.Errorf("machineRoute(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
