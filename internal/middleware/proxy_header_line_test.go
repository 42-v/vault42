package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/42-v/vault42/internal/email"
)

// A proxy that appends leaves the client's own line first and its own last.
// ClientIP has always read the last; these three read Header.Get, the first, so
// the value a trusted proxy vouched for lost to the one the client typed.
func proxiedRequest() *http.Request {
	return requestFrom("10.0.0.1:1234")
}

func TestAppContextReadsTheLineTheProxyAppended(t *testing.T) {
	SetTrustedProxies([]string{"10.0.0.0/8"})
	defer SetTrustedProxies(nil)

	r := proxiedRequest()
	r.Header.Add("X-Vault-App", "evil-tenant")
	r.Header.Add("X-Vault-App", "real-tenant")
	var got string
	AppContext(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = email.AppFromContext(r.Context())
	})).ServeHTTP(httptest.NewRecorder(), r)
	if got != "real-tenant" {
		t.Errorf("mail branding = %q, want the proxy's real-tenant", got)
	}
}

func TestTLSFingerprintReadsTheLineTheProxyAppended(t *testing.T) {
	SetTrustedProxies([]string{"10.0.0.0/8"})
	SetTLSFingerprintHeader("X-TLS-Fingerprint")
	defer func() { SetTrustedProxies(nil); SetTLSFingerprintHeader("") }()

	r := proxiedRequest()
	r.Header.Add("X-TLS-Fingerprint", "t13d_VICTIM_JA4")
	r.Header.Add("X-TLS-Fingerprint", "t13d_ATTACKER_REAL_JA4")
	if got := TLSFingerprint(r); got != "t13d_ATTACKER_REAL_JA4" {
		t.Errorf("fingerprint = %q: a stolen token replayed with the victim's JA4 in a header passes the binding", got)
	}
}

// A raw JA3 contains commas of its own, so the fingerprint is one opaque value
// and must not be split the way a country list is.
func TestTLSFingerprintIsNotCommaSplit(t *testing.T) {
	SetTrustedProxies([]string{"10.0.0.0/8"})
	SetTLSFingerprintHeader("X-TLS-Fingerprint")
	defer func() { SetTrustedProxies(nil); SetTLSFingerprintHeader("") }()

	r := proxiedRequest()
	r.Header.Set("X-TLS-Fingerprint", "771,4865-4866,0-23,29-23,0")
	if got := TLSFingerprint(r); got != "771,4865-4866,0-23,29-23,0" {
		t.Errorf("fingerprint = %q, want the whole value", got)
	}
}

func TestGeoFenceReadsTheCountryTheProxyAppended(t *testing.T) {
	SetTrustedProxies([]string{"10.0.0.0/8"})
	defer SetTrustedProxies(nil)

	status := func(allow, block []string, lines ...string) int {
		SetIPAccessLists(nil, nil, allow, block, "X-Geo")
		defer SetIPAccessLists(nil, nil, nil, nil, "")
		r := proxiedRequest()
		for _, l := range lines {
			r.Header.Add("X-Geo", l)
		}
		rec := httptest.NewRecorder()
		IPAccess()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rec, r)
		return rec.Code
	}

	cases := []struct {
		name         string
		allow, block []string
		lines        []string
		want         int
	}{
		{"allowlist: client's line loses", []string{"US"}, nil, []string{"US", "CN"}, http.StatusForbidden},
		{"blocklist: client's line loses", nil, []string{"CN"}, []string{"US", "CN"}, http.StatusForbidden},
		{"allowlist: comma-joined, rightmost wins", []string{"US"}, nil, []string{"US, CN"}, http.StatusForbidden},
		{"blocklist: comma-joined, rightmost wins", nil, []string{"CN"}, []string{"ZZ, CN"}, http.StatusForbidden},
		{"an overwriting proxy's single line still admits", []string{"US"}, nil, []string{"US"}, http.StatusOK},
		{"an overwriting proxy's single line still refuses", nil, []string{"CN"}, []string{"CN"}, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := status(tc.allow, tc.block, tc.lines...); got != tc.want {
				t.Errorf("status = %d, want %d", got, tc.want)
			}
		})
	}
}
