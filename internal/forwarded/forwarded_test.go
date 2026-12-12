package forwarded

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func resolver(t *testing.T, realIP string, trusted ...string) Resolver {
	t.Helper()
	rs := Resolver{RealIPHeader: realIP}
	for _, e := range trusted {
		n, err := ParseTrusted(e)
		if err != nil {
			t.Fatalf("ParseTrusted(%q): %v", e, err)
		}
		rs.Trusted = append(rs.Trusted, n)
	}
	return rs
}

func request(remote string, headers ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = remote
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	return r
}

// R4-PROXY: the bridge and the vault each had a walk, and behind a trusted
// proxy that appends "ip:port" the bridge answered with the proxy (one
// identity for every client) while the vault answered with the client. On an
// entry that is not an address the bridge stopped and the vault read on into
// the client-written part. There is one walk now and these are its answers.
func TestWalkAnswersForTheEntriesTheTwoCopiesDisagreedOn(t *testing.T) {
	rs := resolver(t, "", "10.0.0.0/8")
	for _, tc := range []struct{ name, xff, want string }{
		{"ip:port from the trusted proxy is the client", "198.51.100.9, 203.0.113.7:51234", "203.0.113.7"},
		{"bracketed v6 with port", "[2001:db8::7]:443", "2001:db8::7"},
		{"junk from the trusted proxy ends the walk at the peer", "198.51.100.9, unknown", "10.0.0.1"},
		{"junk between hops does not resurrect the client's entry", "198.51.100.9, _hidden, 10.0.0.3", "10.0.0.1"},
		{"rightmost untrusted", "198.51.100.9, 203.0.113.7, 10.0.0.3", "203.0.113.7"},
		{"all trusted resolves to the leftmost", "10.0.0.7, 10.0.0.8", "10.0.0.7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rs.ClientIP(request("10.0.0.1:443", "X-Forwarded-For", tc.xff)); got != tc.want {
				t.Fatalf("ClientIP(%q) = %q, want %q", tc.xff, got, tc.want)
			}
		})
	}
}

func TestNoHeaderIsReadFromAnUntrustedPeerOrWithNoTrustedList(t *testing.T) {
	hdr := []string{"X-Forwarded-For", "203.0.113.7", "X-Real-IP", "203.0.113.8"}
	if got := resolver(t, "X-Real-IP").ClientIP(request("192.0.2.1:9", hdr...)); got != "192.0.2.1" {
		t.Errorf("empty trusted list: got %q, want the peer", got)
	}
	if got := resolver(t, "X-Real-IP", "10.0.0.0/8").ClientIP(request("192.0.2.1:9", hdr...)); got != "192.0.2.1" {
		t.Errorf("untrusted peer: got %q, want the peer", got)
	}
}

func TestRealIPHeaderGetsTheSameWalk(t *testing.T) {
	rs := resolver(t, "X-Client-IP", "10.0.0.0/8")
	for _, tc := range []struct{ value, want string }{
		{"203.0.113.9", "203.0.113.9"},
		{"1.2.3.4, 203.0.113.9", "203.0.113.9"},
		{"203.0.113.9, 10.0.0.7", "203.0.113.9"},
		{"203.0.113.9, bogus", "10.0.0.1"},
		{"not-an-ip", "10.0.0.1"},
	} {
		if got := rs.ClientIP(request("10.0.0.1:443", "X-Client-IP", tc.value)); got != tc.want {
			t.Errorf("X-Client-IP %q: got %q, want %q", tc.value, got, tc.want)
		}
	}
}

func TestWalkIsCapped(t *testing.T) {
	rs := resolver(t, "", "10.0.0.0/8")
	parts := make([]string, MaxHops*4)
	for i := range parts {
		parts[i] = "10.0.0.2"
	}
	parts[0] = "203.0.113.50"
	if got := rs.ClientIP(request("10.0.0.1:443", "X-Forwarded-For", strings.Join(parts, ","))); got != "10.0.0.1" {
		t.Fatalf("a padded all-trusted header chose %q; past the cap the answer is the peer", got)
	}
}

func TestCarried(t *testing.T) {
	if h := Carried(request("192.0.2.1:9")); h != "" {
		t.Errorf("no header: got %q", h)
	}
	if h := Carried(request("192.0.2.1:9", "Forwarded", "for=1.2.3.4")); h != "Forwarded" {
		t.Errorf("Forwarded: got %q", h)
	}
}

func TestParseTrustedAcceptsBareAddresses(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.1": "10.0.0.1/32", "::1": "::1/128", "10.0.0.0/8": "10.0.0.0/8"} {
		n, err := ParseTrusted(in)
		if err != nil || n.String() != want {
			t.Errorf("ParseTrusted(%q) = %v, %v; want %s", in, n, err, want)
		}
	}
	if _, err := ParseTrusted("nope"); err == nil {
		t.Error("ParseTrusted accepted junk")
	}
}

// Last answers the rightmost element that is not empty, and nothing for a
// value that holds no element at all.
func TestLastSkipsEmptyElements(t *testing.T) {
	for in, want := range map[string]string{
		"198.51.100.1, 203.0.113.7, ":   "203.0.113.7",
		"198.51.100.1,203.0.113.7,  , ": "203.0.113.7",
		" , ,":                          "",
		"":                              "",
	} {
		if got := Last(in); got != want {
			t.Errorf("Last(%q) = %q, want %q", in, got, want)
		}
	}
}
