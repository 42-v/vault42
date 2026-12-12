package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// R3-SPEC F1 / R3-TOPO near-miss 1. With no trusted proxy the peer is the
// client, and behind an ingress the peer is the ingress: one rate-limit bucket
// and one lockout counter for the whole deployment. The header is still not
// read (that would be a spoof), but a request that carries one is now counted
// and reported instead of passing in silence.
func TestAForwardingHeaderWithNoTrustedProxyIsReportedAndStillIgnored(t *testing.T) {
	SetTrustedProxies(nil)
	unreadForwarding.lastLog.Store(0)
	before := UnreadForwardingHeaders()

	h := ClientIPContext(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serve := func(header string) {
		req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		req.RemoteAddr = "10.99.0.5:41000"
		if header != "" {
			req.Header.Set(header, "198.51.100.66")
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		if got := ClientIP(req); got != "10.99.0.5" {
			t.Fatalf("ClientIP = %q; a header from an untrusted peer must never choose the address", got)
		}
	}

	out := captureLog(t, func() {
		serve("X-Forwarded-For")
		serve("X-Real-IP")
		serve("Forwarded")
		serve("")
	})

	if got := UnreadForwardingHeaders() - before; got != 3 {
		t.Errorf("counted %d requests with an unread forwarding header, want 3", got)
	}
	if n := strings.Count(out, "SECURITY WARNING"); n != 1 {
		t.Errorf("logged %d warnings for three requests in one interval, want exactly 1:\n%s", n, out)
	}
	for _, want := range []string{"X-Forwarded-For", "TRUSTED_PROXIES", "10.99.0.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("warning does not mention %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "198.51.100.66") || strings.Contains(out, "10.99.0.5") {
		t.Errorf("warning carries a whole address:\n%s", out)
	}
}

// One interval, one report, however many requests land in it at once. The caller
// chooses how many requests there are, so a burst that each found the interval
// run out and each wrote a line would be a log the caller can fill; and the
// count the line carries is taken once, by the one request that claimed it.
//
// Two requests have to read the time of the last report within nanoseconds of
// each other to both claim an interval, so one burst rarely shows a throttle
// that lets them. The burst is repeated, each on an interval that has run out,
// until a throttle without that property fails here far more often than not.
func TestConcurrentRequestsInOneIntervalAreReportedOnce(t *testing.T) {
	SetTrustedProxies(nil)
	before := UnreadForwardingHeaders()

	const bursts, requests = 400, 32
	h := ClientIPContext(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	out := captureLog(t, func() {
		for range bursts {
			unreadForwarding.lastLog.Store(0)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for range requests {
				req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
				req.RemoteAddr = "10.99.0.5:41000"
				req.Header.Set("X-Forwarded-For", "198.51.100.66")
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					h.ServeHTTP(httptest.NewRecorder(), req)
				}()
			}
			close(start)
			wg.Wait()
		}
	})

	if got := UnreadForwardingHeaders() - before; got != bursts*requests {
		t.Errorf("counted %d requests with an unread forwarding header, want %d", got, bursts*requests)
	}
	if n := strings.Count(out, "SECURITY WARNING"); n != bursts {
		t.Errorf("logged %d warnings for %d bursts of %d concurrent requests, want exactly one per burst",
			n, bursts, requests)
	}
	if strings.Contains(out, "WARNING: -") || strings.Contains(out, "WARNING: 0 ") {
		t.Errorf("a warning reports a count of requests that is not positive")
	}
}

func TestATrustedProxyListReportsNothing(t *testing.T) {
	t.Cleanup(func() { SetTrustedProxies(nil) })
	SetTrustedProxies([]string{"10.0.0.0/8"})
	unreadForwarding.lastLog.Store(0)
	before := UnreadForwardingHeaders()

	h := ClientIPContext(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.99.0.5:41000"
	req.Header.Set("X-Forwarded-For", "198.51.100.66")
	out := captureLog(t, func() { h.ServeHTTP(httptest.NewRecorder(), req) })

	if UnreadForwardingHeaders() != before || strings.Contains(out, "SECURITY WARNING") {
		t.Errorf("a configured proxy list still reported an unread header:\n%s", out)
	}
}
