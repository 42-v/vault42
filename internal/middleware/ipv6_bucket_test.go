package middleware

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/42-v/vault42/internal/cache"
)

func requestFrom(remote string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	r.RemoteAddr = remote
	return r
}

// One /64 is what a single subscriber is handed, so it is 2^64 buckets to anyone
// keying on the full address: the login limiter never fired at all for a client
// that changed its interface identifier between requests.
func TestOneIPv6Subnet64IsOneRateLimitBucket(t *testing.T) {
	SetTrustedProxies(nil)
	mc := cache.NewMemoryCache()
	defer mc.Close()
	h := RateLimit(mc, RateLimitConfig{
		Name: "login", Limit: 5, Window: 15 * time.Minute, KeyFunc: LoginRateLimitKey, FailClosed: true,
	}, true)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))

	limited := 0
	for i := range 6 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, requestFrom(fmt.Sprintf("[2001:db8:1:3::%x]:4000", i+1)))
		if rec.Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited != 1 {
		t.Errorf("six logins from six addresses in one /64 were limited %d times, want the sixth limited", limited)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, requestFrom("[2001:db8:1:4::1]:4000"))
	if rec.Code == http.StatusTooManyRequests {
		t.Error("a different /64 shared the bucket, so one subscriber can lock out a neighbor")
	}
}

func TestRateLimitKeysMaskIPv6AndLeaveIPv4Alone(t *testing.T) {
	SetTrustedProxies(nil)
	keys := map[string]func(*http.Request) string{
		"login":   LoginRateLimitKey,
		"ip":      IPRateLimitKey,
		"general": GeneralRateLimitKey,
	}
	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			if a, b := key(requestFrom("[2001:db8:1:3::a]:1")), key(requestFrom("[2001:db8:1:3::b]:1")); a != b {
				t.Errorf("two addresses in one /64 got %q and %q", a, b)
			}
			if a, b := key(requestFrom("[2001:db8:1:3::a]:1")), key(requestFrom("[2001:db8:1:4::a]:1")); a == b {
				t.Errorf("two different /64s share %q", a)
			}
		})
	}
	// Byte for byte, because a change here would zero every live IPv4 counter at
	// the deploy and hand every attacker in flight a fresh allowance.
	if got := IPRateLimitKey(requestFrom("203.0.113.7:1")); got != "ip:203.0.113.7" {
		t.Errorf("IPv4 key = %q, want ip:203.0.113.7", got)
	}
	if got := LoginRateLimitKey(requestFrom("203.0.113.7:1")); got != "login:203.0.113.7" {
		t.Errorf("IPv4 key = %q, want login:203.0.113.7", got)
	}
}

func TestLimiterKeysMaskAnAddressAProxyReported(t *testing.T) {
	SetTrustedProxies([]string{"10.0.0.0/8"})
	defer SetTrustedProxies(nil)
	r := requestFrom("10.0.0.1:1234")
	r.Header.Set("X-Forwarded-For", "2001:db8:1:3::c")
	if got := IPRateLimitKey(r); got != "ip:2001:db8:1:3::" {
		t.Errorf("key = %q, want ip:2001:db8:1:3::", got)
	}
}
