package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serveFrom sends one request from ip (IPv6 or IPv4) through the bridge with
// a browser User-Agent. A POST carries a JSON login body.
func serveFrom(f *fixture, ip, method, path string) *httptest.ResponseRecorder {
	var req *http.Request
	if method == http.MethodPost {
		req = httptest.NewRequest(method, path, strings.NewReader(`{"email":"a@b.c","password":"x"}`))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.Host = "auth.example.test"
	if strings.Contains(ip, ":") {
		req.RemoteAddr = "[" + ip + "]:40000"
	} else {
		req.RemoteAddr = ip + ":40000"
	}
	req.Header.Set("User-Agent", benignUA)
	rec := httptest.NewRecorder()
	f.bridge.ServeHTTP(rec, req)
	return rec
}

// scanFromSaturatedPrefix runs a scanner from 2001:db8:eeee:ffff::5 (a decoy
// POST, ten failed logins, then forty API requests under the rate threshold),
// optionally after 256 sacrificial decoy POSTs from other /64s of the same /48.
func scanFromSaturatedPrefix(t *testing.T, saturate bool) (f *fixture, flagged bool, toReal, toHoneypot int) {
	t.Helper()
	f = newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}, nil, func(c *Config) { c.RateThreshold, c.LoginFailThreshold, c.FlagThreshold = 60, 5, 100 })
	if saturate {
		for i := range maxFlaggedPerPrefix {
			serveFrom(f, fmt.Sprintf("2001:db8:eeee:%x::1", i), http.MethodPost, "/wp-login.php")
		}
	}
	scanner := "2001:db8:eeee:ffff::5"
	serveFrom(f, scanner, http.MethodPost, "/wp-login.php")
	for range 10 {
		serveFrom(f, scanner, http.MethodPost, "/auth/login")
	}
	r0, h0 := len(f.real.reqs), len(f.honeypot.reqs)
	for i := range 40 {
		serveFrom(f, scanner, http.MethodGet, fmt.Sprintf("/user/profile?i=%d", i))
	}
	return f, f.bridge.flags.IsFlagged(scanner), len(f.real.reqs) - r0, len(f.honeypot.reqs) - h0
}

// R6 V2-1. v2 refused a new automatic flag once a /48 held 256, so 256
// sacrificial decoy POSTs bought every other /64 in the /48 a permanent
// opt-out: decoy POSTs and failed logins from a fresh /64 never flagged, and a
// browser-UA scanner under the rate threshold reached the real vault. A /48 at
// its quota now collapses into one flag for the whole /48.
func TestSaturatedPrefixStillFlagsItsOtherSixtyFours(t *testing.T) {
	_, fl, re, ho := scanFromSaturatedPrefix(t, false)
	if !fl || re != 0 || ho != 40 {
		t.Fatalf("control (fresh /48): flagged=%v real=%d honeypot=%d, want flagged, 0 real, 40 honeypot", fl, re, ho)
	}

	f, fl, re, ho := scanFromSaturatedPrefix(t, true)
	t.Logf("after %d sacrificial flags: scanner flagged=%v, next 40 requests: real=%d honeypot=%d", maxFlaggedPerPrefix, fl, re, ho)
	if !fl || re != 0 || ho != 40 {
		t.Fatalf("a /64 in a saturated /48 escaped flagging: flagged=%v real=%d honeypot=%d", fl, re, ho)
	}

	fs := f.bridge.flags
	// Bounded: the /48 costs its quota plus one entry, never more.
	if n := len(fs.flags); n != maxFlaggedPerPrefix+1 {
		t.Errorf("table holds %d entries, want %d (the quota plus the /48)", n, maxFlaggedPerPrefix+1)
	}
	if _, ok := fs.flags["2001:db8:eeee::/48"]; !ok {
		t.Error("no /48 entry was stored for the saturated prefix")
	}
	// No live flag was evicted to make room.
	for i := range maxFlaggedPerPrefix {
		if _, ok := fs.flags[sourceKey(fmt.Sprintf("2001:db8:eeee:%x::1", i))]; !ok {
			t.Fatalf("sacrificial /64 #%d lost its own entry", i)
		}
	}
	// Every /64 of the /48 is now in the honeypot, and nothing outside it.
	if !fs.IsFlagged("2001:db8:eeee:1234:5678::9") {
		t.Error("a fresh /64 in the collapsed /48 is not routed to the honeypot")
	}
	if fs.IsFlagged("2001:db8:eeef::1") {
		t.Error("the /48 flag reached a neighboring /48")
	}
	if fs.Refused() != 0 {
		t.Errorf("refused = %d, want 0: a saturated /48 is collapsed, not refused", fs.Refused())
	}
}

// The /48 flag goes to Redis, comes back on restart, and an operator can
// remove it, by naming the /48 or any address in it.
func TestCollapsedPrefixFlagPersistsAndCanBeRemoved(t *testing.T) {
	redis := newFakeRedis(t)
	fs := NewFlagStore(time.Hour, redis.addr())
	for i := range maxFlaggedPerPrefix + 1 {
		fs.Flag(fmt.Sprintf("2001:db8:aa:%x::1", i), "decoy:/wp-login.php", 100)
	}
	fs.Close()
	if _, ok := redis.snapshot()["bridge:flag:2001:db8:aa::/48"]; !ok {
		t.Fatal("the /48 flag was not written to Redis")
	}

	fs2 := NewFlagStore(time.Hour, redis.addr())
	defer fs2.Close()
	if !fs2.IsFlagged("2001:db8:aa:ffff::1") {
		t.Fatal("the /48 flag was not read back from Redis")
	}
	// Unflagging one address in it removes its /64 and the /48 flag.
	if !fs2.Unflag("2001:db8:aa:ffff::1") {
		t.Fatal("unflag of an address covered only by the /48 flag reported nothing removed")
	}
	if fs2.IsFlagged("2001:db8:aa:ffff::1") {
		t.Error("the address is still flagged after the operator unflagged it")
	}
	if _, ok := redis.snapshot()["bridge:flag:2001:db8:aa::/48"]; ok {
		t.Error("the /48 flag is still in Redis after the unflag")
	}

	// The next flag earned from the still-saturated /48 collapses it again,
	// and the /48 itself can be named to the admin API.
	fs2.Flag("2001:db8:aa:fffe::1", "decoy:/wp-login.php", 100)
	if !fs2.IsFlagged("2001:db8:aa:ffff::1") {
		t.Fatal("the saturated /48 was not collapsed again")
	}
	ah := NewAdminHandler(fs2, "tok")
	req := httptest.NewRequest(http.MethodDelete, "/bridge/flag", strings.NewReader(`{"ip":"2001:db8:aa:0::/48"}`))
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	ah.ServeFlag(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin unflag of the /48: %d %s", rec.Code, rec.Body.String())
	}
	if fs2.IsFlagged("2001:db8:aa:ffff::1") {
		t.Error("the /48 is still flagged after the operator removed it")
	}
}

// A flag stored as the source's whole /48 is logged as such and webhooked as
// auto_flag_prefix naming the network.
func TestAPrefixFlagIsReportedWithItsNetwork(t *testing.T) {
	payloads := make(chan map[string]interface{}, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var doc map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&doc); err == nil {
			payloads <- doc
		}
	}))
	defer hook.Close()
	f := newFixture(t, nil, nil, func(c *Config) { c.WebhookURL = hook.URL })

	out := captureBridgeLog(t, func() {
		f.bridge.reportFlag(FlagStoredPrefix, "2001:db8:aa::/48", "2001:db8:aa:1::5", "score=40", map[string]interface{}{"score": 40})
	})

	if !strings.Contains(out, "by flagging its whole network") {
		t.Errorf("the prefix flag is not logged as one: %q", out)
	}
	select {
	case doc := <-payloads:
		if doc["event"] != "auto_flag_prefix" || doc["network"] != "2001:db8:aa::/48" {
			t.Fatalf("webhook = %v, want auto_flag_prefix naming the network", doc)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no webhook for the prefix flag")
	}
}

// A Redis that refuses the bridge stops NewBridge: flags that would be neither
// persisted nor shared are not a configuration to start on.
func TestNewBridgeStopsOnARedisThatRefusesIt(t *testing.T) {
	redis := newFakeRedis(t)
	redis.script(func([]string) redisReply { return redisReply{raw: "-NOAUTH Authentication required.\r\n"} })

	b, err := NewBridge(&Config{
		RealUpstream:     "http://127.0.0.1:1",
		HoneypotUpstream: "http://127.0.0.1:2",
		FlagTTL:          time.Hour,
		RedisAddr:        redis.addr(),
	})

	if err == nil || b != nil || !strings.Contains(err.Error(), "refused the bridge") {
		t.Fatalf("NewBridge = %v, %v; want the refusal", b, err)
	}
}

// Only a GET or HEAD can be a passive foreign fetch; a POST naming another
// site is not one.
func TestAForeignPostIsNotAPassiveFetch(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/wp-login.php", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if passiveForeignFetch(r) {
		t.Fatal("a cross-site POST was treated as a passive fetch")
	}
	r.Method = http.MethodGet
	if !passiveForeignFetch(r) {
		t.Fatal("setup: the same request as a GET should be a passive foreign fetch")
	}
}

// R6 V2-2. A refused flag was logged as "auto-flagged" / "flagged=true" and
// webhooked as auto_flag / decoy_hit while the source went on reaching the real
// vault, and the refusal line named "invalid_ip".
func TestARefusedFlagIsReportedAsRefused(t *testing.T) {
	payloads := make(chan map[string]interface{}, 16)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var doc map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&doc); err == nil {
			payloads <- doc
		}
	}))
	defer hook.Close()

	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}, nil, func(c *Config) {
		c.RateThreshold, c.LoginFailThreshold, c.FlagThreshold = 60, 5, 100
		c.WebhookURL = hook.URL
	})
	fs := f.bridge.flags
	fs.limit = 3
	for _, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		fs.Flag(ip, "x", 100)
	}

	scanner := "2001:db8:eeee:ffff::5"
	out := captureBridgeLog(t, func() {
		serveFrom(f, scanner, http.MethodPost, "/wp-login.php")
		for range 10 {
			serveFrom(f, scanner, http.MethodPost, "/auth/login")
		}
	})
	if fs.IsFlagged(scanner) {
		t.Fatal("setup: the table should have refused the flag")
	}
	for _, lie := range []string{"flagged=true", "auto-flagged"} {
		if strings.Contains(out, lie) {
			t.Errorf("log says %q for a flag the table refused:\n%s", lie, out)
		}
	}
	if strings.Contains(out, "invalid_ip") {
		t.Errorf("the refusal log names invalid_ip instead of the network:\n%s", out)
	}
	if !strings.Contains(out, "flag refused for 2001:db8:eeee:ffff::") || !strings.Contains(out, "flag_refused=true") {
		t.Errorf("the refusal is not logged with the masked network:\n%s", out)
	}

	deadline := time.After(5 * time.Second)
	var events []string
	for len(events) < 2 {
		select {
		case doc := <-payloads:
			ev, _ := doc["event"].(string)
			if ev == "auto_flag" {
				t.Errorf("webhook sent auto_flag for a refused flag: %v", doc)
			}
			if ev == "decoy_hit" && doc["flagged"] != false {
				t.Errorf("decoy_hit webhook did not say the flag was refused: %v", doc)
			}
			events = append(events, ev)
		case <-deadline:
			t.Fatalf("webhook events received: %v", events)
		}
	}
	if !strings.Contains(strings.Join(events, ","), "flag_refused") {
		t.Errorf("no flag_refused event, got %v", events)
	}
}

// R6 V2-2 (lock cost). Every refused flag swept the whole table under the
// write lock. A refusal now drops lapsed flags from the front of the write
// order and stops at the first live one.
func TestARefusedFlagDoesNotSweepTheTable(t *testing.T) {
	fs, _ := newFlagStore(time.Hour, "", "")
	for i := range maxFlaggedIPs {
		fs.Flag(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "x", 100)
	}
	const n = 2000
	start := time.Now()
	for i := range n {
		if fs.Flag(fmt.Sprintf("172.16.%d.%d", i>>8&255, i&255), "x", 100) {
			t.Fatal("setup: the full table admitted a flag")
		}
	}
	perRefusal := time.Since(start) / n

	start = time.Now()
	for range 20 {
		fs.mu.Lock()
		fs.dropExpired(time.Now())
		fs.mu.Unlock()
	}
	perSweep := time.Since(start) / 20
	t.Logf("table=%d: refusal %v, full sweep %v", len(fs.flags), perRefusal, perSweep)
	if perRefusal*10 > perSweep {
		t.Errorf("a refused flag costs %v, a full sweep %v: the refusal path still sweeps the table", perRefusal, perSweep)
	}

	// Lapsed flags still make room for a refused source.
	for _, e := range fs.flags {
		e.ExpiresAt = time.Now().Add(-time.Second)
	}
	if !fs.Flag("192.0.2.200", "x", 100) {
		t.Fatal("a table of lapsed flags refused a new one")
	}
}

func TestObfuscatedIPNamesAFlagKeysNetwork(t *testing.T) {
	for in, want := range map[string]string{
		"2001:db8:eeee:ffff::/64":   "2001:db8:eeee:ffff::",
		"2001:db8:eeee::/48":        "2001:db8:eeee::/48",
		"203.0.113.9":               "203.0.113.0",
		"203.0.113.9/32":            "203.0.113.0",
		"::ffff:203.0.113.9/128":    "203.0.113.0",
		"2001:db8:eeee:ffff::5/128": "2001:db8:eeee:ffff::",
		"not-an-address":            "invalid_ip",
	} {
		if got := obfuscatedIP(in); got != want {
			t.Errorf("obfuscatedIP(%q) = %q, want %q", in, got, want)
		}
	}
}

// R6 V2-6. A flag an older bridge stored under a full IPv6 address now flags
// its /64; the operator's unflag cleared memory but left the old key, so the
// next restart flagged the /64 again.
func TestUnflagRemovesAFlagStoredUnderAFullIPv6Address(t *testing.T) {
	redis := newFakeRedis(t)
	now := time.Now().Format(time.RFC3339)
	redis.preload("bridge:flag:2001:db8:7:7::abcd", "decoy:/wp-admin|100|"+now)

	fs := NewFlagStore(time.Hour, redis.addr())
	if !fs.IsFlagged("2001:db8:7:7::1") {
		t.Fatal("setup: the older flag did not flag its /64")
	}
	keys := redis.snapshot()
	if _, ok := keys["bridge:flag:2001:db8:7:7::abcd"]; ok {
		t.Error("the older key was left in Redis after load")
	}
	if _, ok := keys["bridge:flag:2001:db8:7:7::/64"]; !ok {
		t.Error("the older flag was not moved to its /64 key")
	}

	// An older replica still running writes another one after the load.
	redis.preload("bridge:flag:2001:db8:7:7::beef", "decoy:/wp-admin|100|"+now)
	if !fs.Unflag("2001:db8:7:7::abcd") {
		t.Fatal("unflag reported nothing removed")
	}
	fs.Close()
	for k := range redis.snapshot() {
		t.Errorf("Redis still holds %s after the unflag", k)
	}

	fs2 := NewFlagStore(time.Hour, redis.addr())
	defer fs2.Close()
	if fs2.IsFlagged("2001:db8:7:7::abcd") {
		t.Error("after restart the unflagged /64 is flagged again")
	}
}
