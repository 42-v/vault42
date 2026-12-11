package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// detecting is a bridge with the shipped thresholds, addressed in-process so
// each request can carry its own client address.
func detecting(t *testing.T, mutate func(*Config)) *fixture {
	t.Helper()
	return newFixture(t, nil, nil, func(c *Config) {
		c.RateThreshold, c.LoginFailThreshold, c.FlagThreshold = 60, 5, 100
		if mutate != nil {
			mutate(c)
		}
	})
}

func (f *fixture) serve(method, path, ip string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Host = "auth.example.test"
	req.RemoteAddr = ip + ":40000"
	req.Header.Set("User-Agent", benignUA)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	f.bridge.ServeHTTP(rec, req)
	return rec
}

// R2-BRG-1. Real Chrome sent thirteen request shapes to a decoy path that the
// old no-cors-subresource test did not recognize, and each flagged whoever
// rendered the attacker's page for BRIDGE_FLAG_TTL. None of the passive ones
// (a GET the visitor's browser sends because a page told it to) may flag, nor
// leave anything behind for the visitor's own next request to inherit.
func TestRequestsAnotherSiteCausedNeverFlagTheVisitor(t *testing.T) {
	shapes := []struct {
		name    string
		headers []string
	}{
		{"img no-cors", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image"}},
		{"img crossorigin (cors image)", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "image", "Origin", "https://evil.example"}},
		{"hidden iframe", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe"}},
		{"link rel=prefetch", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "empty"}},
		{"web font", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "font"}},
		{"module script", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "script", "Origin", "https://evil.example"}},
		{"top-level navigation", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document", "Sec-Fetch-User", "?1"}},
		{"sibling subdomain", []string{"Sec-Fetch-Site", "same-site"}},
		{"no fetch metadata, foreign Referer", []string{"Referer", "https://evil.example/page"}},
		{"sandboxed frame, null Origin", []string{"Origin", "null"}},
	}
	f := detecting(t, nil)
	for i, s := range shapes {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		t.Run(s.name, func(t *testing.T) {
			// A page full of them: every decoy path, under the rate rule.
			for _, p := range []string{"/wp-admin/logo.png", "/wp-login.php", "/phpmyadmin/", "/.env", "/admin.php"} {
				for range 5 {
					f.serve("GET", p, ip, s.headers...)
				}
			}
			if f.bridge.flags.IsFlagged(ip) {
				t.Fatal("the visitor was flagged by requests another site made their browser send")
			}
			if got := f.bridge.scores.Get(ip); got != 0 {
				t.Fatalf("those requests left a score of %d behind for the visitor's own next request to inherit", got)
			}
		})
	}

	// The same form posted from this origin is somebody typing credentials
	// into a WordPress login, and still flags at once.
	f.serve("POST", "/wp-login.php", "198.51.100.1", "Sec-Fetch-Site", "same-origin", "Origin", "https://auth.example.test")
	if !f.bridge.flags.IsFlagged("198.51.100.1") {
		t.Fatal("a same-origin decoy form submission did not flag; the exemption must not disable detection")
	}
}

// R5-PLAT-1. The exemption above is headers, and a scanner can send them. The
// first fix for R2-BRG-1 consulted them before every rule, so one header opted
// a scanner out of every automatic flag. Each attack signal below must flag
// exactly as it does without the header.
func TestOriginHeadersDoNotOptAScannerOutOfFlagging(t *testing.T) {
	forged := [][]string{
		nil, // control: what the same traffic does without a header
		{"Sec-Fetch-Site", "cross-site"},
		{"Sec-Fetch-Site", "same-site"},
		{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image"},
		{"Referer", "https://x.invalid/"},
		{"Origin", "https://evil.example"},
		{"Origin", "null"},
	}
	loginFails := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/auth/login" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
	signals := []struct {
		name string
		send func(f *fixture, ip string, h []string)
	}{
		{"automation User-Agent", func(f *fixture, ip string, h []string) {
			for range 4 {
				f.serve("GET", "/auth/session", ip, append([]string{"User-Agent", "sqlmap/1.8"}, h...)...)
			}
		}},
		{"rate", func(f *fixture, ip string, h []string) {
			for range 200 {
				f.serve("GET", "/auth/session", ip, h...)
			}
		}},
		{"decoy POST", func(f *fixture, ip string, h []string) { f.serve("POST", "/wp-login.php", ip, h...) }},
		{"decoy PUT", func(f *fixture, ip string, h []string) { f.serve("PUT", "/wp-admin/x", ip, h...) }},
		{"decoy GET with credentials", func(f *fixture, ip string, h []string) {
			f.serve("GET", "/wp-admin/", ip, append([]string{"Authorization", "Basic YWRtaW46YWRtaW4="}, h...)...)
			f.serve("GET", "/phpmyadmin/", ip, append([]string{"Authorization", "Basic YWRtaW46YWRtaW4="}, h...)...)
			f.serve("GET", "/auth/session", ip, append([]string{"User-Agent", "sqlmap/1.8"}, h...)...)
			f.serve("GET", "/auth/session", ip, append([]string{"User-Agent", "sqlmap/1.8"}, h...)...)
		}},
		{"decoy GETs by a scanner UA", func(f *fixture, ip string, h []string) {
			for range 4 {
				f.serve("GET", "/wp-admin/", ip, append([]string{"User-Agent", "sqlmap/1.8"}, h...)...)
			}
		}},
		{"failed logins", func(f *fixture, ip string, h []string) {
			for range 20 {
				f.serve("POST", "/auth/login", ip, h...)
			}
		}},
	}
	for _, sig := range signals {
		t.Run(sig.name, func(t *testing.T) {
			var want bool
			for i, h := range forged {
				f := newFixture(t, loginFails, nil, func(c *Config) {
					c.RateThreshold, c.LoginFailThreshold, c.FlagThreshold = 60, 5, 100
				})
				ip := fmt.Sprintf("198.51.100.%d", 10+i)
				sig.send(f, ip, h)
				got := f.bridge.flags.IsFlagged(ip)
				if h == nil {
					want = got
					if !want {
						t.Fatal("control: the signal does not flag even without a header")
					}
					continue
				}
				if got != want {
					t.Errorf("with %v the source was flagged=%v, without it %v", h, got, want)
				}
			}
		})
	}
}

// R2-BRG-1, second half: an unauthenticated GET of a decoy path is what a
// link previewer, a mail scanner and an old browser rendering an <img> all
// send. However many there are, they do not flag on their own. They do count:
// the next thing that scores tips the address over.
func TestDecoyGETsAloneNeverFlag(t *testing.T) {
	f := detecting(t, nil)
	for range 20 { // forty requests, under the rate threshold
		f.serve("GET", "/wp-admin/", "203.0.113.50")
		f.serve("HEAD", "/phpmyadmin/", "203.0.113.50")
	}
	if f.bridge.flags.IsFlagged("203.0.113.50") {
		t.Fatal("GETs to decoy paths flagged the address on their own")
	}
	if got := f.bridge.scores.Get("203.0.113.50"); got != 50 {
		t.Fatalf("score after decoy GETs = %d, want half the threshold, once", got)
	}

	// A scanner that says what it is: decoy 50 + 30 + 30.
	f.serve("GET", "/wp-admin/", "203.0.113.51", "User-Agent", "sqlmap/1.8")
	if f.bridge.flags.IsFlagged("203.0.113.51") {
		t.Fatal("one decoy GET flagged")
	}
	f.serve("GET", "/pma/", "203.0.113.51", "User-Agent", "sqlmap/1.8")
	if !f.bridge.flags.IsFlagged("203.0.113.51") {
		t.Fatal("a scanner walking decoy paths was never flagged")
	}
}

// R2-BRG-2. A relying party's backend and a service client send their HTTP
// library's default User-Agent. Four requests used to flag them for a day.
func TestLibraryUserAgentsDoNotFlagThemselves(t *testing.T) {
	f := detecting(t, nil)
	for i, ua := range []string{"Go-http-client/2.0", "python-requests/2.32.3", "Python-urllib/3.12", "Java/21.0.2", "curl/8.5.0"} {
		ip := fmt.Sprintf("203.0.113.%d", 60+i)
		for range 20 {
			f.serve("GET", "/.well-known/jwks.json", ip, "User-Agent", ua)
			f.serve("POST", "/client/token", ip, "User-Agent", ua)
		}
		if f.bridge.flags.IsFlagged(ip) || f.bridge.scores.Get(ip) != 0 {
			t.Errorf("%s was scored (%d) or flagged for being an HTTP library", ua, f.bridge.scores.Get(ip))
		}
	}
	if f.honeypot.count() != 0 {
		t.Errorf("the honeypot served %d library requests", f.honeypot.count())
	}
}

// R2-BRG-2 + R4-PROXY-1. A flagged caller used to be handed the honeypot's
// JWKS under the production issuer, marked "public, max-age=300": the flagged
// relying party then rejected every real token and accepted honeypot-signed
// ones, and a shared cache in front spread that to everyone.
func TestKeyDocumentsAlwaysComeFromTheRealVaultAndAreNotPubliclyCacheable(t *testing.T) {
	keys := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=300")
			fmt.Fprintf(w, `{"keys":[{"kid":%q}]}`, name)
		}
	}
	f := newFixture(t, keys("real"), keys("honeypot"), nil)
	f.bridge.flags.Flag("203.0.113.70", "manual flag", 100)

	for _, path := range []string{"/.well-known/jwks.json", "/.well-known/openid-configuration", "/.WELL-KNOWN/jwks.json"} {
		rec := f.serve("GET", path, "203.0.113.70")
		if !strings.Contains(rec.Body.String(), `"kid":"real"`) {
			t.Errorf("%s for a flagged caller was served %q, want the real vault's document", path, rec.Body.String())
		}
		if cc := rec.Header().Get("Cache-Control"); strings.Contains(cc, "public") || !strings.Contains(cc, "private") || !strings.Contains(cc, "max-age=300") {
			t.Errorf("%s Cache-Control = %q, want private with the lifetime kept", path, cc)
		}
	}

	// Everything else still goes to the honeypot, and never cacheably.
	rec := f.serve("GET", "/auth/session", "203.0.113.70")
	if !strings.Contains(rec.Body.String(), `"kid":"honeypot"`) {
		t.Errorf("a flagged caller's ordinary request was served %q, want the honeypot", rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("honeypot response Cache-Control = %q, want no-store", cc)
	}
}

// R2-BRG-2: DELETE /bridge/flag left the score at or above the threshold, so
// the next scoring request flagged the address again.
func TestUnflagClearsTheScore(t *testing.T) {
	f := detecting(t, func(c *Config) { c.AdminToken = "s3cret" })
	for range 4 {
		f.serve("GET", "/probe", "203.0.113.80", "User-Agent", "nikto/2.5")
	}
	if !f.bridge.flags.IsFlagged("203.0.113.80") {
		t.Fatal("setup: scanner was not flagged")
	}

	req := httptest.NewRequest(http.MethodDelete, "/bridge/flag", strings.NewReader(`{"ip":"203.0.113.80"}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	rec := httptest.NewRecorder()
	f.bridge.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unflag = %d", rec.Code)
	}
	if got := f.bridge.scores.Get("203.0.113.80"); got != 0 {
		t.Fatalf("score after unflag = %d, want 0", got)
	}
	f.serve("GET", "/probe", "203.0.113.80", "User-Agent", "nikto/2.5")
	if f.bridge.flags.IsFlagged("203.0.113.80") {
		t.Fatal("one request after an operator unflag re-flagged the address")
	}
}

// R2-BRG-4. The flag table had no bound: ninety thousand decoy hits from
// distinct addresses ran the bridge out of its 64Mi. R5-PLAT-2: the first bound
// evicted the oldest flag, so a flood of throwaway flags erased every earlier
// one. At the cap a new flag is refused and nothing is evicted.
func TestFlagTableIsBoundedAndNeverEvictsALiveFlag(t *testing.T) {
	redis := newFakeRedis(t)
	fs := NewFlagStore(time.Hour, redis.addr())
	defer fs.Close()
	fs.limit = 100

	for i := range 1000 {
		fs.Flag(fmt.Sprintf("10.0.%d.%d", i>>8, i&255), "decoy:/wp-admin/x", 100)
	}
	if n := len(fs.flags); n != 100 {
		t.Fatalf("flag table holds %d entries, want the limit of 100", n)
	}
	if !fs.IsFlagged("10.0.0.0") || fs.IsFlagged(fmt.Sprintf("10.0.%d.%d", 999>>8, 999&255)) {
		t.Fatal("at the cap a live flag was evicted for a new one")
	}
	if n := len(redis.snapshot()); n != 100 {
		t.Fatalf("Redis holds %d flags; a refused flag must not be stored there either", n)
	}
	if fs.Refused() != 900 {
		t.Fatalf("refused = %d, want 900", fs.Refused())
	}

	// A re-flag of a held source is not a new entry and is never refused.
	if !fs.Flag("10.0.0.5", "auto:rate_exceeded", 150) {
		t.Fatal("re-flagging a source already in the table was refused")
	}
	// An operator's flag is admitted at the cap.
	fs.FlagManual("192.0.2.1", "manual flag")
	if !fs.IsFlagged("192.0.2.1") {
		t.Fatal("the cap refused an operator's flag")
	}

	// Expired flags make room.
	for _, e := range fs.flags {
		e.ExpiresAt = time.Now().Add(-time.Second)
	}
	if !fs.Flag("198.51.100.200", "decoy:/x", 100) {
		t.Fatal("a table full of expired flags refused a new one")
	}
}

// R5-PLAT-2. Twenty thousand decoy POSTs from one /64 evicted every flag in
// the table, the attacker's own first address included. Flags now key on the
// /64, so the whole /64 is one entry, and the flood cannot erase anything.
func TestOneIPv6PrefixCannotFlushTheFlagTable(t *testing.T) {
	f := detecting(t, nil)
	f.serve("POST", "/wp-login.php", "203.0.113.9") // someone else, flagged first
	serve6(f, "2001:db8:aaaa::1", "POST", "/wp-login.php")
	if !f.bridge.flags.IsFlagged("2001:db8:aaaa::1") {
		t.Fatal("setup: decoy POST did not flag")
	}
	f.bridge.flags.FlagManual("198.51.100.66", "operator")

	for i := range maxFlaggedIPs {
		serve6(f, fmt.Sprintf("2001:db8:bbbb:1::%x", i+1), "POST", "/wp-login.php")
	}
	for _, ip := range []string{"203.0.113.9", "2001:db8:aaaa::1", "198.51.100.66"} {
		if !f.bridge.flags.IsFlagged(ip) {
			t.Errorf("%s lost its flag to a flood from one /64", ip)
		}
	}
	if n := len(f.bridge.flags.flags); n != 4 {
		t.Errorf("table holds %d entries after the flood, want 4 (the flood is one /64)", n)
	}
	// Every other address in the attacker's /64 is flagged with it: rotating
	// the interface identifier is not a way out of the honeypot.
	if !f.bridge.flags.IsFlagged("2001:db8:bbbb:1:ffff::1") {
		t.Error("a fresh address in a flagged /64 was not routed to the honeypot")
	}

	// Many /64s from one /48 hold at most maxFlaggedPerPrefix entries between
	// them plus one for the /48 itself, and never displace a flag already
	// held. (v2 asserted here that the /64s past the quota stayed unflagged;
	// that refusal was the R6 V2-1 opt-out. Past the quota the /48 is flagged
	// as one entry instead.)
	before := len(f.bridge.flags.flags)
	for i := range maxFlaggedPerPrefix + 50 {
		serve6(f, fmt.Sprintf("2001:db8:cccc:%x::1", i), "POST", "/wp-login.php")
	}
	if !f.bridge.flags.IsFlagged("2001:db8:cccc:0::1") {
		t.Error("the first /64 of a /48 lost its flag to later ones from the same /48")
	}
	if n := len(f.bridge.flags.flags) - before; n != maxFlaggedPerPrefix+1 {
		t.Errorf("one /48 took %d table entries, want maxFlaggedPerPrefix+1 = %d", n, maxFlaggedPerPrefix+1)
	}
	if !f.bridge.flags.IsFlagged(fmt.Sprintf("2001:db8:cccc:%x::1", maxFlaggedPerPrefix+10)) {
		t.Error("a /64 past the /48's quota that earned a flag is not flagged")
	}
	if f.bridge.flags.IsFlagged("2001:db8:cccd::1") {
		t.Error("collapsing one /48 flagged its neighbor /48")
	}

	// The rate rule counts the /64, not each address.
	for i := range 70 {
		serve6(f, fmt.Sprintf("2001:db8:dddd:2::%x", i+1), "GET", "/auth/session")
	}
	if !f.bridge.flags.IsFlagged("2001:db8:dddd:2::9999") {
		t.Error("seventy requests from seventy addresses in one /64 did not trip the rate rule")
	}
}

func serve6(f *fixture, ip, method, path string) {
	req := httptest.NewRequest(method, path, nil)
	req.Host = "auth.example.test"
	req.RemoteAddr = "[" + ip + "]:40000"
	req.Header.Set("User-Agent", benignUA)
	f.bridge.ServeHTTP(httptest.NewRecorder(), req)
}

func TestFlagLoadFromRedisIsBounded(t *testing.T) {
	redis := newFakeRedis(t)
	now := time.Now().Format(time.RFC3339)
	for i := range maxFlaggedIPs + 500 {
		redis.preload(fmt.Sprintf("bridge:flag:10.%d.%d.%d", i>>16, (i>>8)&255, i&255), "decoy:/x|100|"+now)
	}
	redis.preload("bridge:flag:not-an-address", "decoy:/x|100|"+now)
	redis.preload("bridge:flag:192.0.2.9", "decoy:"+strings.Repeat("a", 100_000)+"|100|"+now)

	fs := NewFlagStore(time.Hour, redis.addr())
	defer fs.Close()

	if n := len(fs.flags); n > maxFlaggedIPs {
		t.Fatalf("loaded %d flags from Redis, more than the table's limit of %d", n, maxFlaggedIPs)
	}
	if fs.IsFlagged("not-an-address") {
		t.Error("a key that is not an address was loaded as a flag")
	}
	for _, e := range fs.List() {
		if len(e.Reason) > maxStoredReasonLen {
			t.Fatalf("a %d-byte reason was loaded from Redis", len(e.Reason))
		}
	}
}

func TestDecoyFlagReasonIsCappedInTheTable(t *testing.T) {
	f := detecting(t, nil)
	f.serve("POST", "/wp-admin/"+strings.Repeat("a", 240), "203.0.113.90")
	entries := f.bridge.flags.List()
	if len(entries) != 1 || len(entries[0].Reason) > len("decoy:...")+maxFlagReasonLen {
		t.Fatalf("flag entries = %+v, want one with the reason capped near %d bytes", entries, maxFlagReasonLen)
	}
}

// R2-BRG-5 / R2-BRG-3. Flagged traffic took its slot from the one in-flight
// pool: a flagged address holding the pool answered every real user 503, and
// reached the honeypot at whatever concurrency it chose.
func TestFlaggedTrafficCannotStarveRealUsersOrFloodTheHoneypot(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	inHoneypot, peak := 0, 0
	slow := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inHoneypot++
		peak = max(peak, inHoneypot)
		mu.Unlock()
		<-release
		mu.Lock()
		inHoneypot--
		mu.Unlock()
	}
	f := newFixture(t, nil, slow, func(c *Config) {
		c.MaxInflight = 8
		c.HoneypotMaxInflight = 8
	})
	for i := range 4 {
		f.bridge.flags.Flag(fmt.Sprintf("203.0.113.%d", 100+i), "manual flag", 100)
	}

	var wg sync.WaitGroup
	codes := make(chan int, 400)
	for i := range 400 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- f.serve("POST", "/auth/login", fmt.Sprintf("203.0.113.%d", 100+i%4)).Code
		}()
	}
	// Wait until the honeypot pool is as full as it will get.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := inHoneypot
		mu.Unlock()
		if n == 8 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	if rec := f.serve("GET", "/healthz", "198.51.100.200"); rec.Code != http.StatusOK {
		t.Errorf("a real user got %d while flagged addresses held their requests open; want 200", rec.Code)
	}

	close(release)
	wg.Wait()
	close(codes)
	shed := 0
	for c := range codes {
		if c == http.StatusServiceUnavailable {
			shed++
		}
	}
	if peak > 8 {
		t.Errorf("%d requests were in the honeypot at once, above BRIDGE_HONEYPOT_MAX_INFLIGHT=8", peak)
	}
	if shed == 0 {
		t.Error("no flagged request was shed; the honeypot cap is not being applied")
	}

	// One flagged address holds at most its share, so it cannot shut the
	// other flagged addresses out of the honeypot either.
	sl := newSourceLimiter(honeypotPerSource(8))
	first, second, third := sl.acquire("a"), sl.acquire("a"), sl.acquire("a")
	if !first || !second || third {
		t.Error("one address took more than a quarter of the honeypot pool")
	}
	if !sl.acquire("b") {
		t.Error("a second address was refused while the first held only its share")
	}
	sl.release("a")
	sl.release("a")
	sl.release("b")
	if len(sl.inflight) != 0 {
		t.Errorf("limiter kept %d idle entries", len(sl.inflight))
	}
}

// R2-BRG-3. With the honeypot down the only bridge pod failed readiness and
// left its Service, taking a healthy real vault with it.
func TestReadinessDoesNotDependOnTheHoneypot(t *testing.T) {
	down := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) }
	ok := func(w http.ResponseWriter, r *http.Request) {}
	f := newFixture(t, ok, down, nil)

	if rec := f.serve("GET", "/bridge/readyz", "198.51.100.201"); rec.Code != http.StatusOK {
		t.Fatalf("readyz = %d with the real vault up and the honeypot down, want 200", rec.Code)
	}
	// Nothing fails open: a flagged caller gets the honeypot's failure, never
	// the real vault.
	f.bridge.flags.Flag("203.0.113.110", "manual flag", 100)
	before := f.real.count()
	if rec := f.serve("GET", "/auth/session", "203.0.113.110"); rec.Code != http.StatusBadGateway || f.real.count() != before {
		t.Fatalf("flagged caller with the honeypot down: status %d, real vault requests %d -> %d", rec.Code, before, f.real.count())
	}

	f2 := newFixture(t, down, ok, nil)
	if rec := f2.serve("GET", "/bridge/readyz", "198.51.100.201"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz = %d with the real vault down, want 503", rec.Code)
	}
}

// requirepass wraps the fake Redis in the behavior of a server with a
// password: AUTH with the right one unlocks the connection's commands.
func requirepass(f *fakeRedis, password string) {
	var mu sync.Mutex
	authed := false // one connection at a time is all these tests open
	f.script(func(args []string) redisReply {
		mu.Lock()
		defer mu.Unlock()
		if strings.EqualFold(args[0], "AUTH") {
			if len(args) == 2 && args[1] == password {
				authed = true
				return redisReply{raw: "+OK\r\n"}
			}
			authed = false
			return redisReply{raw: "-WRONGPASS invalid username-password pair or user is disabled.\r\n"}
		}
		if !authed {
			return redisReply{raw: "-NOAUTH Authentication required.\r\n"}
		}
		return f.defaultReply(args)
	})
}

// R2-BRG-8. The chart's Redis requires a password and the bridge could not
// send one: one log line at startup, a SET failure per flag, nothing stored,
// and every flagged address free again after a restart.
func TestBridgeAuthenticatesToRedisAndRefusesToRunUnpersistedByMistake(t *testing.T) {
	redis := newFakeRedis(t)
	requirepass(redis, "hunter2hunter2")

	for _, wrong := range []string{"", "not-the-password"} {
		if _, err := newFlagStore(time.Hour, redis.addr(), wrong); err == nil {
			t.Fatalf("a Redis that refused the bridge (password %q) was accepted; flags would silently not persist", wrong)
		} else if strings.Contains(err.Error(), "not-the-password") {
			t.Fatalf("the error carries the password: %v", err)
		}
	}

	fs, err := newFlagStore(time.Hour, redis.addr(), "hunter2hunter2")
	if err != nil {
		t.Fatalf("newFlagStore with the right password: %v", err)
	}
	defer fs.Close()
	fs.Flag("203.0.113.120", "manual flag", 100)
	if _, ok := redis.snapshot()["bridge:flag:203.0.113.120"]; !ok {
		t.Fatal("the flag was not written to Redis")
	}

	// The connection dies (Redis restarted). The write on the dead connection
	// fails and drops it; the next flag reconnects and authenticates again
	// instead of failing until the bridge is restarted.
	fs.redis.mu.Lock()
	fs.redis.conn.Close()
	fs.redis.mu.Unlock()
	fs.Flag("203.0.113.121", "manual flag", 100)
	if _, ok := redis.snapshot()["bridge:flag:203.0.113.121"]; ok {
		t.Fatal("a write on the dead connection was reported stored; the command must fail and the next one redial")
	}
	fs.Flag("203.0.113.122", "manual flag", 100)
	if _, ok := redis.snapshot()["bridge:flag:203.0.113.122"]; !ok {
		t.Fatal("after the connection dropped, the next flag was not written; the client did not reconnect")
	}

	// And a restart finds what was written.
	fs2, err := newFlagStore(time.Hour, redis.addr(), "hunter2hunter2")
	if err != nil {
		t.Fatal(err)
	}
	defer fs2.Close()
	if !fs2.IsFlagged("203.0.113.120") || !fs2.IsFlagged("203.0.113.122") {
		t.Fatal("flags did not survive a restart")
	}
}

func TestLoadConfigReadsTheHoneypotCapAndTheRedisPassword(t *testing.T) {
	clearBridgeEnv(t)
	pass := filepath.Join(t.TempDir(), "redis-password")
	if err := os.WriteFile(pass, []byte("hunter2hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIDGE_REAL_UPSTREAM", "http://real:8080")
	t.Setenv("BRIDGE_HONEYPOT_UPSTREAM", "http://hp:8080")
	t.Setenv("BRIDGE_HONEYPOT_MAX_INFLIGHT", "6")
	t.Setenv("BRIDGE_REDIS_PASSWORD_FILE", pass)

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.HoneypotMaxInflight != 6 || cfg.RedisPassword != "hunter2hunter2" {
		t.Fatalf("HoneypotMaxInflight=%d RedisPassword set=%t", cfg.HoneypotMaxInflight, cfg.RedisPassword != "")
	}
	if data, _ := os.ReadFile(pass); !strings.Contains(string(data), "hunter2") {
		t.Error("the Redis password file was zeroed; it is a shared mount and is needed again on reconnect")
	}

	t.Setenv("BRIDGE_HONEYPOT_MAX_INFLIGHT", "")
	if cfg, _ = LoadConfig(); cfg.HoneypotMaxInflight != 16 {
		t.Errorf("default HoneypotMaxInflight = %d, want 16", cfg.HoneypotMaxInflight)
	}
	t.Setenv("BRIDGE_HONEYPOT_MAX_INFLIGHT", "-1")
	if _, err := LoadConfig(); err == nil {
		t.Error("BRIDGE_HONEYPOT_MAX_INFLIGHT=-1 was accepted")
	}
}
