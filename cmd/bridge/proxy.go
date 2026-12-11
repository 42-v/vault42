package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/42-v/vault42/internal/forwarded"
)

// Bridge is the main reverse proxy that routes between real and honeypot Vaults.
type Bridge struct {
	cfg           *Config
	realProxy     *httputil.ReverseProxy
	honeypotProxy *httputil.ReverseProxy
	flags         *FlagStore
	rateTracker   *RateTracker
	loginFails    *LoginFailTracker
	scores        *ScoreMap
	decoys        *DecoyHandler
	admin         *AdminHandler
	health        *HealthHandler
	webhook       *WebhookSender
	// inflight caps concurrently proxied requests. nil when the operator has
	// disabled the cap.
	inflight chan struct{}
	// honeypotInflight caps requests in flight to the honeypot, apart from
	// inflight, and honeypotSources caps how many of those one address holds.
	honeypotInflight chan struct{}
	honeypotSources  *sourceLimiter
}

// ScoreMap tracks cumulative scores per IP.
type ScoreMap struct {
	mu     sync.Mutex
	scores map[string]scoreEntry
}

type scoreEntry struct {
	n    int
	seen time.Time
	// decoy records that this address has already been scored for fetching a
	// decoy page.
	decoy bool
}

// NewScoreMap creates a new score tracker.
func NewScoreMap() *ScoreMap {
	return &ScoreMap{scores: make(map[string]scoreEntry)}
}

// AddDecoy adds delta for a decoy page fetched with a safe method, once per
// address, and returns the new total. Once, because the point of the score is
// that fetching decoys is never enough on its own: however many are fetched,
// the address stays one further signal short of the threshold.
func (sm *ScoreMap) AddDecoy(ip string, delta int) int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	ent, tracked := sm.scores[ip]
	if !tracked && len(sm.scores) >= maxTrackedIPs {
		return delta
	}
	if !ent.decoy {
		ent.decoy = true
		ent.n += delta
	}
	ent.seen = time.Now()
	sm.scores[ip] = ent
	return ent.n
}

// Reset forgets an address. An operator's unflag used to leave the score where
// it was, at or above the threshold, so the next scoring request flagged the
// address again.
func (sm *ScoreMap) Reset(ip string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	delete(sm.scores, ip)
}

// Add adds a score delta and returns the new total.
//
// At maxTrackedIPs a previously unseen address is scored but not stored: live
// totals do not decay, so entries survive for FlagTTL (24h by default) and an
// address-varying flood otherwise chooses the map size. Refusing the insert
// costs nothing an attacker did not already have — one score of `delta` is what
// a fresh address gets either way — and the reaper drains the map on its tick.
func (sm *ScoreMap) Add(ip string, delta int) int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	ent, tracked := sm.scores[ip]
	if !tracked && len(sm.scores) >= maxTrackedIPs {
		return delta
	}
	ent.n += delta
	ent.seen = time.Now()
	sm.scores[ip] = ent
	return ent.n
}

// Get returns the current score for an IP.
func (sm *ScoreMap) Get(ip string) int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.scores[ip].n
}

// Reap drops addresses that have not scored within maxAge. Live totals are
// left alone: decaying an active score would reset a scanner's budget every
// sweep and let it stay under the flag threshold indefinitely.
func (sm *ScoreMap) Reap(maxAge time.Duration) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	cutoff := time.Now().Add(-maxAge)
	for ip, ent := range sm.scores {
		if ent.seen.Before(cutoff) {
			delete(sm.scores, ip)
		}
	}
}

// NewBridge creates the bridge proxy.
func NewBridge(cfg *Config) (*Bridge, error) {
	realURL, err := url.Parse(cfg.RealUpstream)
	if err != nil {
		return nil, err
	}
	honeypotURL, err := url.Parse(cfg.HoneypotUpstream)
	if err != nil {
		return nil, err
	}

	flags, err := newFlagStore(cfg.FlagTTL, cfg.RedisAddr, cfg.RedisPassword)
	if err != nil {
		return nil, err
	}

	webhook := NewWebhookSender(cfg.WebhookURL)

	b := &Bridge{
		cfg:           cfg,
		realProxy:     newBoundedProxy(realURL),
		honeypotProxy: newBoundedProxy(honeypotURL),
		flags:         flags,
		rateTracker:   NewRateTracker(cfg.RateWindow),
		loginFails:    NewLoginFailTracker(cfg.LoginFailWindow),
		scores:        NewScoreMap(),
		webhook:       webhook,
	}

	if cfg.MaxInflight > 0 {
		b.inflight = make(chan struct{}, cfg.MaxInflight)
	}

	if cfg.HoneypotMaxInflight > 0 {
		b.honeypotInflight = make(chan struct{}, cfg.HoneypotMaxInflight)
		b.honeypotSources = newSourceLimiter(honeypotPerSource(cfg.HoneypotMaxInflight))
	}

	b.decoys = NewDecoyHandler(b.flags, webhook)
	b.admin = NewAdminHandler(b.flags, cfg.AdminToken)
	b.admin.scores = b.scores
	b.health = NewHealthHandler(cfg.RealUpstream, cfg.HoneypotUpstream)

	// Remember the inbound path before the rewrite joins the upstream prefix
	// onto URL.Path. inspectLoginResponse has to compare that inbound path,
	// not the outbound one.
	b.realProxy.Rewrite = rememberInboundPath(b.realProxy.Rewrite)
	// ModifyResponse on realProxy: inspect login failures
	b.realProxy.ModifyResponse = b.inspectRealResponse
	b.honeypotProxy.ModifyResponse = neverPubliclyCacheable

	return b, nil
}

// Upstream transport bounds. http.DefaultTransport sets neither
// MaxConnsPerHost nor ResponseHeaderTimeout, so an upstream that accepts a
// connection and then goes quiet — a wedged honeypot, a vault whose pool is
// exhausted — held one bridge goroutine and one socket per in-flight request
// until the 30s write timeout, with nothing capping how many of those there
// could be.
const (
	upstreamMaxConnsPerHost     = 256
	upstreamMaxIdleConnsPerHost = 32
	upstreamResponseHeaderTO    = 10 * time.Second
	upstreamIdleConnTimeout     = 90 * time.Second
	upstreamTLSHandshakeTO      = 5 * time.Second
	upstreamExpectContinueTO    = 1 * time.Second
	upstreamDialTimeout         = 5 * time.Second
	upstreamKeepAlive           = 30 * time.Second
)

// newBoundedProxy builds a reverse proxy whose transport has explicit limits.
func newBoundedProxy(target *url.URL) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: rewriteToUpstream(target),
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   upstreamDialTimeout,
				KeepAlive: upstreamKeepAlive,
			}).DialContext,
			MaxConnsPerHost:       upstreamMaxConnsPerHost,
			MaxIdleConns:          upstreamMaxConnsPerHost,
			MaxIdleConnsPerHost:   upstreamMaxIdleConnsPerHost,
			IdleConnTimeout:       upstreamIdleConnTimeout,
			ResponseHeaderTimeout: upstreamResponseHeaderTO,
			TLSHandshakeTimeout:   upstreamTLSHandshakeTO,
			ExpectContinueTimeout: upstreamExpectContinueTO,
			ForceAttemptHTTP2:     true,
		},
	}
}

// forwardingHeaders are the request headers ReverseProxy deletes from the
// outbound request before it calls Rewrite.
var forwardingHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}

// rewriteToUpstream routes a request to target and leaves it exactly as the
// Director from httputil.NewSingleHostReverseProxy did before Director was
// deprecated. Rewrite is not a drop-in replacement for that Director, and every
// difference reaches the upstream:
//
//   - SetURL clears the outbound Host so the transport sends the target's. The
//     Director never touched it, so both upstreams have always been addressed
//     by the name the client asked for.
//   - ReverseProxy re-encodes a query it cannot parse before Rewrite runs,
//     dropping the bad pair and sorting the rest. Under a Director it only did
//     that once the request's form had been parsed, which the bridge never
//     does, so the client's query has always gone through verbatim.
//   - ReverseProxy deletes forwardingHeaders before Rewrite runs, but
//     setProxyHeaders has already stamped X-Forwarded-For and X-Forwarded-Proto
//     on the inbound request and a client's Forwarded has always gone through.
//     Each is copied back unless the client's Connection line named it, because
//     a Connection-named header was dropped as hop-by-hop under a Director too.
//   - Under a Director, ReverseProxy appended the peer address to
//     X-Forwarded-For itself. ProxyRequest.SetXForwarded is not the
//     replacement: it also authors the X-Forwarded-Host that setProxyHeaders
//     deletes on purpose, replaces the https stamp with the scheme of the
//     bridge's own plain-HTTP listener, and deletes the header when the peer
//     address has no port. The append below is ReverseProxy's own.
//
// The stamps are still made on the inbound request, which ReverseProxy clones
// and strips of hop-by-hop headers before Rewrite runs, so stripConnectionTokens
// is as necessary under Rewrite as it was under the Director.
func rewriteToUpstream(target *url.URL) func(*httputil.ProxyRequest) {
	return func(pr *httputil.ProxyRequest) {
		pr.Out.URL.RawQuery = pr.In.URL.RawQuery
		pr.SetURL(target)
		pr.Out.Host = pr.In.Host

		hopByHop := connectionNamed(pr.In.Header)
		for _, name := range forwardingHeaders {
			if v, ok := pr.In.Header[name]; ok && !hopByHop[name] {
				pr.Out.Header[name] = slices.Clone(v)
			}
		}

		if clientIP, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil {
			prior, ok := pr.Out.Header["X-Forwarded-For"]
			omit := ok && prior == nil
			if len(prior) > 0 {
				clientIP = strings.Join(prior, ", ") + ", " + clientIP
			}
			if !omit {
				pr.Out.Header.Set("X-Forwarded-For", clientIP)
			}
		}
	}
}

// connectionNamed returns the header names a Connection line declares
// hop-by-hop, matched the way ReverseProxy matches them when it deletes them:
// each comma-separated token trimmed of ASCII whitespace and canonicalized.
// stripConnectionTokens trims and folds case more loosely, which is right for a
// guard and wrong here, where the point is to agree with the stdlib exactly.
func connectionNamed(h http.Header) map[string]bool {
	named := make(map[string]bool)
	for _, v := range h["Connection"] {
		for tok := range strings.SplitSeq(v, ",") {
			if tok = textproto.TrimString(tok); tok != "" {
				named[textproto.CanonicalMIMEHeaderKey(tok)] = true
			}
		}
	}
	return named
}

// inboundPathKey is the request-context slot for the path the client sent,
// captured before the rewrite joins it onto the upstream URL.
type inboundPathKey struct{}

func rememberInboundPath(rewrite func(*httputil.ProxyRequest)) func(*httputil.ProxyRequest) {
	return func(pr *httputil.ProxyRequest) {
		pr.Out = pr.Out.WithContext(context.WithValue(pr.Out.Context(), inboundPathKey{}, pr.In.URL.Path))
		rewrite(pr)
	}
}

func inboundPath(r *http.Request) string {
	if v, ok := r.Context().Value(inboundPathKey{}).(string); ok {
		return v
	}
	return r.URL.Path
}

// ServeHTTP is the main request handler.
func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := b.clientIP(r)

	// Bridge admin/health paths — never proxied
	if strings.HasPrefix(r.URL.Path, "/bridge/") {
		b.handleBridgePath(w, r)
		return
	}

	// One request body, one goroutine and one upstream socket per caller, all
	// bounded here rather than by whatever the client and the upstream agree
	// to between them.
	if b.cfg.MaxBodyBytes > 0 && r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, b.cfg.MaxBodyBytes)
	}

	// Every counter and the flag itself are keyed on the source: the address
	// for IPv4, its /64 for IPv6. The upstream is still told the full address.
	src := sourceKey(ip)

	// Decoy paths — serve fake page, flag when the request earns it
	if tmpl, ok := IsDecoyPath(r.URL.Path); ok {
		if !b.acquire(w, b.inflight) {
			return
		}
		defer b.release(b.inflight)
		b.decoys.ServeDecoy(w, r, ip, tmpl, !b.decoyFlags(r, src))
		return
	}

	// Key and discovery documents come from the real vault for everyone.
	if isKeyDocument(r.URL.Path) {
		b.serveReal(w, r, ip)
		return
	}

	// Already flagged — route to honeypot
	if b.flags.IsFlagged(src) {
		if b.cfg.LogLevel == "debug" {
			log.Printf("bridge: routing flagged %s to honeypot", obfuscatedIP(ip)) // #nosec G706 -- masked network, never a full address
		}
		b.serveHoneypot(w, r, ip)
		return
	}

	// Score the request. Nothing a caller says about where the request came
	// from is consulted here: Origin, Referer and Sec-Fetch-Site are headers,
	// and a scanner can send them as easily as a browser (R5-PLAT-1).
	score, count := b.scoreRequest(r, src)

	// Accumulate score
	if score > 0 {
		total := b.scores.Add(src, score)
		if total >= b.cfg.FlagThreshold {
			// score is only nonzero via the UA or rate branches. Rate
			// wins when both fire. The old auto:score default was
			// unreachable and is gone.
			reason := "auto:automation_ua"
			if count > b.cfg.RateThreshold {
				reason = "auto:rate_exceeded"
			}
			outcome, netKey := b.flags.FlagAuto(src, reason, total)
			b.reportFlag(outcome, netKey, ip, fmt.Sprintf("score=%d reason=%s", total, reason), map[string]interface{}{"score": total, "reason": reason})

			// This request earned the flag, so it goes to the honeypot
			// even when the table refused to store it.
			b.serveHoneypot(w, r, ip)
			return
		}
	}

	// Clean — route to real
	b.serveReal(w, r, ip)
}

// reportFlag logs and webhooks what FlagAuto did, and only that: a refused
// flag used to be logged as "auto-flagged" and sent as auto_flag while the
// source went on reaching the real vault (R6 V2-2). key is the table key that
// holds the flag (or would have): the source's own key, or its /48 when that
// was collapsed. fields are added to the webhook event.
func (b *Bridge) reportFlag(outcome FlagOutcome, netKey, ip, detail string, fields map[string]interface{}) {
	event := "auto_flag"
	switch outcome {
	case FlagStored:
		log.Printf("bridge: auto-flagged %s %s", obfuscatedIP(ip), detail) // #nosec G706 -- masked network, detail built from constants and integers
	case FlagStoredPrefix:
		event = "auto_flag_prefix"
		log.Printf("bridge: auto-flagged %s by flagging its whole network %s %s", obfuscatedIP(ip), obfuscatedIP(netKey), detail) // #nosec G706 -- masked networks, detail built from constants and integers
	case FlagRefused:
		fallthrough
	default:
		// An outcome this switch does not know is reported as refused, never
		// as a flag that was stored.
		event = "flag_refused"
		log.Printf("bridge: flag refused for %s (flag table full) %s", obfuscatedIP(netKey), detail) // #nosec G706 -- masked network, detail built from constants and integers
	}
	if b.webhook == nil {
		return
	}
	ev := map[string]interface{}{"event": event, "ip": ip}
	if outcome == FlagStoredPrefix {
		ev["network"] = netKey
	}
	for k, v := range fields {
		ev[k] = v
	}
	b.webhook.Send(ev)
}

// scoreRequest returns what this request adds to its sender's score, and the
// sender's request count inside the rate window.
func (b *Bridge) scoreRequest(r *http.Request, ip string) (score, count int) {
	// UA detection, except where automation is the expected caller. See
	// machineRoute. The path is the server's routing, not a claim of the
	// caller's, so this is not a header opt-out (R5-PLAT-1).
	if !machineRoute(r.URL.Path) {
		score = ScoreAutomationUA(r.UserAgent())
	}

	// Rate tracking
	count = b.rateTracker.Record(ip)
	if count > b.cfg.RateThreshold {
		score += 50
	}
	return score, count
}

// acquire takes a slot in sem, or sheds the request with 503. A nil sem is a
// cap the operator turned off.
func (b *Bridge) acquire(w http.ResponseWriter, sem chan struct{}) bool {
	if sem == nil {
		return true
	}
	select {
	case sem <- struct{}{}:
		return true
	default:
		// Shed rather than queue: a queued request still holds a goroutine
		// and a connection, which is the resource the cap exists to protect.
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return false
	}
}

func (b *Bridge) release(sem chan struct{}) {
	if sem != nil {
		<-sem
	}
}

// serveReal proxies to the real vault under the general in-flight cap.
func (b *Bridge) serveReal(w http.ResponseWriter, r *http.Request, ip string) {
	if !b.acquire(w, b.inflight) {
		return
	}
	defer b.release(b.inflight)
	b.setProxyHeaders(r, ip)
	b.realProxy.ServeHTTP(w, r)
}

// honeypotMaxBodyBytes caps a request body on its way to the honeypot. Nothing
// the honeypot serves a flagged caller needs more: it has no blob a scanner
// uploaded to and no session to upload under.
const honeypotMaxBodyBytes = 1 << 20

// serveHoneypot proxies to the honeypot under its own caps.
//
// Honeypot-bound traffic used to share the one in-flight pool with everything
// else, and took its slot before the flag was even looked up: one flagged
// address holding 520 requests with unsent bodies answered every real user 503
// (R2-BRG-5). And every flagged request reached the honeypot at whatever
// concurrency the caller chose, where each login is an Argon2 hash: six
// requests killed the chart's honeypot at its memory limit (R2-BRG-3). A
// flagged caller is by definition the one party here that is not owed service,
// so its traffic gets a pool that cannot starve the real one, a share of that
// pool per address so one flagged address cannot starve the others, and a body
// limit sized for a login form.
func (b *Bridge) serveHoneypot(w http.ResponseWriter, r *http.Request, ip string) {
	src := sourceKey(ip)
	if !b.honeypotSources.acquire(src) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	defer b.honeypotSources.release(src)
	if !b.acquire(w, b.honeypotInflight) {
		return
	}
	defer b.release(b.honeypotInflight)

	if r.Body != nil && (b.cfg.MaxBodyBytes <= 0 || b.cfg.MaxBodyBytes > honeypotMaxBodyBytes) {
		r.Body = http.MaxBytesReader(w, r.Body, honeypotMaxBodyBytes)
	}
	b.setProxyHeaders(r, ip)
	b.honeypotProxy.ServeHTTP(w, r)
}

// honeypotPerSource is the share of the honeypot pool one address may hold: a
// quarter of it, and at least one.
func honeypotPerSource(pool int) int {
	return max(1, pool/4)
}

// sourceLimiter caps requests in flight per client address. An entry exists
// only while that address has a request in flight, so the map is bounded by
// the pool it guards and needs no reaper.
type sourceLimiter struct {
	mu       sync.Mutex
	inflight map[string]int
	per      int
}

func newSourceLimiter(per int) *sourceLimiter {
	return &sourceLimiter{inflight: make(map[string]int), per: per}
}

func (sl *sourceLimiter) acquire(ip string) bool {
	if sl == nil {
		return true
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	if sl.inflight[ip] >= sl.per {
		return false
	}
	sl.inflight[ip]++
	return true
}

func (sl *sourceLimiter) release(ip string) {
	if sl == nil {
		return
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	if sl.inflight[ip] <= 1 {
		delete(sl.inflight, ip)
		return
	}
	sl.inflight[ip]--
}

// isKeyDocument reports whether path is one of the documents a relying party
// builds its trust from: the JWKS, the discovery document, anything else under
// /.well-known/.
//
// These are never served from the honeypot and never scored. The honeypot
// signs under the production issuer with its own key, so a flagged relying
// party handed the honeypot's JWKS rejected every real token and accepted
// honeypot-signed ones (R2-BRG-2), and because the vault marks the JWKS
// publicly cacheable, one flagged caller fetching it through a shared cache
// did the same to every relying party behind that cache (R4-PROXY-1). The cost
// is a tell the design already concedes: a flagged caller can see that the
// tokens it is handed do not verify against the published keys.
func isKeyDocument(path string) bool {
	lower := strings.ToLower(path)
	return lower == "/.well-known" || strings.HasPrefix(lower, "/.well-known/")
}

// decoyGetShare is the part of the flag threshold a decoy page fetched with a
// safe method is worth: half. See decoyFlags.
const decoyGetShare = 2

// decoyFlags decides whether a request for a decoy path flags its source.
//
// It used to be unconditional unless the browser declared a no-cors
// subresource, and that left thirteen of eighteen request shapes a page can
// make a browser send: <img crossorigin>, a hidden <iframe>, <link
// rel=prefetch>, a web font. One such tag on any page flagged everyone who
// rendered it, and everyone behind their NAT, for BRIDGE_FLAG_TTL; their next
// refresh went to the honeypot, which deleted the real session cookie
// (R2-BRG-1).
//
// A GET on its own does not flag: following a link is not an attack, it is
// what a browser, a link previewer and a mail scanner all do with a URL
// somebody else chose. It scores half the threshold, once, so a scanner that
// walks decoy paths is flagged by the next thing it does that scores (its
// User-Agent, its rate, its failed logins) and a visitor who was sent here is
// not. A passive fetch another site caused (passiveForeignFetch) does not get
// even that half: it is the one thing an <img> on a stranger's page can make
// a visitor's browser do here, and the one thing the exemption covers. Its
// User-Agent and its rate are still scored, because a page can set neither.
//
// Submitting the decoy's login form, or any other method, is different: that
// is somebody typing credentials into a WordPress login on an authentication
// service, and it flags at once whatever the request says about its origin.
// The first fix for R2-BRG-1 let any foreign Origin, Referer or Sec-Fetch-Site
// switch this off, and since a scanner sends those headers as easily as a
// browser, one header opted it out of every automatic flag (R5-PLAT-1).
func (b *Bridge) decoyFlags(r *http.Request, src string) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return true
	}
	total := b.scores.Get(src)
	if !passiveForeignFetch(r) {
		total = b.scores.AddDecoy(src, b.cfg.FlagThreshold/decoyGetShare)
	}
	if score, _ := b.scoreRequest(r, src); score > 0 {
		total = b.scores.Add(src, score)
	}
	return total >= b.cfg.FlagThreshold
}

func (b *Bridge) handleBridgePath(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/bridge/healthz":
		b.health.Healthz(w, r)
	case "/bridge/readyz":
		// An unauthenticated caller gets a status code and nothing else.
		//
		// The body named the honeypot ("honeypot":"up"), which is the one thing
		// the design promises the client cannot learn — and the probe fanned
		// out to BOTH upstreams on every call, unscored and unlimited, so it
		// doubled as a free amplifier. The kubelet reads the code; an operator
		// who wants the per-upstream detail presents the admin token.
		b.health.Readyz(w, r, b.admin.authenticate(r))
	case "/bridge/flag":
		b.admin.ServeFlag(w, r)
	case "/bridge/flags":
		b.admin.ServeFlags(w, r)
	default:
		http.NotFound(w, r)
	}
}

// inspectRealResponse is the real proxy's ModifyResponse.
func (b *Bridge) inspectRealResponse(resp *http.Response) error {
	if isKeyDocument(inboundPath(resp.Request)) {
		// The vault publishes its JWKS as "public, max-age=300". Behind the
		// bridge nothing may be stored by a shared cache: what a URL answers
		// here can depend on who asked, which no cache keys on. "private"
		// keeps the lifetime for the relying party's own cache.
		privateCacheOnly(resp.Header)
		return nil
	}
	return b.inspectLoginResponse(resp)
}

// privateCacheOnly rewrites a publicly cacheable response to a private one.
func privateCacheOnly(h http.Header) {
	values := h.Values("Cache-Control")
	if len(values) == 0 {
		return
	}
	var kept []string
	for _, v := range values {
		for d := range strings.SplitSeq(v, ",") {
			d = strings.TrimSpace(d)
			lower := strings.ToLower(d)
			if d == "" || lower == "public" || lower == "private" || strings.HasPrefix(lower, "s-maxage") {
				continue
			}
			kept = append(kept, d)
		}
	}
	h.Set("Cache-Control", strings.Join(append([]string{"private"}, kept...), ", "))
}

// neverPubliclyCacheable is the honeypot proxy's ModifyResponse. Nothing the
// honeypot says may outlive the request in a cache somebody else reads.
func neverPubliclyCacheable(resp *http.Response) error {
	resp.Header.Set("Cache-Control", "no-store")
	return nil
}

func (b *Bridge) inspectLoginResponse(resp *http.Response) error {
	// Only inspect POST /auth/login returning 401. Compare the inbound
	// path: resp.Request.URL.Path is the outbound URL after the rewrite has
	// joined the upstream prefix, so BRIDGE_REAL_UPSTREAM=.../api would
	// make it /api/auth/login and silently skip every failure.
	if resp.Request.Method != http.MethodPost {
		return nil
	}
	if inboundPath(resp.Request) != "/auth/login" {
		return nil
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return nil
	}
	// A failed login is counted whatever the request says about its origin
	// (R5-PLAT-1). The vault refuses form and text/plain bodies before it
	// checks a password, so a form or an <img> on another site cannot get
	// here; a script sending a typeless body can, and that is accepted: a
	// header that switched this count off would switch it off for scanners.

	ip := b.clientIP(resp.Request)
	src := sourceKey(ip)
	count := b.loginFails.Record(src)

	if count >= b.cfg.LoginFailThreshold {
		failScore := count * 20
		total := b.scores.Add(src, failScore)
		if total >= b.cfg.FlagThreshold {
			outcome, netKey := b.flags.FlagAuto(src, "auto:login_failures", total)
			b.reportFlag(outcome, netKey, ip, fmt.Sprintf("login_failures=%d score=%d", count, total), map[string]interface{}{
				"score":         total,
				"reason":        "login_failures",
				"failure_count": count,
			})
		}
	}

	return nil
}

// passiveForeignFetch reports whether r is the kind of request a page on
// another site can make a visitor's browser send to a decoy path without the
// visitor doing anything: a GET or HEAD, with no credentials and no body, that
// the browser says another site started.
//
// A flag costs the caller 24 hours of being served fabricated key, user and
// audit data, and the flagged identity is the client address — so a NAT egress
// takes a whole office with it. An attacker only had to put
// <img src="https://auth.example.com/wp-admin/x.png"> on any page they control:
// the browser sends it, we flag the visitor (R2-BRG-1).
//
// Sec-Fetch-Site is set by the browser and cannot be overridden by the page;
// cross-site and same-site both mean another origin's page caused this, and
// same-site matters because a sibling subdomain is exactly where user content
// gets hosted. For a browser that sends no fetch metadata, Origin and Referer
// say the same thing less reliably: either one naming another host is enough,
// and so is an opaque "null" origin. A cross-site navigation the visitor
// clicked is included: the visitor chose the link, not the destination.
//
// Every one of these is a header, and a client that is not a browser can send
// it. So this answer is worth exactly one thing: the half-threshold score a
// decoy GET would otherwise add (decoyFlags). It is never consulted for the
// User-Agent, the rate, a decoy POST or any other method, or a failed login.
// The first version skipped all of those for a foreign request, and one
// header opted a scanner out of every automatic flag (R5-PLAT-1). What a
// caller who forges it gains now is the same half score a GET is worth, which
// never flags on its own.
func passiveForeignFetch(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.Header.Get("Authorization") != "" || r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
	case "cross-site", "same-site":
		return true
	}
	for _, name := range []string{"Origin", "Referer"} {
		v := strings.TrimSpace(r.Header.Get(name))
		if v == "" {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return true
		}
	}
	return false
}

// machineRoute reports whether a path is one a backend calls rather than a person.
//
// These are where the default User-Agents of Go, Python and Java belong. Scoring
// them as automation meant a relying party's backend, fetching keys through the
// bridge, was served the honeypot's JWKS on its fourth request and for a day after:
// it would reject real tokens and accept honeypot-signed ones. Only the guess from
// the User-Agent is skipped. Rate is still measured on these routes, and a decoy
// or a login failure still flags whoever it came from.
func machineRoute(path string) bool {
	switch path {
	case "/.well-known/jwks.json", "/.well-known/openid-configuration", "/client/token", "/mint", "/kms/unwrap":
		return true
	}
	const documents = "/service/documents/"
	return len(path) > len(documents) && strings.HasPrefix(path, documents) && !strings.Contains(path, "..")
}

// sourceKey is what the bridge counts, scores and flags a client address
// under: an IPv4 address as itself, an IPv6 address as its /64.
//
// A /64 is the smallest prefix an IPv6 subscriber is given, and the whole of
// it is theirs: keyed on the full address, one subscriber had 2^64 identities,
// rotated past every rate and score, and flooded the flag table from one
// prefix until it evicted every flag in it, their own included (R5-PLAT-2).
// A value that is already a key is returned as it is, so stores can apply
// this to whatever they are handed.
func sourceKey(addr string) string {
	addr = strings.TrimSpace(addr)
	if p, err := netip.ParsePrefix(addr); err == nil && p.Addr().Is6() && !p.Addr().Is4In6() && p.Bits() == 64 {
		return p.Masked().String()
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	a = a.WithZone("").Unmap()
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// obfuscatedIP renders a client address for a log line: IPv4 keeps its /24,
// IPv6 keeps its /64, anything that does not parse becomes the constant
// "invalid_ip".
//
// It mirrors httputil.ObfuscatedIP, which cmd/bridge cannot import because this
// binary is deliberately stdlib-only. It is the only sanitiser this package
// carries: every value a client chooses reaches a bridge log line either through
// this function, which returns a masked network or the constant "invalid_ip" and
// so can never carry attacker text, or through a %q verb, which escapes the
// control characters and the U+2028/U+2029 separators a log shipper splits on.
//
// The bridge keeps whole addresses where an operator has to act on one: the
// flag store, /bridge/flags and the webhook body. The process log is read by
// everyone who can reach a log shipper and only needs to name the network, so
// that is all it gets. See docs/PRIVACY.md section 3.3.
//
// A flag key is a network, not an address (an IPv6 /64, or a collapsed /48), so
// a prefix is accepted too: one at least as narrow as the masked width is
// rendered like an address in it, a wider one as the prefix itself. Before,
// every IPv6 flag-table line read "invalid_ip" (R6 V2-2).
func obfuscatedIP(v string) string {
	v = strings.TrimSpace(v)
	if p, err := netip.ParsePrefix(v); err == nil {
		a, bits, width := p.Addr(), p.Bits(), 64
		if a.Is4In6() {
			a, bits = a.Unmap(), bits-96
		}
		if a.Is4() {
			width = 24
		}
		if bits < width {
			return netip.PrefixFrom(a, max(bits, 0)).Masked().String()
		}
		v = a.String()
	}
	ip := net.ParseIP(v)
	if ip == nil {
		return "invalid_ip"
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// defaultStrippedHeaders are the request headers the vault trusts because of
// who its peer is, and which the bridge therefore has to author or delete.
//
// internal/middleware/appcontext.go believes X-Vault-App from a trusted peer
// and picks the tenant branding for unauthenticated auth emails from it.
// internal/middleware/ratelimit.go believes the TLS-fingerprint header from a
// trusted peer and uses it to bind a bearer token to a device — its own comment
// describes an attacker replaying a stolen token with the victim's fingerprint
// as the attack the trust gate closed, and that gate is satisfied by the
// bridge. internal/middleware/ipaccess.go believes the geo header, and
// ClientIP believes the real-IP header. Every one of them was forwarded
// verbatim from the client.
//
// The invariant: the bridge must be the sole author of anything the upstream
// trusts by peer identity. Operator-renamed headers go in BRIDGE_STRIP_HEADERS.
var defaultStrippedHeaders = []string{
	"X-Vault-App",
	"X-TLS-Fingerprint",
	"X-Real-IP",
	"X-Forwarded-Host",
	"CF-Connecting-IP",
	"CF-IPCountry",
	"True-Client-IP",
	"X-Client-IP",
	"X-Country-Code",
	"X-GeoIP-Country",
}

func (b *Bridge) setProxyHeaders(r *http.Request, ip string) {
	// A Connection header is hop-by-hop: net/http's reverse proxy deletes every
	// header the client lists there before forwarding. It runs that deletion
	// after this function, so a caller sending "Connection: X-Real-IP" would
	// strip the stamp below and hand the vault a request with no attributable
	// client address. Drop our own header names from the client's Connection
	// token list first; unrelated tokens (close, upgrade) are left in place.
	stripConnectionTokens(r.Header, "X-Real-IP", "X-Forwarded-Proto", "X-Forwarded-For")

	// Delete before stamping. Everything the upstream trusts because the bridge
	// sent it must come from the bridge; a value the client supplied for one of
	// these names is a value the upstream's own check would have been handed by
	// the attacker it was checking.
	for _, h := range defaultStrippedHeaders {
		r.Header.Del(h)
	}
	if b.cfg.RealIPHeader != "" {
		r.Header.Del(b.cfg.RealIPHeader)
	}
	for _, h := range b.cfg.StripHeaders {
		r.Header.Del(h)
	}

	r.Header.Set("X-Real-IP", ip)
	r.Header.Set("X-Forwarded-Proto", "https")
	// Only extend a client-supplied XFF when the peer is a trusted proxy.
	// Otherwise the leftmost entry is whatever the client wrote, which is
	// the value most parsers treat as the originating address.
	prior := r.Header.Get("X-Forwarded-For")
	if prior != "" && b.isTrustedProxy(extractIP(r.RemoteAddr)) {
		r.Header.Set("X-Forwarded-For", prior+", "+ip)
	} else {
		r.Header.Set("X-Forwarded-For", ip)
	}
}

// stripConnectionTokens removes the named header tokens from the request's
// Connection header. net/http's reverse proxy treats every token listed there
// as a hop-by-hop header and deletes the matching header before forwarding.
// Leaving the bridge's own header names in an attacker-supplied Connection line
// would let an unauthenticated caller strip the stamps this proxy relies on.
// Token matching is case-insensitive and other tokens are preserved.
func stripConnectionTokens(h http.Header, protected ...string) {
	values := h.Values("Connection")
	if len(values) == 0 {
		return
	}

	drop := make(map[string]bool, len(protected))
	for _, p := range protected {
		drop[strings.ToLower(p)] = true
	}

	var kept []string
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			t := strings.TrimSpace(tok)
			if t == "" || drop[strings.ToLower(t)] {
				continue
			}
			kept = append(kept, t)
		}
	}

	h.Del("Connection")
	if len(kept) > 0 {
		h.Set("Connection", strings.Join(kept, ", "))
	}
}

// maxXFFHops caps the right-to-left walk over X-Forwarded-For.
//
// MaxHeaderBytes is 1 MiB, so a header of "203.0.113.1, " repeated is ~70k
// hops, each one a ParseIP and a walk of the trusted-proxy list, plus the 1 MiB
// allocation — per request, before anything else happens. No real deployment
// has more than a handful of hops.
const maxXFFHops = forwarded.MaxHops

// resolver is the trusted-proxy walk the vault itself runs.
//
// The bridge used to carry its own. The two agreed on every header a
// documented front end produces and disagreed on the rest: a trusted proxy
// that appends "ip:port" (Azure Application Gateway does) made the bridge fall
// back to the proxy's own address, so every client was one bridge identity and
// one decoy hit flagged all of them, while the vault behind it resolved each
// client correctly. The address the bridge flags, scores and stamps into
// X-Real-IP has to be the address the vault would have worked out for itself.
func (b *Bridge) resolver() forwarded.Resolver {
	return forwarded.Resolver{Trusted: b.cfg.TrustedProxies, RealIPHeader: b.cfg.RealIPHeader}
}

// clientIP resolves the address this request is scored, flagged and forwarded
// under. Every header-derived candidate goes through ParseIP, because the
// result becomes a score bucket key, a rate bucket key, a flag identity and a
// log field: an unvalidated value mints a fresh identity per request, which is
// scoring fully evaded. A load balancer that appends to X-Forwarded-For leaves
// the client-supplied entries on the left and adds each real hop on the right,
// so the walk runs right to left and returns the first address that is not a
// trusted proxy; the leftmost entry is whatever the client wrote.
func (b *Bridge) clientIP(r *http.Request) string {
	return b.resolver().ClientIP(r)
}

func (b *Bridge) isTrustedProxy(ip string) bool {
	return b.resolver().IsTrusted(ip)
}

func extractIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// StartReaper starts background goroutines to clean up expired state.
func (b *Bridge) StartReaper(interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for range ticker.C {
			b.flags.Reap()
			b.rateTracker.Reap()
			b.loginFails.Reap()
			b.scores.Reap(b.cfg.FlagTTL)
		}
	}()
}

// Close cleans up bridge resources and waits for in-flight webhook deliveries
// so a shutdown does not drop the event that triggered it.
func (b *Bridge) Close() {
	b.flags.Close()
	b.webhook.Close()
}

const (
	// webhookWorkers caps how many deliveries are in flight at once. The
	// request path raises events at whatever rate a caller can generate them,
	// so without a cap the caller decides how many connections this process
	// opens against the operator's alerting endpoint.
	webhookWorkers = 8

	// webhookQueueDepth is the burst a slow receiver may fall behind by before
	// events are dropped. Deep enough that ordinary detection never reaches it,
	// bounded so a flood costs fixed memory.
	webhookQueueDepth = 1024
)

// WebhookSender sends JSON webhook notifications through a fixed pool of
// delivery workers.
type WebhookSender struct {
	url    string
	client *http.Client
	queue  chan map[string]interface{}
	wg     sync.WaitGroup

	// mu guards closed against the queue send. Send holds it for read, Close
	// takes it for write before closing the channel, so no send can be sitting
	// in the select when the close happens.
	mu     sync.RWMutex
	closed bool

	closeOnce sync.Once
	dropOnce  sync.Once
	dropped   atomic.Uint64
}

// NewWebhookSender creates a webhook sender. Returns nil-safe (all methods are no-ops if url is empty).
func NewWebhookSender(webhookURL string) *WebhookSender {
	if webhookURL == "" {
		return nil
	}
	ws := &WebhookSender{
		url: webhookURL,
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
		queue: make(chan map[string]interface{}, webhookQueueDepth),
	}

	ws.wg.Add(webhookWorkers)
	for i := 0; i < webhookWorkers; i++ {
		go func() {
			defer ws.wg.Done()
			for payload := range ws.queue {
				ws.deliver(payload)
			}
		}()
	}

	return ws
}

// Send hands a JSON payload to the delivery workers and returns without
// waiting for the receiver. The request that triggered the alert must not
// wait: a scanner watching its own latency would otherwise see the exact
// moment it was flagged.
//
// An event is dropped rather than queued when the workers are saturated,
// because the caller controls the event rate. Blocking here would put the
// receiver's latency back on the request path, and growing without limit
// would let a scanner decide how many connections this process opens against
// the alerting endpoint. Drops are counted and reported once, not per event:
// logging each one puts the log writes on that same request path.
func (ws *WebhookSender) Send(payload map[string]interface{}) {
	if ws == nil {
		return
	}

	ws.mu.RLock()
	defer ws.mu.RUnlock()
	if ws.closed {
		return
	}

	select {
	case ws.queue <- payload:
	default:
		ws.dropped.Add(1)
		ws.dropOnce.Do(func() {
			log.Printf("bridge: webhook receiver is not keeping up; events are being dropped")
		})
	}
}

// Close stops accepting events, waits for the queued ones to be delivered and
// reports anything that was dropped. It is safe on a nil sender and safe to
// call more than once.
func (ws *WebhookSender) Close() {
	if ws == nil {
		return
	}

	ws.closeOnce.Do(func() {
		ws.mu.Lock()
		ws.closed = true
		ws.mu.Unlock()
		close(ws.queue)
	})

	ws.wg.Wait()

	if n := ws.dropped.Load(); n > 0 {
		log.Printf("bridge: %d webhook events were dropped", n)
	}
}

func (ws *WebhookSender) deliver(payload map[string]interface{}) {
	data, err := json.Marshal(payload)
	if err != nil {
		log.Printf("bridge: webhook marshal error: %v", err)
		return
	}

	resp, err := ws.client.Post(ws.url, "application/json", bytes.NewReader(data))
	if err != nil {
		log.Printf("bridge: webhook dispatch failed: %v", err)
		return
	}
	resp.Body.Close() // #nosec G104 -- best-effort webhook cleanup
	if resp.StatusCode >= 400 {
		log.Printf("bridge: webhook returned %d", resp.StatusCode)
	}
}
