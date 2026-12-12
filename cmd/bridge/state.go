package main

import (
	"bufio"
	"container/list"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FlagEntry represents a flagged IP with metadata. It is the shape returned by
// the admin API and, when Redis is configured, the shape persisted there.
type FlagEntry struct {
	// IP is the source the flag applies to: the client address as resolved by
	// the trusted-proxy rules in Config, or for IPv6 its /64 (sourceKey).
	IP string `json:"ip"`
	// Reason records what triggered the flag: "auto:automation_ua",
	// "auto:rate_exceeded", "auto:login_failures", "decoy:<path>", or the
	// operator's own string for a manual flag, which defaults to "manual
	// flag" when none is supplied.
	Reason string `json:"reason"`
	// Score is the accumulated score at the moment of flagging. A decoy hit
	// records 100 rather than a computed total, since it bypasses scoring.
	Score int `json:"score"`
	// FlaggedAt is when the flag was created.
	FlaggedAt time.Time `json:"flagged_at"`
	// ExpiresAt is when the flag lapses and the IP is served the real vault
	// again. Set from Config.FlagTTL at creation. Traffic from a flagged IP
	// does not extend it, so a flag ages out on wall-clock time rather than on
	// silence; only a fresh Flag call for the same IP restarts the clock.
	ExpiresAt time.Time `json:"expires_at"`
}

// maxFlaggedIPs bounds the flag table.
//
// detection.go bounds every table an unauthenticated caller can key, and this
// one was missed: each flag was a map entry held for FlagTTL, about ninety
// thousand decoy hits from distinct addresses (one IPv6 /64) ran the bridge out
// of its 64Mi, and with Redis the table was read back in full on restart, so
// the kill repeated (R2-BRG-4). Twenty thousand entries with the reason capped
// at maxFlagReasonLen stay under a quarter of that limit.
//
// At the cap a new automatic flag is refused; an unexpired flag is never
// evicted to make room. The first bound evicted the oldest flag instead, and
// keyed on the full address, so twenty thousand decoy POSTs from one /64
// flushed every flag in the table, the attacker's own first address and every
// operator's manual flag included (R5-PLAT-2). The two choices cost different
// things. Eviction hands whoever can mint addresses the power to erase
// evidence the bridge already has, against everyone. Refusal costs only
// coverage of sources first seen while the table is full, and the sources that
// filled it are themselves flagged and in the honeypot until they expire.
// Flags are keyed on the /64 (sourceKey), and one /48 holds at most
// maxFlaggedPerPrefix of them, so filling the table takes hundreds of
// separately routed IPv6 sites or twenty thousand IPv4 addresses rather than
// one subscriber's prefix. An operator's flag (FlagManual) is admitted even at
// the cap: the admin API is authenticated, so it is not a way to grow the
// table without bound.
const maxFlaggedIPs = 20_000

// maxFlaggedPerPrefix is how many /64 flags one IPv6 /48, the usual end-site
// allocation, may hold.
//
// When a /48 already holds that many and another /64 in it earns a flag, the
// /48 itself is flagged: one entry, keyed "<prefix>/48", that routes every
// address in it to the honeypot. v2 refused the new flag instead, so 256
// sacrificial decoy POSTs bought the other 65,280 /64s of the /48 a permanent
// opt-out from flagging (R6 V2-1). Collapsing keeps what the per-/48 quota was
// for: the /48 still costs the table at most maxFlaggedPerPrefix+1 entries,
// no live flag is evicted, and one prefix still cannot fill the table. The
// price is paid by whoever else shares that /48 (a hosting provider that hands
// customers /64s out of one /48): once 256 /64s in it are flagged at the same
// time, all of it is served the honeypot until the /48 flag expires or an
// operator removes it. docs and NOTES record the trade-off.
const maxFlaggedPerPrefix = 256

// wideFlagBits is the width of the flag a saturated /48 collapses into.
const wideFlagBits = 48

// FlagOutcome says what Flag did with a flag it was asked to record.
type FlagOutcome int

const (
	// FlagRefused: the table was full and nothing was stored. The source is
	// not flagged.
	FlagRefused FlagOutcome = iota
	// FlagStored: the source's own entry (IPv4 address or IPv6 /64) was
	// created or renewed.
	FlagStored
	// FlagStoredPrefix: the source's /48 held maxFlaggedPerPrefix flags, so
	// the whole /48 was flagged instead.
	FlagStoredPrefix
)

// Stored reports whether the source is now flagged.
func (o FlagOutcome) Stored() bool { return o != FlagRefused }

// FlagStore manages flagged IPs with optional Redis persistence.
type FlagStore struct {
	mu    sync.RWMutex
	flags map[string]*FlagEntry
	// order holds the keys of flags in the order they were last written. Every
	// flag gets the same TTL, so this is also expiry order, and lapsed flags
	// can be dropped from the front without sweeping the table (R6 V2-2).
	order *list.List
	elems map[string]*list.Element
	// perPrefix counts the /64 flags held under each IPv6 /48.
	perPrefix map[string]int
	limit     int
	ttl       time.Duration
	redis     *redisClient
	// refused counts automatic flags turned away because the table was full.
	refused atomic.Int64
}

// NewFlagStore creates a new flag store. If redisAddr is non-empty, it connects
// to Redis for persistence and loads existing flags.
func NewFlagStore(ttl time.Duration, redisAddr string) *FlagStore {
	fs, err := newFlagStore(ttl, redisAddr, "")
	if err != nil {
		log.Printf("bridge: %v; running memory-only", err)
	}
	return fs
}

// newFlagStore is NewFlagStore with a Redis password, and it reports a Redis
// that refuses the credentials instead of carrying on without one.
//
// A Redis that cannot be reached is an outage: the store runs from memory and
// reconnects when it can. A Redis that answers and refuses the bridge is a
// configuration error, and it used to look the same: one line at startup, a
// SET failure per flag after that, nothing stored, and every flagged address
// free again at the next restart (R2-BRG-8). The chart's own Redis requires a
// password the bridge had no way to send, so that was the default.
func newFlagStore(ttl time.Duration, redisAddr, redisPassword string) (*FlagStore, error) {
	fs := &FlagStore{
		flags:     make(map[string]*FlagEntry),
		order:     list.New(),
		elems:     make(map[string]*list.Element),
		perPrefix: make(map[string]int),
		limit:     maxFlaggedIPs,
		ttl:       ttl,
	}

	if redisAddr != "" {
		rc, err := newRedisClient(redisAddr, redisPassword)
		switch {
		case errors.Is(err, errRedisRefused):
			return fs, fmt.Errorf("redis at %s refused the bridge, so flags would not be persisted or shared: %w (set BRIDGE_REDIS_PASSWORD_FILE to the server's password)", redisAddr, err)
		case err != nil:
			log.Printf("bridge: redis connection failed, running memory-only until it answers: %v", err)
			fs.redis = rc
		default:
			fs.redis = rc
			// A server that requires a password accepts the connection and
			// says so only when asked to do something. This is the first
			// thing it is asked.
			var reply redisError
			if err := fs.loadFromRedis(); errors.As(err, &reply) && (reply.code() == "NOAUTH" || reply.code() == "NOPERM") {
				rc.Close()
				fs.redis = nil
				return fs, fmt.Errorf("redis at %s refused the bridge, so flags would not be persisted or shared: %w: %s (set BRIDGE_REDIS_PASSWORD_FILE to the server's password)", redisAddr, errRedisRefused, reply.code())
			}
		}
	}

	return fs, nil
}

// flagPrefix is the IPv6 /48 a /64 key is counted under, or "" for IPv4 and
// for a /48 key itself.
func flagPrefix(key string) string {
	p, err := netip.ParsePrefix(key)
	if err != nil || !p.Addr().Is6() || p.Bits() != 64 {
		return ""
	}
	wide, _ := p.Addr().Prefix(wideFlagBits)
	return wide.String()
}

// isWideKey reports whether key is a collapsed /48 flag.
func isWideKey(key string) bool {
	p, err := netip.ParsePrefix(key)
	return err == nil && p.Addr().Is6() && !p.Addr().Is4In6() && p.Bits() == wideFlagBits
}

// flagKey is the table key for what an operator or Redis names: sourceKey for
// an address or /64, the canonical masked form for a /48.
func flagKey(v string) string {
	v = strings.TrimSpace(v)
	if p, err := netip.ParsePrefix(v); err == nil && p.Addr().Is6() && !p.Addr().Is4In6() && p.Bits() == wideFlagBits {
		return p.Masked().String()
	}
	return sourceKey(v)
}

// hardLimit is the most entries automatic flags can ever occupy: the table's
// limit, plus one /48 entry per maxFlaggedPerPrefix /64 flags, which is the
// most collapsed /48s the table can be made to hold.
func (fs *FlagStore) hardLimit() int {
	return fs.limit + fs.limit/maxFlaggedPerPrefix + 1
}

// set writes entry under its key and marks it as the most recently written.
// Callers hold fs.mu.
func (fs *FlagStore) set(entry *FlagEntry) {
	if el, ok := fs.elems[entry.IP]; ok {
		fs.flags[entry.IP] = entry
		fs.order.MoveToBack(el)
		return
	}
	fs.flags[entry.IP] = entry
	fs.elems[entry.IP] = fs.order.PushBack(entry.IP)
	if prefix := flagPrefix(entry.IP); prefix != "" {
		fs.perPrefix[prefix]++
	}
}

// put records entry, replacing any flag for the same source, and says where it
// went. A new /64 whose /48 already holds maxFlaggedPerPrefix flags flags the
// /48 instead. A new source is refused when the table is full, unless manual
// is set; nothing is ever evicted to make room (see maxFlaggedIPs). Lapsed
// flags are dropped first, so a full table of stale entries never refuses
// anybody. Callers hold fs.mu.
func (fs *FlagStore) put(entry *FlagEntry, manual bool) (FlagOutcome, string) {
	if _, ok := fs.flags[entry.IP]; ok {
		fs.set(entry)
		return FlagStored, entry.IP
	}
	if manual {
		fs.set(entry)
		return FlagStored, entry.IP
	}
	if isWideKey(entry.IP) {
		// Only loadFromRedis gets here: a /48 flag a replica collapsed.
		if len(fs.flags) >= fs.hardLimit() {
			fs.dropLapsed(time.Now())
		}
		if len(fs.flags) >= fs.hardLimit() {
			return FlagRefused, entry.IP
		}
		fs.set(entry)
		return FlagStoredPrefix, entry.IP
	}

	prefix := flagPrefix(entry.IP)
	saturated := func() bool { return prefix != "" && fs.perPrefix[prefix] >= maxFlaggedPerPrefix }
	if len(fs.flags) >= fs.limit || saturated() {
		fs.dropLapsed(time.Now())
	}
	if saturated() {
		wide := *entry
		wide.IP = prefix
		if _, ok := fs.flags[prefix]; !ok && len(fs.flags) >= fs.hardLimit() {
			return FlagRefused, prefix
		}
		fs.set(&wide)
		return FlagStoredPrefix, prefix
	}
	if len(fs.flags) >= fs.limit {
		return FlagRefused, entry.IP
	}
	fs.set(entry)
	return FlagStored, entry.IP
}

// dropLapsed removes lapsed flags from the front of the write order and stops
// at the first live one. It touches only what has expired, so a refused flag
// costs O(1) under the lock rather than a sweep of the table. Reap still
// sweeps everything on the reaper's tick. Callers hold fs.mu.
func (fs *FlagStore) dropLapsed(now time.Time) {
	for el := fs.order.Front(); el != nil; el = fs.order.Front() {
		key := el.Value.(string)
		entry, ok := fs.flags[key]
		if ok && now.Before(entry.ExpiresAt) {
			return
		}
		fs.drop(key)
	}
}

// dropExpired removes every lapsed flag. Callers hold fs.mu.
func (fs *FlagStore) dropExpired(now time.Time) {
	for ip, entry := range fs.flags {
		if !now.Before(entry.ExpiresAt) {
			fs.drop(ip)
		}
	}
}

// drop removes a source from the table. Callers hold fs.mu.
func (fs *FlagStore) drop(ip string) {
	if el, ok := fs.elems[ip]; ok {
		fs.order.Remove(el)
		delete(fs.elems, ip)
	}
	if _, ok := fs.flags[ip]; !ok {
		return
	}
	delete(fs.flags, ip)
	if prefix := flagPrefix(ip); prefix != "" {
		if fs.perPrefix[prefix] <= 1 {
			delete(fs.perPrefix, prefix)
		} else {
			fs.perPrefix[prefix]--
		}
	}
}

// Flag marks a source as flagged. It reports false when the flag was refused
// because the table is full.
func (fs *FlagStore) Flag(ip, reason string, score int) bool {
	o, _ := fs.FlagAuto(ip, reason, score)
	return o.Stored()
}

// FlagAuto is Flag for the request path: it says whether the flag was stored
// for the source itself, for its whole /48, or refused, and names the key that
// now holds it (an address, a /64 or a /48), so the caller logs and reports
// what actually happened.
func (fs *FlagStore) FlagAuto(ip, reason string, score int) (FlagOutcome, string) {
	return fs.flag(ip, reason, score, false)
}

// FlagManual is Flag for an operator's flag, which the cap does not refuse.
func (fs *FlagStore) FlagManual(ip, reason string) {
	fs.flag(ip, reason, 100, true)
}

// flag stores the flag under the lock and writes Redis outside it. IsFlagged
// takes the lock on every request, so holding it across a network call let a
// Redis that stopped answering freeze the bridge for every client.
func (fs *FlagStore) flag(ip, reason string, score int, manual bool) (FlagOutcome, string) {
	ip = sourceKey(ip)

	now := time.Now()
	entry := &FlagEntry{
		IP:        ip,
		Reason:    reason,
		Score:     score,
		FlaggedAt: now,
		ExpiresAt: now.Add(fs.ttl),
	}
	fs.mu.Lock()
	outcome, netKey := fs.put(entry, manual)
	fs.mu.Unlock()
	switch outcome {
	case FlagRefused:
		if n := fs.refused.Add(1); n == 1 || n%1000 == 0 {
			log.Printf("bridge: flag table full, refused a flag for %s (%d refused so far); no existing flag was evicted", obfuscatedIP(netKey), n) // #nosec G706 -- masked network, never a full address
		}
		return outcome, netKey
	case FlagStoredPrefix:
		log.Printf("bridge: %s holds %d flagged /64s; flagged the whole /48 reason=%q", obfuscatedIP(netKey), maxFlaggedPerPrefix, reason) // #nosec G706 -- masked network, reason quoted
	case FlagStored:
		// The source's own key holds the flag: nothing to say beyond the caller's line.
	}

	if fs.redis != nil {
		val := encodeFlagValue(reason, score, now)
		if err := fs.redis.Set("bridge:flag:"+netKey, val, fs.ttl); err != nil {
			log.Printf("bridge: redis SET failed for %s: %v", obfuscatedIP(netKey), err) // #nosec G706 -- masked network, never a full address
		}
	}
	return outcome, netKey
}

// Refused reports how many automatic flags the cap has turned away.
func (fs *FlagStore) Refused() int64 {
	return fs.refused.Load()
}

// Unflag removes a flag. ip may be an address, its /64, or a collapsed /48.
// For an address or /64 the /48 flag covering it, if any, goes too: an unflag
// that left the address in the honeypot would do nothing. While the /48 still
// holds maxFlaggedPerPrefix live /64 flags, the next flag earned from it
// collapses it again.
//
// Redis keys an older bridge wrote under a full IPv6 address are removed with
// the /64 they now belong to; otherwise the next restart, or another replica,
// would read the flag back (R6 V2-6).
func (fs *FlagStore) Unflag(ip string) bool {
	key := flagKey(ip)
	fs.mu.Lock()
	var removed []string
	if _, ok := fs.flags[key]; ok {
		removed = append(removed, key)
	}
	if wide := flagPrefix(key); wide != "" {
		if _, ok := fs.flags[wide]; ok {
			removed = append(removed, wide)
		}
	}
	for _, netKey := range removed {
		fs.drop(netKey)
	}
	fs.mu.Unlock()

	// Redis outside the lock, as in flag.
	if fs.redis != nil {
		for _, netKey := range removed {
			if err := fs.redis.Del("bridge:flag:" + netKey); err != nil {
				log.Printf("bridge: redis DEL failed for %s: %v", obfuscatedIP(netKey), err) // #nosec G706 -- masked network, never a full address
			}
		}
		if flagPrefix(key) != "" {
			fs.dropLegacyKeys(key)
		}
	}
	return len(removed) > 0
}

// dropLegacyKeys deletes Redis keys an older bridge wrote under a full IPv6
// address inside the /64 key. It touches Redis only, never the table.
func (fs *FlagStore) dropLegacyKeys(netKey string) {
	keys, err := fs.redis.Scan("bridge:flag:*", fs.hardLimit())
	if err != nil {
		log.Printf("bridge: redis SCAN failed while removing older flags for %s: %v", obfuscatedIP(netKey), err) // #nosec G706 -- masked network, never a full address
		return
	}
	for _, k := range keys {
		name := strings.TrimPrefix(k, "bridge:flag:")
		if name == netKey || !isLegacyKey(name) || sourceKey(name) != netKey {
			continue
		}
		if err := fs.redis.Del(k); err != nil {
			log.Printf("bridge: redis DEL failed for %s: %v", obfuscatedIP(netKey), err) // #nosec G706 -- masked network, never a full address
		}
	}
}

// isLegacyKey reports whether a Redis key name is a full IPv6 address, the
// form flags were stored under before they were keyed on the /64.
func isLegacyKey(name string) bool {
	a, err := netip.ParseAddr(name)
	return err == nil && a.Is6() && !a.Is4In6()
}

// IsFlagged checks if an IP is currently flagged (memory-only, zero-latency).
// An IPv6 source is flagged when its /64 is, or when its /48 was collapsed
// into one flag.
func (fs *FlagStore) IsFlagged(ip string) bool {
	ip = sourceKey(ip)
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	now := time.Now()
	if entry, ok := fs.flags[ip]; ok && now.Before(entry.ExpiresAt) {
		return true
	}
	if wide := flagPrefix(ip); wide != "" {
		if entry, ok := fs.flags[wide]; ok && now.Before(entry.ExpiresAt) {
			return true
		}
	}
	return false
}

// List returns all currently flagged IPs.
func (fs *FlagStore) List() []FlagEntry {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	now := time.Now()
	var entries []FlagEntry
	for _, e := range fs.flags {
		if now.Before(e.ExpiresAt) {
			entries = append(entries, *e)
		}
	}
	return entries
}

// Reap removes expired entries.
func (fs *FlagStore) Reap() {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.dropExpired(time.Now())
}

// Close shuts down the Redis connection if active.
func (fs *FlagStore) Close() {
	if fs.redis != nil {
		fs.redis.Close()
	}
}

// encodeFlagValue writes reason|score|timestamp. The parser splits from the
// right so a pipe inside the reason (a legal URL path character, used by
// decoy reasons) cannot shift the score or timestamp.
func encodeFlagValue(reason string, score int, at time.Time) string {
	return fmt.Sprintf("%s|%d|%s", reason, score, at.Format(time.RFC3339))
}

// parseFlagValue reads both new rows and the historical three-field form.
// ok is false when the value does not have two separators; an unparseable
// timestamp still returns ok so the caller can drop it as expired, matching
// the previous fail-closed behavior.
func parseFlagValue(val string) (reason string, score int, flaggedAt time.Time, ok bool) {
	tsSep := strings.LastIndex(val, "|")
	if tsSep < 1 {
		return "", 0, time.Time{}, false
	}
	scoreSep := strings.LastIndex(val[:tsSep], "|")
	if scoreSep < 0 {
		return "", 0, time.Time{}, false
	}
	reason = val[:scoreSep]
	fmt.Sscanf(val[scoreSep+1:tsSep], "%d", &score) // #nosec G104 -- parse failure leaves score=0
	flaggedAt, _ = time.Parse(time.RFC3339, val[tsSep+1:])
	return reason, score, flaggedAt, true
}

// loadFromRedis restores flags written by an earlier run or another replica.
//
// What it accepts is bounded on every axis the table is: at most limit keys
// are read, a key that is not an address is skipped, and a reason longer than
// anything Flag would have stored is cut. Redis is shared, and before the table
// had a limit it was also where an attacker's ninety thousand flags waited to
// be loaded into the next process.
//
// A flag an earlier version stored under a full IPv6 address is moved to its
// /64 key (SET the new key, DEL the old one), so an operator's later unflag of
// the /64 cannot be undone by the old key at the next restart (R6 V2-6).
func (fs *FlagStore) loadFromRedis() error {
	keys, err := fs.redis.Scan("bridge:flag:*", fs.hardLimit())
	if err != nil {
		log.Printf("bridge: redis SCAN failed: %v", err)
		return err
	}

	var entries []*FlagEntry
	var legacy []string
	for _, key := range keys {
		name := strings.TrimPrefix(key, "bridge:flag:")
		if _, err := netip.ParsePrefix(name); err != nil && net.ParseIP(name) == nil {
			continue
		}
		ip := flagKey(name)
		val, err := fs.redis.Get(key)
		if err != nil {
			continue
		}
		if isLegacyKey(name) {
			legacy = append(legacy, key)
		}

		reason, score, flaggedAt, ok := parseFlagValue(val)
		if !ok {
			continue
		}
		if len(reason) > maxStoredReasonLen {
			reason = reason[:maxStoredReasonLen]
		}

		entry := &FlagEntry{
			IP:        ip,
			Reason:    reason,
			Score:     score,
			FlaggedAt: flaggedAt,
			ExpiresAt: flaggedAt.Add(fs.ttl),
		}
		if time.Now().Before(entry.ExpiresAt) {
			entries = append(entries, entry)
		}
	}

	// Oldest first: when more were stored than the table now admits, the
	// flags that were there first are the ones kept. This is also the order
	// dropLapsed relies on. Two stored keys can name one source (a legacy
	// spelling and the current one); every entry has the same TTL, so in this
	// order the later of the two never expires before the earlier and replaces
	// it. The table is empty here: newFlagStore is the only caller.
	sort.Slice(entries, func(i, j int) bool { return entries[i].FlaggedAt.Before(entries[j].FlaggedAt) })
	for _, entry := range entries {
		fs.put(entry, false)
	}

	for _, key := range legacy {
		ip := sourceKey(strings.TrimPrefix(key, "bridge:flag:"))
		if entry, ok := fs.flags[ip]; ok {
			if left := time.Until(entry.ExpiresAt); left >= time.Second {
				if err := fs.redis.Set("bridge:flag:"+ip, encodeFlagValue(entry.Reason, entry.Score, entry.FlaggedAt), left); err != nil {
					log.Printf("bridge: redis SET failed while moving an older flag for %s: %v", obfuscatedIP(ip), err) // #nosec G706 -- masked network, never a full address
					continue
				}
			}
		}
		if err := fs.redis.Del(key); err != nil {
			log.Printf("bridge: redis DEL failed while moving an older flag for %s: %v", obfuscatedIP(ip), err) // #nosec G706 -- masked network, never a full address
		}
	}

	if len(entries) > 0 {
		log.Printf("bridge: loaded %d flags from Redis", len(entries))
	}
	return nil
}

// maxStoredReasonLen is the longest reason accepted back from Redis: the
// operator's own reason for a manual flag is not capped on the way in, a decoy
// reason is "decoy:" plus maxFlagReasonLen, and nothing legitimate is longer
// than this.
const maxStoredReasonLen = 256

// errRedisRefused marks a Redis that answered and would not serve the bridge:
// a wrong or missing password, or an ACL that denies it.
var errRedisRefused = errors.New("redis refused the connection's credentials")

// Minimal inline RESP2 Redis client — AUTH, GET, SET (with EX), DEL, SCAN only.

type redisClient struct {
	addr     string
	password string

	// timeout bounds one command; redisIOTimeout unless a test shortens it.
	timeout time.Duration
	conn    net.Conn
	closed  bool
	mu      sync.Mutex
	r       *bufio.Reader
	// dialFailedAt is when the last dial failed, zero after one that worked. It
	// spaces reconnection attempts while Redis is away, so a flag raised on the
	// request path does not wait out a dial timeout each time.
	dialFailedAt time.Time
}

// redisRedialEvery is the shortest interval between a failed dial and the next.
// A connection that dies after a good dial is redialled by the next call at once.
const redisRedialEvery = 5 * time.Second

// redisIOTimeout bounds one command. It is on the request path of whoever just
// tripped a flag (outside the table lock), and Redis here is only persistence:
// the flag has already taken effect in memory.
const redisIOTimeout = 3 * time.Second

// newRedisClient dials addr and authenticates. The client is returned even
// when the dial fails, so that it can reconnect later; it is nil only when the
// server refused the credentials, which retrying cannot fix.
func newRedisClient(addr, password string) (*redisClient, error) {
	rc := &redisClient{addr: addr, password: password, timeout: redisIOTimeout}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if err := rc.dial(); err != nil {
		if errors.Is(err, errRedisRefused) {
			return nil, err
		}
		return rc, err
	}
	return rc, nil
}

// dial opens the connection and authenticates, and records a failure for the
// redial spacing in do. Callers hold rc.mu.
func (rc *redisClient) dial() error {
	err := rc.connect()
	if err != nil {
		rc.dialFailedAt = time.Now()
	} else {
		rc.dialFailedAt = time.Time{}
	}
	return err
}

// connect is dial without the bookkeeping. Callers hold rc.mu.
func (rc *redisClient) connect() error {
	conn, err := net.DialTimeout("tcp", rc.addr, 5*time.Second)
	if err != nil {
		return err
	}
	rc.conn, rc.r = conn, bufio.NewReader(conn)

	if rc.password == "" {
		return nil
	}
	if _, err := rc.roundTrip("AUTH", rc.password); err != nil {
		var reply redisError
		switch {
		case !errors.As(err, &reply):
			rc.drop()
			return err
		case reply.code() == "WRONGPASS" || strings.Contains(string(reply), "invalid password"):
			rc.drop()
			return fmt.Errorf("%w: %s", errRedisRefused, reply.code())
		default:
			// A server with no password set answers AUTH with an error and
			// serves the connection anyway.
			log.Printf("bridge: redis did not accept AUTH (%s); continuing without it", reply.code())
		}
	}
	return nil
}

// drop closes a connection whose state is no longer known. Callers hold rc.mu.
func (rc *redisClient) drop() {
	if rc.conn != nil {
		rc.conn.Close() // #nosec G104 -- best-effort close
	}
	rc.conn, rc.r = nil, nil
}

// redisError is an error reply from the server, as opposed to a failure of the
// connection.
type redisError string

func (e redisError) Error() string { return "redis: " + string(e) }

// code is the first word of the reply (NOAUTH, WRONGPASS, ERR). The prose
// after it is dropped from anything logged at startup: on some servers it
// repeats what the client sent.
func (e redisError) code() string {
	if i := strings.IndexByte(string(e), ' '); i > 0 {
		return string(e)[:i]
	}
	return string(e)
}

func (rc *redisClient) Close() {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.closed = true
	rc.drop()
}

// do runs one command on the connection it has, dialing first when there is
// none, unless the last dial failed less than redisRedialEvery ago. A command
// that fails on a dead connection drops it and fails; the next call redials. The
// client used to hold the one connection it was born with, so after a Redis
// restart every SET failed until the bridge itself was restarted, which
// silently ended persistence. Redialling on the next call is enough to end
// that, and it keeps one call to at most one dial or one redisIOTimeout on the
// request path that raised the flag, where an in-call retry would add a dial
// and a second command.
func (rc *redisClient) do(args ...string) (string, error) {
	rc.mu.Lock()
	defer rc.mu.Unlock()

	if rc.closed {
		return "", errors.New("redis: client is closed")
	}
	if rc.conn == nil {
		if !rc.dialFailedAt.IsZero() && time.Since(rc.dialFailedAt) < redisRedialEvery {
			return "", errors.New("redis: not connected")
		}
		if err := rc.dial(); err != nil {
			return "", err
		}
	}
	// roundTrip drops the connection on anything but an error reply.
	return rc.roundTrip(args...)
}

// roundTrip writes one command and reads its reply. Callers hold rc.mu.
func (rc *redisClient) roundTrip(args ...string) (string, error) {
	// Build RESP array
	cmd := fmt.Sprintf("*%d\r\n", len(args))
	for _, arg := range args {
		cmd += fmt.Sprintf("$%d\r\n%s\r\n", len(arg), arg)
	}

	if err := rc.conn.SetDeadline(time.Now().Add(rc.timeout)); err != nil {
		rc.drop()
		return "", err
	}
	if _, err := rc.conn.Write([]byte(cmd)); err != nil {
		rc.drop()
		return "", err
	}

	// Anything but an error reply drops the connection, because a reply that
	// timed out can still arrive and would answer the next command: a flag read
	// back wrong, for good, is worse than a reconnect.
	reply, err := rc.readReply()
	var replyErr redisError
	if err != nil && !errors.As(err, &replyErr) {
		rc.drop()
	}
	return reply, err
}

func (rc *redisClient) readReply() (string, error) {
	line, err := rc.r.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("redis: empty reply line")
	}

	switch line[0] {
	case '+': // Simple string
		return line[1:], nil
	case '-': // Error
		return "", redisError(line[1:])
	case ':': // Integer
		return line[1:], nil
	case '$': // Bulk string
		n := 0
		fmt.Sscanf(line[1:], "%d", &n) // #nosec G104 -- parse failure leaves n=0, handled below
		if n < 0 {
			return "", nil
		}
		if n > 10*1024*1024 { // 10 MB max
			return "", fmt.Errorf("redis: bulk string too large: %d", n)
		}
		buf := make([]byte, n+2)
		_, err := readFull(rc.r, buf)
		if err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	case '*': // Array
		n := 0
		fmt.Sscanf(line[1:], "%d", &n) // #nosec G104 -- parse failure leaves n=0, handled below
		if n < 0 {
			return "", nil
		}
		if n > 10000 {
			return "", fmt.Errorf("redis: array too large: %d", n)
		}
		var parts []string
		for i := 0; i < n; i++ {
			part, err := rc.readReply()
			if err != nil {
				return "", err
			}
			parts = append(parts, part)
		}
		return strings.Join(parts, "\n"), nil
	default:
		return "", fmt.Errorf("redis: unexpected reply type: %c", line[0])
	}
}

func readFull(r *bufio.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		nn, err := r.Read(buf[n:])
		n += nn
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func (rc *redisClient) Get(key string) (string, error) {
	return rc.do("GET", key)
}

func (rc *redisClient) Set(key, value string, ttl time.Duration) error {
	_, err := rc.do("SET", key, value, "EX", fmt.Sprintf("%d", int(ttl.Seconds())))
	return err
}

func (rc *redisClient) Del(key string) error {
	_, err := rc.do("DEL", key)
	return err
}

// Scan returns up to limit keys matching pattern.
func (rc *redisClient) Scan(pattern string, limit int) ([]string, error) {
	var keys []string
	cursor := "0"
	for {
		reply, err := rc.do("SCAN", cursor, "MATCH", pattern, "COUNT", "100")
		if err != nil {
			return nil, err
		}
		parts := strings.SplitN(reply, "\n", 2)
		cursor = parts[0]
		if len(parts) >= 2 {
			if parts[1] != "" {
				for _, k := range strings.Split(parts[1], "\n") {
					if k != "" {
						keys = append(keys, k)
					}
				}
			}
		}
		if cursor == "0" || len(keys) >= limit {
			break
		}
	}
	if len(keys) > limit {
		keys = keys[:limit]
	}
	return keys, nil
}
