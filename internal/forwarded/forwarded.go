// Package forwarded resolves the client address of a proxied request.
//
// It is the one implementation of the trusted-proxy walk. The vault
// (internal/middleware.ClientIP) and the honeypot bridge (cmd/bridge) used to
// carry a copy each, and the copies disagreed: on a rightmost entry of
// "ip:port" the bridge fell back to the proxy's own address, so every client
// behind such a proxy was one bridge identity and one decoy hit flagged all of
// them, while the vault resolved the client; on a rightmost entry that is not
// an address at all the bridge stopped and the vault walked on. Two hops that
// answer "who is the client" differently is how a flag, a rate bucket and an
// audit row end up naming three different parties.
//
// The package imports the standard library only, so cmd/bridge can link it
// without taking on anything else under internal/.
package forwarded

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// MaxHops caps the right-to-left walk over X-Forwarded-For. Thirty-two is
// more hops than any real path has and bounds a header-sized walk to a
// constant.
const MaxHops = 32

// Headers are the request headers a proxy uses to pass on the address of the
// client it accepted the connection from. A request that carries one arrived
// through a proxy, or wants to look as though it did.
var Headers = []string{"X-Forwarded-For", "X-Real-IP", "Forwarded"}

// Resolver holds what a hop has been told about the proxies in front of it.
type Resolver struct {
	// Trusted is the set of peers whose forwarding headers are believed.
	// Empty means no header is ever read.
	Trusted []*net.IPNet
	// RealIPHeader names a single-address header the trusted proxy sets
	// (CF-Connecting-IP, X-Real-IP). Empty disables it.
	RealIPHeader string
}

// ParseTrusted turns one configured entry, a CIDR or a bare address, into a
// network.
//
// It is the one parser for a trusted-proxy entry: the matcher, the env syntax
// check and the production guard against over-wide ranges all call it, so
// they cannot disagree about what an entry means (R6 V2-4). It used to be
// net.ParseCIDR, which reads a prefix length with leading zeros ("/00",
// "/096") while the guard's netip.ParsePrefix refused it and so passed it as
// "not wide": 0.0.0.0/00 trusted everyone. See ParseTrustedPrefix.
func ParseTrusted(entry string) (*net.IPNet, error) {
	p, err := ParseTrustedPrefix(entry)
	if err != nil {
		return nil, err
	}
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}, nil
}

// ParseTrustedPrefix parses a trusted-proxy entry with net/netip, which
// refuses a non-canonical prefix length ("/08", "/096"), an IPv4 octet with a
// leading zero and a zone. A bare address is a /32 or /128. An IPv4-mapped
// IPv6 entry of /96 or longer is returned as the IPv4 range it maps
// (::ffff:10.0.0.0/104 is 10.0.0.0/8), which is how the matcher treats it:
// a mapped client address is matched as IPv4. The result is masked.
func ParseTrustedPrefix(entry string) (netip.Prefix, error) {
	entry = strings.TrimSpace(entry)
	var p netip.Prefix
	if strings.Contains(entry, "/") {
		var err error
		if p, err = netip.ParsePrefix(entry); err != nil {
			return netip.Prefix{}, err
		}
	} else {
		a, err := netip.ParseAddr(entry)
		if err != nil {
			return netip.Prefix{}, err
		}
		if a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("netip.ParseAddr(%q): an address with a zone is not a trusted proxy", entry)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// WideTrustedPrefix reports whether a trusted-proxy prefix, as returned by
// ParseTrustedPrefix, covers more than an IPv4 /8 or an IPv6 /32. Such a range
// is not a proxy hop: every client inside it could name any address in a
// forwarding header, and with 0.0.0.0/0 or ::/0 that is every client. The
// vault's production guard and the bridge's BRIDGE_TRUSTED_PROXIES check both
// call it, and the chart's vault.trustedProxyProblem renders the same verdict.
func WideTrustedPrefix(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 8
	}
	// A prefix of /96 or shorter that holds the IPv4-mapped block trusts every
	// IPv4 client, however long it looks. (A mapped entry of /96 or longer
	// came back from the parser as IPv4.)
	if p.Bits() <= 96 && p.Contains(netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff})) {
		return true
	}
	return p.Bits() < 32
}

// IsTrusted reports whether ipStr is an address inside the trusted set.
func (rs Resolver) IsTrusted(ipStr string) bool {
	if len(rs.Trusted) == 0 {
		return false
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, cidr := range rs.Trusted {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP extracts the client IP from a request, respecting forwarding
// headers only when the direct connection comes from a trusted proxy.
// When Trusted is empty, no header is trusted and RemoteAddr is used.
// When Trusted is set and the remote address is trusted, the rightmost
// non-trusted IP from X-Forwarded-For is returned.
// Every header-derived value is validated with net.ParseIP; anything that is not
// an IP is discarded and the next candidate (ultimately RemoteAddr) is used.
func (rs Resolver) ClientIP(r *http.Request) string {
	remoteIP := StripPort(r.RemoteAddr)

	// If no trusted proxies configured, never trust XFF
	if len(rs.Trusted) == 0 {
		return remoteIP
	}

	// Only trust proxy headers if the direct connection is from a trusted proxy
	if !rs.IsTrusted(remoteIP) {
		return remoteIP
	}

	// Prefer the configured real IP header (e.g. CF-Connecting-IP, X-Real-IP)
	// when set — it's a single authoritative IP from the trusted proxy.
	//
	// The header may itself be comma-joined or repeated: the embedded profile
	// configures REAL_IP_HEADER=X-Forwarded-For, and a misconfigured upstream
	// APPENDS rather than overwrites, so a client-supplied prefix arrives ahead
	// of the address the proxy wrote. It therefore gets the same right-to-left
	// walk as X-Forwarded-For, otherwise the whole "spoofed, 10.0.0.5" string
	// becomes the rate-limit bucket key, the fingerprint IP and the audit ip
	// column, and an attacker mints a fresh bucket per request.
	if rs.RealIPHeader != "" {
		if ip := rs.walk(r.Header.Values(rs.RealIPHeader)); ip != "" {
			return ip
		}
	}

	if ip := rs.walk(r.Header.Values("X-Forwarded-For")); ip != "" {
		return ip
	}
	return remoteIP
}

// walk reads a forwarded-for list right to left and returns the first address
// that is not a trusted proxy, or "" when the list does not name one.
//
// Every field line is read, not just the first. Header.Get returns the FIRST
// line only, so a peer that appends X-Forwarded-For as a separate line rather
// than comma-joining it left this walk reading the client's own line and
// dropping the real appended hop, which is leftmost trust reopened. nginx,
// ALB and Cloudflare comma-join; not every proxy does.
//
// Capped at MaxHops. MaxHeaderBytes is 1 MiB, so "203.0.113.1, " repeated is
// ~70k hops, each one a ParseIP plus a walk of the trusted proxy list, on top
// of the 1 MiB allocation — per request, before the handler runs.
//
// An entry is accepted with a port or in brackets, because some proxies write
// "ip:port". An entry that is not an address at all ends the walk: everything
// to its left was written before the hop that produced it, and reading on
// would hand the answer to whoever wrote that. The caller falls back to the
// peer, which is the answer for an untrusted header everywhere else.
func (rs Resolver) walk(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	parts := strings.Split(strings.Join(lines, ","), ",")
	truncated := len(parts) > MaxHops
	if truncated {
		parts = parts[len(parts)-MaxHops:]
	}
	for i := len(parts) - 1; i >= 0; i-- {
		if strings.TrimSpace(parts[i]) == "" {
			continue
		}
		ip := NormalizeIP(parts[i])
		if ip == "" {
			return ""
		}
		if !rs.IsTrusted(ip) {
			return ip
		}
	}

	// All entries are trusted proxies — use the leftmost, which is the
	// closest thing to the origin the header offers.
	//
	// Not when the header was truncated, though: parts[0] is then whatever
	// happened to land at the cap boundary, not the leftmost the client sent,
	// and a caller who pads their header past MaxHops would get to choose
	// which of their own entries becomes the bucket key.
	if truncated {
		return ""
	}
	return NormalizeIP(parts[0])
}

// NormalizeIP validates a proxy-supplied address and returns it in canonical
// textual form, or "" when it is not an IP at all. Accepts surrounding
// whitespace, an appended port and bracketed IPv6. Canonicalising matters
// because the result is a rate-limit bucket key: without it "::1" and
// "0:0:0:0:0:0:0:1" would be two different buckets for one client.
func NormalizeIP(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = strings.TrimSpace(host)
	}
	v = strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
	ip := net.ParseIP(v)
	if ip == nil {
		return ""
	}
	return ip.String()
}

// Last returns the rightmost non-empty element of a possibly comma-joined
// header value, validated as an IP ("" if it does not parse). Rightmost, because
// a proxy appends the peer address it observed, so everything to the left of it
// is attacker-supplied.
func Last(value string) string {
	parts := strings.Split(value, ",")
	if len(parts) > MaxHops {
		parts = parts[len(parts)-MaxHops:]
	}
	for i := len(parts) - 1; i >= 0; i-- {
		if strings.TrimSpace(parts[i]) == "" {
			continue
		}
		return NormalizeIP(parts[i])
	}
	return ""
}

// StripPort returns the host part of a host:port address, or the address
// unchanged when it has no port.
func StripPort(addr string) string {
	// Handle IPv6 addresses like [::1]:8080
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// Carried reports the first forwarding header present on r, or "".
func Carried(r *http.Request) string {
	for _, h := range Headers {
		if len(r.Header.Values(h)) > 0 {
			return h
		}
	}
	return ""
}
