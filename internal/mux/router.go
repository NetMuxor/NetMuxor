package mux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"netmuxor/internal/config"
)

// Dialer abstracts dialing a connection on a target network (tsnet.Server.Dial or net.Dialer.DialContext).
type Dialer interface {
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
}

// DialFunc adapts a function to the Dialer interface.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f DialFunc) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

// Sentinel routing errors, so proxies can map them to protocol replies.
var (
	// ErrNoRoute means no network matched and fallback=reject.
	ErrNoRoute = errors.New("no network route matches host")
	// ErrNetworkUnavailable means every matching network is in a state
	// where dialing cannot succeed (e.g. NeedsLogin), so the dial was
	// failed fast instead of hanging until a timeout.
	ErrNetworkUnavailable = errors.New("matching network is not running")
)

// RouteSource records where a route came from.
type RouteSource string

const (
	SourceConfig     RouteSource = "config"
	SourceDiscovered RouteSource = "discovered"
	SourceDirect     RouteSource = "direct"
)

// DiscoveredRoutes are routes learned from a node's live status:
// its MagicDNS suffix, exact peer/extra-record hostnames, peer IPs
// (as host prefixes), and primary subnet routes.
type DiscoveredRoutes struct {
	Domains []string
	Hosts   []string
	CIDRs   []netip.Prefix
	// HostIPs maps exact hostnames (full and short) to their known
	// addresses, so the DNS mux can synthesize A/AAAA answers without
	// depending on MagicDNS being enabled on that network.
	HostIPs map[string][]netip.Addr
}

// NetworkHealth is the router's view of one network's backend state.
type NetworkHealth struct {
	// State is the tsnet backend state ("Running", "NeedsLogin", ...).
	// Empty means unknown, which is treated as dialable.
	State   string
	AuthURL string
}

// dialable reports whether a dial attempt is worth making. Only states
// that cannot possibly succeed are excluded; Starting/unknown dials and
// lets tsnet queue or fail on its own.
func (h NetworkHealth) dialable() bool {
	switch h.State {
	case "NeedsLogin", "NeedsMachineAuth", "Stopped", "NoState":
		return false
	default:
		return true
	}
}

type routeRule struct {
	kind        string // "domain", "host", or "cidr"
	domain      string // for kind domain/host
	prefix      netip.Prefix
	network     string
	priority    int
	source      RouteSource
	specificity int // domain length, or prefix bits; higher wins
}

func (r routeRule) describe() string {
	switch r.kind {
	case "cidr":
		return r.prefix.String()
	case "host":
		return r.domain + " (exact host)"
	default:
		return "*." + r.domain
	}
}

// Candidate is one network that could serve a host, in preference order.
type Candidate struct {
	Network  string      `json:"network"`
	Rule     string      `json:"rule"`
	Source   RouteSource `json:"source"`
	Priority int         `json:"priority"`
	State    string      `json:"state,omitempty"`
	Dialable bool        `json:"dialable"`

	dialer      Dialer
	specificity int
	kind        string
}

// Decision explains how a host would be routed.
type Decision struct {
	Host       string      `json:"host"`
	Network    string      `json:"network,omitempty"`
	Candidates []Candidate `json:"candidates,omitempty"`
	Fallback   string      `json:"fallback"`
	Note       string      `json:"note,omitempty"`
}

type routerState struct {
	networks []config.NetworkConfig
	dialers  map[string]Dialer
	rules    []routeRule // domain + host rules, best first
	cidr     []routeRule // best first
	health   map[string]NetworkHealth
	fallback string
	// hostIPs maps an exact hostname to the networks that know its
	// addresses, best (lowest priority) first.
	hostIPs map[string][]hostIPEntry
}

type hostIPEntry struct {
	network  string
	priority int
	ips      []netip.Addr
}

// Router resolves hostnames and IP addresses to a matching network
// Dialer. It is safe for concurrent use and supports live updates
// (config reload, discovered routes, health) via Update: proxies hold
// one Router for the daemon's lifetime while its table is swapped
// underneath them.
type Router struct {
	mu     sync.RWMutex
	state  *routerState
	direct Dialer
	// generation increments whenever the effective route table
	// actually changes (not on every refresh tick), so caches keyed
	// on routing decisions can invalidate precisely.
	generation  uint64
	fingerprint string
}

// NewRouter builds a Router from network configs, network dialers, and fallback mode ("direct" or "reject").
func NewRouter(networks []config.NetworkConfig, dialers map[string]Dialer, fallback string) (*Router, error) {
	sysDialer := &net.Dialer{Timeout: 15 * time.Second}
	r := &Router{direct: DialFunc(sysDialer.DialContext)}
	if err := r.Update(networks, dialers, nil, nil, fallback); err != nil {
		return nil, err
	}
	return r, nil
}

// Update atomically replaces the route table. discovered and health are
// keyed by network name and may be nil.
func (r *Router) Update(networks []config.NetworkConfig, dialers map[string]Dialer, discovered map[string]DiscoveredRoutes, health map[string]NetworkHealth, fallback string) error {
	if fallback == "" {
		fallback = config.FallbackDirect
	}
	if fallback != config.FallbackDirect && fallback != config.FallbackReject {
		return fmt.Errorf("invalid fallback mode %q", fallback)
	}

	st := &routerState{
		networks: append([]config.NetworkConfig(nil), networks...),
		dialers:  dialers,
		health:   health,
		fallback: fallback,
	}
	if st.health == nil {
		st.health = map[string]NetworkHealth{}
	}

	for _, n := range networks {
		if _, ok := dialers[n.Name]; !ok {
			return fmt.Errorf("missing dialer for network %q", n.Name)
		}
		for _, d := range n.Domains {
			norm := config.NormalizeDomain(d)
			if norm == "" {
				continue
			}
			st.rules = append(st.rules, routeRule{
				kind: "domain", domain: norm, network: n.Name,
				priority: n.Priority, source: SourceConfig, specificity: len(norm),
			})
		}
		for _, rawCIDR := range n.CIDRs {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
			if err != nil {
				return fmt.Errorf("network %q invalid CIDR %q: %w", n.Name, rawCIDR, err)
			}
			pfx = pfx.Masked()
			st.cidr = append(st.cidr, routeRule{
				kind: "cidr", prefix: pfx, network: n.Name,
				priority: n.Priority, source: SourceConfig, specificity: pfx.Bits(),
			})
		}

		disc := discovered[n.Name]
		for _, d := range disc.Domains {
			norm := config.NormalizeDomain(d)
			if norm == "" || config.ValidateDomain(norm) != nil {
				continue
			}
			st.rules = append(st.rules, routeRule{
				kind: "domain", domain: norm, network: n.Name,
				priority: n.Priority, source: SourceDiscovered, specificity: len(norm),
			})
		}
		for _, h := range disc.Hosts {
			norm := config.NormalizeDomain(h)
			if norm == "" || config.ValidateDomain(norm) != nil {
				continue
			}
			// Exact hosts outrank any suffix rule.
			st.rules = append(st.rules, routeRule{
				kind: "host", domain: norm, network: n.Name,
				priority: n.Priority, source: SourceDiscovered, specificity: len(norm) + 1000,
			})
		}
		for _, pfx := range disc.CIDRs {
			pfx = pfx.Masked()
			if pfx.Bits() == 0 {
				// A default route (exit node) must not capture all IP
				// traffic through the mux.
				continue
			}
			st.cidr = append(st.cidr, routeRule{
				kind: "cidr", prefix: pfx, network: n.Name,
				priority: n.Priority, source: SourceDiscovered, specificity: pfx.Bits(),
			})
		}
		for host, ips := range disc.HostIPs {
			norm := config.NormalizeDomain(host)
			if norm == "" || config.ValidateDomain(norm) != nil || len(ips) == 0 {
				continue
			}
			if st.hostIPs == nil {
				st.hostIPs = make(map[string][]hostIPEntry)
			}
			st.hostIPs[norm] = append(st.hostIPs[norm], hostIPEntry{
				network: n.Name, priority: n.Priority,
				ips: append([]netip.Addr(nil), ips...),
			})
		}
	}

	sortRules(st.rules)
	sortRules(st.cidr)
	for _, entries := range st.hostIPs {
		sort.SliceStable(entries, func(i, j int) bool {
			if entries[i].priority != entries[j].priority {
				return entries[i].priority < entries[j].priority
			}
			return entries[i].network < entries[j].network
		})
	}

	fp := st.fingerprint()
	r.mu.Lock()
	if fp != r.fingerprint {
		r.fingerprint = fp
		r.generation++
	}
	r.state = st
	r.mu.Unlock()
	return nil
}

// fingerprint is a deterministic digest of everything that affects a
// routing or DNS answer, used to detect real table changes.
func (st *routerState) fingerprint() string {
	var b strings.Builder
	b.WriteString(st.fallback)
	b.WriteByte(0)
	writeRules := func(rules []routeRule) {
		for _, rule := range rules {
			fmt.Fprintf(&b, "%s|%s|%s|%d|%s;", rule.kind, rule.domain, rule.prefix, rule.priority, rule.network)
		}
		b.WriteByte(0)
	}
	writeRules(st.rules)
	writeRules(st.cidr)
	hosts := make([]string, 0, len(st.hostIPs))
	for h := range st.hostIPs {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		for _, e := range st.hostIPs[h] {
			fmt.Fprintf(&b, "%s@%s/%d=", h, e.network, e.priority)
			for _, ip := range e.ips {
				b.WriteString(ip.String())
				b.WriteByte(',')
			}
			b.WriteByte(';')
		}
	}
	b.WriteByte(0)
	names := make([]string, 0, len(st.health))
	for name := range st.health {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&b, "%s=%s;", name, st.health[name].State)
	}
	return b.String()
}

// Generation returns a counter that increments whenever the effective
// route table changes. Caches of routing-dependent answers (DNS)
// compare it to avoid serving stale routes after a reload/refresh.
func (r *Router) Generation() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.generation
}

// LookupHostIPs returns the known addresses for an exact hostname
// (discovered peer/self/extra-record), preferring the lowest-priority
// network that is currently dialable. known is false when no network
// knows the host's addresses.
func (r *Router) LookupHostIPs(host string) (ips []netip.Addr, network string, known bool) {
	st, _ := r.snapshot()
	entries := st.hostIPs[config.NormalizeDomain(host)]
	if len(entries) == 0 {
		return nil, "", false
	}
	for _, e := range entries {
		if st.health[e.network].dialable() {
			return append([]netip.Addr(nil), e.ips...), e.network, true
		}
	}
	e := entries[0]
	return append([]netip.Addr(nil), e.ips...), e.network, true
}

// sortRules orders best-first: most specific, then config before
// discovered, then lower priority, then network name for determinism.
func sortRules(rules []routeRule) {
	sort.SliceStable(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
		if a.specificity != b.specificity {
			return a.specificity > b.specificity
		}
		if a.source != b.source {
			return a.source == SourceConfig
		}
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		return a.network < b.network
	})
}

// SetDirectDialer overrides the direct fallback dialer (useful for testing).
func (r *Router) SetDirectDialer(d Dialer) {
	r.mu.Lock()
	r.direct = d
	r.mu.Unlock()
}

func (r *Router) snapshot() (*routerState, Dialer) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.state, r.direct
}

// candidates returns every matching network in preference order.
func (st *routerState) candidates(host string) []Candidate {
	var out []Candidate
	seen := make(map[string]bool)
	add := func(rule routeRule) {
		if seen[rule.network] {
			return
		}
		seen[rule.network] = true
		h := st.health[rule.network]
		out = append(out, Candidate{
			Network: rule.network, Rule: rule.describe(), Source: rule.source,
			Priority: rule.priority, State: h.State, Dialable: h.dialable(),
			dialer: st.dialers[rule.network], specificity: rule.specificity, kind: rule.kind,
		})
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		for _, rule := range st.cidr {
			if rule.prefix.Contains(ip) {
				add(rule)
			}
		}
	} else {
		for _, rule := range st.rules {
			switch rule.kind {
			case "host":
				if host == rule.domain {
					add(rule)
				}
			default:
				if host == rule.domain || strings.HasSuffix(host, "."+rule.domain) {
					add(rule)
				}
			}
		}
	}
	return out
}

// Explain describes how hostOrAddr would be routed, without dialing.
func (r *Router) Explain(hostOrAddr string) Decision {
	st, _ := r.snapshot()
	host := extractHost(hostOrAddr)
	dec := Decision{Host: host, Fallback: st.fallback}
	if host == "" {
		dec.Note = "empty host"
		return dec
	}
	dec.Candidates = st.candidates(host)
	if len(dec.Candidates) > 0 {
		dec.Network = dec.Candidates[0].Network
		for _, c := range dec.Candidates {
			if c.Dialable {
				dec.Network = c.Network
				break
			}
		}
		if !dec.Candidates[0].Dialable && dec.Network == dec.Candidates[0].Network {
			dec.Note = fmt.Sprintf("network %q is %s; dials fail fast until it is running", dec.Network, stateOrUnknown(dec.Candidates[0].State))
		}
		return dec
	}
	if st.fallback == config.FallbackDirect {
		dec.Network = "direct"
		dec.Note = "no network matched; dials directly via the OS stack (primary tailscaled / internet)"
	} else {
		dec.Note = "no network matched; rejected (fallback=reject)"
	}
	return dec
}

func stateOrUnknown(s string) string {
	if s == "" {
		return "not running"
	}
	return s
}

// Resolve finds the preferred network name and Dialer for a host or IP
// (with or without :port).
func (r *Router) Resolve(hostOrAddr string) (string, Dialer, error) {
	st, direct := r.snapshot()
	host := extractHost(hostOrAddr)
	if host == "" {
		return "", nil, fmt.Errorf("empty host in %q", hostOrAddr)
	}
	cands := st.candidates(host)
	if len(cands) > 0 {
		for _, c := range cands {
			if c.Dialable {
				return c.Network, c.dialer, nil
			}
		}
		return cands[0].Network, cands[0].dialer, nil
	}
	if st.fallback == config.FallbackDirect {
		return "direct", direct, nil
	}
	return "", nil, fmt.Errorf("%w %q (fallback=reject)", ErrNoRoute, host)
}

// Dial resolves the target address's host and dials it through the
// matched network. When several networks claim the target with equal
// specificity (failover), a failed dial tries the next candidate.
// Networks known to be unable to dial (NeedsLogin, Stopped, ...) are
// skipped in favour of a healthy candidate, or fail fast with the
// state (and auth URL, when known) instead of hanging.
func (r *Router) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, _, err := r.DialVia(ctx, extractHost(addr), network, addr)
	return conn, err
}

// DialVia dials addr through the network that routeHost routes to.
// It differs from Dial when the address to dial is not the host being
// routed — e.g. the DNS mux forwards a query for db.hs1.internal to
// that network's MagicDNS resolver at 100.100.100.100:53. Failover,
// health skipping, and fallback semantics are identical to Dial, and
// the returned network name is the one that served the dial ("direct"
// for the fallback).
func (r *Router) DialVia(ctx context.Context, routeHost, network, addr string) (net.Conn, string, error) {
	st, direct := r.snapshot()
	host := extractHost(routeHost)
	if host == "" {
		return nil, "", fmt.Errorf("empty host in %q", routeHost)
	}
	cands := st.candidates(host)
	if len(cands) == 0 {
		if st.fallback == config.FallbackDirect {
			conn, err := direct.Dial(ctx, network, addr)
			if err != nil {
				return nil, "", fmt.Errorf("dial %s direct: %w", addr, err)
			}
			return conn, "direct", nil
		}
		return nil, "", fmt.Errorf("%w %q (fallback=reject)", ErrNoRoute, host)
	}

	// Failover is only safe among equally-specific claims: falling back
	// to a less-specific suffix could reach a different host entirely.
	topSpec := cands[0].specificity
	var lastErr error
	tried := 0
	for _, c := range cands {
		if c.specificity != topSpec {
			break
		}
		if !c.Dialable {
			continue
		}
		tried++
		conn, err := c.dialer.Dial(ctx, network, addr)
		if err == nil {
			return conn, c.Network, nil
		}
		lastErr = fmt.Errorf("dial %s via network %q: %w", addr, c.Network, err)
		if ctx.Err() != nil {
			return nil, "", lastErr
		}
	}
	if tried == 0 {
		c := cands[0]
		h := st.health[c.Network]
		err := fmt.Errorf("%w: network %q is %s", ErrNetworkUnavailable, c.Network, stateOrUnknown(c.State))
		if h.AuthURL != "" {
			err = fmt.Errorf("%w; authenticate at %s", err, h.AuthURL)
		}
		return nil, "", err
	}
	return nil, "", lastErr
}

// Fallback returns the current fallback mode.
func (r *Router) Fallback() string {
	st, _ := r.snapshot()
	return st.fallback
}

// GeneratePAC produces a Proxy Auto-Config (PAC) script routing
// configured and discovered domains, exact hosts, and CIDRs (IPv4 and
// IPv6) to httpProxyAddr. With fallback=reject, unmatched hosts are
// also sent to the proxy so the router can reject them, instead of
// silently going DIRECT.
func (r *Router) GeneratePAC(httpProxyAddr string) string {
	st, _ := r.snapshot()
	proxy := "PROXY " + httpProxyAddr
	var b strings.Builder
	b.WriteString("function FindProxyForURL(url, host) {\n")
	b.WriteString("  host = host.toLowerCase();\n")
	b.WriteString("  if (host.endsWith(\".\")) { host = host.slice(0, -1); }\n")
	b.WriteString("  var isIP4 = /^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host);\n")
	b.WriteString("  var isIP6 = host.indexOf(\":\") !== -1;\n")

	seen := make(map[string]bool)
	emit := func(cond string) {
		if seen[cond] {
			return
		}
		seen[cond] = true
		fmt.Fprintf(&b, "  if (%s) { return %q; }\n", cond, proxy)
	}
	for _, rule := range st.rules {
		if rule.kind == "host" {
			emit(fmt.Sprintf("host === %q", rule.domain))
		} else {
			emit(fmt.Sprintf("host === %q || dnsDomainIs(host, %q)", rule.domain, "."+rule.domain))
		}
	}
	hasV6 := false
	for _, rule := range st.cidr {
		if rule.prefix.Addr().Is4() {
			netIP, mask := ipv4Netmask(rule.prefix)
			// Guard isInNet to IP literals: on a hostname some browsers
			// resolve DNS first, leaking the query and stalling.
			emit(fmt.Sprintf("isIP4 && isInNet(host, %q, %q)", netIP, mask))
		} else {
			hasV6 = true
			emit(fmt.Sprintf("isIP6 && netmuxorIP6InNet(host, %q, %d)", rule.prefix.Addr().String(), rule.prefix.Bits()))
		}
	}
	if st.fallback == config.FallbackReject {
		fmt.Fprintf(&b, "  return %q;\n", proxy)
	} else {
		b.WriteString("  return \"DIRECT\";\n")
	}
	b.WriteString("}\n")
	if hasV6 {
		b.WriteString(pacIPv6Helper)
	}
	return b.String()
}

const pacIPv6Helper = `function netmuxorIP6Groups(s) {
  var halves = s.split("::");
  var head = halves[0] ? halves[0].split(":") : [];
  var tail = halves.length > 1 && halves[1] ? halves[1].split(":") : [];
  var groups = head.slice();
  while (groups.length + tail.length < 8) { groups.push("0"); }
  groups = groups.concat(tail);
  var out = [];
  for (var i = 0; i < 8; i++) { out.push(parseInt(groups[i] || "0", 16)); }
  return out;
}
function netmuxorIP6InNet(host, network, bits) {
  var h = netmuxorIP6Groups(host), n = netmuxorIP6Groups(network);
  for (var i = 0; i < 8; i++) {
    var remaining = bits - i * 16;
    if (remaining <= 0) { return true; }
    var mask = remaining >= 16 ? 0xffff : (0xffff << (16 - remaining)) & 0xffff;
    if ((h[i] & mask) !== (n[i] & mask)) { return false; }
  }
  return true;
}
`

func ipv4Netmask(pfx netip.Prefix) (string, string) {
	addr := pfx.Masked().Addr().As4()
	bits := pfx.Bits()
	var maskVal uint32
	if bits > 0 {
		maskVal = ^uint32(0) << (32 - bits)
	}
	mask := net.IPv4(byte(maskVal>>24), byte(maskVal>>16), byte(maskVal>>8), byte(maskVal)).String()
	ipStr := net.IPv4(addr[0], addr[1], addr[2], addr[3]).String()
	return ipStr, mask
}

func extractHost(hostOrAddr string) string {
	s := strings.TrimSpace(hostOrAddr)
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	return config.NormalizeDomain(s)
}
