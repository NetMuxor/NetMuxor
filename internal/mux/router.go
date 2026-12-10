package mux

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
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

type routeRule struct {
	domain  string
	network string
}

type cidrRule struct {
	prefix  netip.Prefix
	network string
}

// Router resolves hostnames and IP addresses to a matching network Dialer.
type Router struct {
	dialers   map[string]Dialer
	rules     []routeRule
	cidrRules []cidrRule
	fallback  string
	direct    Dialer
}

// NewRouter builds a Router from network configs, network dialers, and fallback mode ("direct" or "reject").
func NewRouter(networks []config.NetworkConfig, dialers map[string]Dialer, fallback string) (*Router, error) {
	if fallback == "" {
		fallback = config.FallbackDirect
	}
	if fallback != config.FallbackDirect && fallback != config.FallbackReject {
		return nil, fmt.Errorf("invalid fallback mode %q", fallback)
	}

	var rules []routeRule
	var cidrRules []cidrRule
	for _, n := range networks {
		if _, ok := dialers[n.Name]; !ok {
			return nil, fmt.Errorf("missing dialer for network %q", n.Name)
		}
		for _, d := range n.Domains {
			norm := config.NormalizeDomain(d)
			if norm == "" {
				continue
			}
			rules = append(rules, routeRule{
				domain:  norm,
				network: n.Name,
			})
		}
		for _, rawCIDR := range n.CIDRs {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
			if err != nil {
				return nil, fmt.Errorf("network %q invalid CIDR %q: %w", n.Name, rawCIDR, err)
			}
			cidrRules = append(cidrRules, cidrRule{
				prefix:  pfx.Masked(),
				network: n.Name,
			})
		}
	}

	// Sort longest domain first so most-specific suffix always wins.
	sort.Slice(rules, func(i, j int) bool {
		if len(rules[i].domain) != len(rules[j].domain) {
			return len(rules[i].domain) > len(rules[j].domain)
		}
		return rules[i].domain < rules[j].domain
	})

	// Sort longest prefix bits first so most-specific subnet always wins.
	sort.Slice(cidrRules, func(i, j int) bool {
		if cidrRules[i].prefix.Bits() != cidrRules[j].prefix.Bits() {
			return cidrRules[i].prefix.Bits() > cidrRules[j].prefix.Bits()
		}
		return cidrRules[i].prefix.String() < cidrRules[j].prefix.String()
	})

	sysDialer := &net.Dialer{Timeout: 15 * time.Second}
	return &Router{
		dialers:   dialers,
		rules:     rules,
		cidrRules: cidrRules,
		fallback:  fallback,
		direct:    DialFunc(sysDialer.DialContext),
	}, nil
}

// SetDirectDialer overrides the direct fallback dialer (useful for testing).
func (r *Router) SetDirectDialer(d Dialer) {
	r.direct = d
}

// Resolve finds the network name and Dialer for a host or IP (with or without :port).
func (r *Router) Resolve(hostOrAddr string) (string, Dialer, error) {
	host := extractHost(hostOrAddr)
	if host == "" {
		return "", nil, fmt.Errorf("empty host in %q", hostOrAddr)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		for _, rule := range r.cidrRules {
			if rule.prefix.Contains(ip) {
				return rule.network, r.dialers[rule.network], nil
			}
		}
	} else {
		for _, rule := range r.rules {
			if host == rule.domain || strings.HasSuffix(host, "."+rule.domain) {
				return rule.network, r.dialers[rule.network], nil
			}
		}
	}

	if r.fallback == config.FallbackDirect {
		return "direct", r.direct, nil
	}
	return "", nil, fmt.Errorf("no network route matches host %q (fallback=reject)", host)
}

// Dial resolves the target address's host and dials it through the matched network.
func (r *Router) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	_, dialer, err := r.Resolve(addr)
	if err != nil {
		return nil, err
	}
	return dialer.Dial(ctx, network, addr)
}

// GeneratePAC produces a Proxy Auto-Config (PAC) script routing configured domains and IPv4 CIDRs to httpProxyAddr.
func (r *Router) GeneratePAC(httpProxyAddr string) string {
	var b strings.Builder
	b.WriteString("function FindProxyForURL(url, host) {\n")
	b.WriteString("  host = host.toLowerCase();\n")
	b.WriteString("  if (host.endsWith(\".\")) { host = host.slice(0, -1); }\n")
	for _, rule := range r.rules {
		fmt.Fprintf(&b, "  if (host === %q || dnsDomainIs(host, %q)) {\n", rule.domain, "."+rule.domain)
		fmt.Fprintf(&b, "    return %q;\n", "PROXY "+httpProxyAddr)
		b.WriteString("  }\n")
	}
	for _, rule := range r.cidrRules {
		if rule.prefix.Addr().Is4() {
			netIP, mask := ipv4Netmask(rule.prefix)
			fmt.Fprintf(&b, "  if (isInNet(host, %q, %q)) {\n", netIP, mask)
			fmt.Fprintf(&b, "    return %q;\n", "PROXY "+httpProxyAddr)
			b.WriteString("  }\n")
		}
	}
	b.WriteString("  return \"DIRECT\";\n")
	b.WriteString("}\n")
	return b.String()
}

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
