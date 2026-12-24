package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

const (
	DefaultSocks5Addr = "127.0.0.1:1055"
	DefaultHTTPAddr   = "127.0.0.1:1056"
	DefaultDNSAddr    = "127.0.0.1:1053"
	// DefaultDNSUpstream is used when neither proxy.dns_upstream nor a
	// nameserver in /etc/resolv.conf is available.
	DefaultDNSUpstream = "1.1.1.1:53"
	FallbackDirect     = "direct"
	FallbackReject     = "reject"
)

var (
	validNameRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	validLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Config holds the full NetMuxor configuration.
type Config struct {
	Proxy         ProxyConfig     `toml:"proxy"`
	StateDir      string          `toml:"state_dir"`
	ControlSocket string          `toml:"control_socket"`
	Verbose       bool            `toml:"verbose,omitempty"`
	Networks      []NetworkConfig `toml:"networks"`
}

// ProxyConfig configures the unified SOCKS5, HTTP/PAC, and DNS mux
// listeners.
type ProxyConfig struct {
	Socks5Addr string `toml:"socks5_addr"`
	HTTPAddr   string `toml:"http_addr"`
	Fallback   string `toml:"fallback"`
	// DNSListen is the DNS mux listener (UDP + TCP). Nil means the
	// default (DefaultDNSAddr); an explicitly empty string disables
	// the DNS mux entirely.
	DNSListen *string `toml:"dns_listen,omitempty"`
	// DNSUpstream is the resolver unmatched names are forwarded to
	// when fallback = "direct" (host or host:port). Empty means the
	// first nameserver in /etc/resolv.conf, else DefaultDNSUpstream.
	// It is never consulted when fallback = "reject".
	DNSUpstream string `toml:"dns_upstream,omitempty"`
	// AllowNonLoopback must be set explicitly before either proxy listener
	// may bind a non-loopback address. The proxies are unauthenticated, so
	// a non-loopback bind is an open proxy into every configured network.
	AllowNonLoopback bool `toml:"allow_non_loopback,omitempty"`
}

// DNSListenAddr returns the effective DNS mux listen address and
// whether the DNS mux is enabled.
func (p *ProxyConfig) DNSListenAddr() (string, bool) {
	if p.DNSListen == nil {
		return DefaultDNSAddr, true
	}
	addr := strings.TrimSpace(*p.DNSListen)
	if addr == "" {
		return "", false
	}
	return addr, true
}

// DNSUpstreamAddr returns the effective upstream resolver (host:port)
// for fallback = "direct" DNS forwarding.
func (p *ProxyConfig) DNSUpstreamAddr() string {
	if p.DNSUpstream != "" {
		return p.DNSUpstream
	}
	return DefaultDNSUpstreamFromResolvConf()
}

// DefaultDNSUpstreamFromResolvConf returns the first nameserver in
// /etc/resolv.conf as host:port, or DefaultDNSUpstream.
func DefaultDNSUpstreamFromResolvConf() string {
	return dnsUpstreamFromResolvConf("/etc/resolv.conf")
}

func dnsUpstreamFromResolvConf(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return DefaultDNSUpstream
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if ip, err := netip.ParseAddr(fields[1]); err == nil {
				return net.JoinHostPort(ip.String(), "53")
			}
		}
	}
	return DefaultDNSUpstream
}

// NetworkConfig defines a single embedded tsnet node and its routed domains/CIDRs.
type NetworkConfig struct {
	Name         string   `toml:"name"`
	ControlURL   string   `toml:"control_url,omitempty"`
	Hostname     string   `toml:"hostname,omitempty"`
	AuthKey      string   `toml:"auth_key,omitempty"`
	Domains      []string `toml:"domains,omitempty"`
	CIDRs        []string `toml:"cidrs,omitempty"`
	DeckNexusURL string   `toml:"decknexus_url,omitempty"`
	Ephemeral    bool     `toml:"ephemeral,omitempty"`
	// Priority breaks ties between networks that claim the same domain or
	// CIDR: lower wins, and the others become failover candidates. Exact
	// duplicates across networks require distinct priorities.
	Priority int `toml:"priority,omitempty"`
	// AutoDiscover controls whether routes learned from the node's live
	// status (MagicDNS suffix, peer IPs, primary subnet routes, extra DNS
	// records) are added to the route table. Defaults to true.
	AutoDiscover *bool `toml:"auto_discover,omitempty"`

	// authKeyRef remembers an "env:VAR" reference so that saving the config
	// writes the reference back instead of the expanded secret.
	// authKeyValue is the expanded value at load time; if AuthKey is
	// later replaced with a different literal, the reference is dropped.
	authKeyRef   string
	authKeyValue string
}

// AutoDiscoverEnabled reports whether auto-discovery is on for this network.
func (n *NetworkConfig) AutoDiscoverEnabled() bool {
	return n.AutoDiscover == nil || *n.AutoDiscover
}

// DefaultConfigPath returns the default user configuration path.
func DefaultConfigPath() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", fmt.Errorf("resolve config directory: %w", err)
		}
		cfgDir = filepath.Join(home, ".config")
	}
	return filepath.Join(cfgDir, "netmuxor", "config.toml"), nil
}

// DefaultStateDir returns the default directory for per-network tsnet state.
func DefaultStateDir() (string, error) {
	if dataHome := os.Getenv("XDG_DATA_HOME"); dataHome != "" {
		return filepath.Join(dataHome, "netmuxor"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".local", "share", "netmuxor"), nil
}

// DefaultControlSocket returns the default Unix control socket path.
func DefaultControlSocket(stateDir string) string {
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		return filepath.Join(runtimeDir, "netmuxor", "control.sock")
	}
	return filepath.Join(stateDir, "control.sock")
}

// Load reads, applies defaults, expands paths/env vars, and validates a TOML config file.
func Load(path string) (*Config, error) {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return nil, err
		}
	}

	expandedPath, err := expandHome(path)
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(expandedPath)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", expandedPath, err)
	}

	return Parse(data)
}

// Parse parses TOML bytes, applies defaults, expands values, and validates the config.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	md, err := toml.Decode(string(data), &cfg)
	if err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return nil, fmt.Errorf("unknown config key(s): %v", undecoded)
	}

	if err := cfg.normalizeAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) normalizeAndValidate() error {
	if c.Proxy.Socks5Addr == "" {
		c.Proxy.Socks5Addr = DefaultSocks5Addr
	}
	if c.Proxy.HTTPAddr == "" {
		c.Proxy.HTTPAddr = DefaultHTTPAddr
	}
	if c.Proxy.Fallback == "" {
		c.Proxy.Fallback = FallbackDirect
	}
	c.Proxy.Fallback = strings.ToLower(strings.TrimSpace(c.Proxy.Fallback))
	if c.Proxy.Fallback != FallbackDirect && c.Proxy.Fallback != FallbackReject {
		return fmt.Errorf("proxy.fallback must be %q or %q, got %q", FallbackDirect, FallbackReject, c.Proxy.Fallback)
	}
	for _, lst := range []struct{ key, addr string }{
		{"proxy.socks5_addr", c.Proxy.Socks5Addr},
		{"proxy.http_addr", c.Proxy.HTTPAddr},
	} {
		if err := validateListenAddr(lst.key, lst.addr, c.Proxy.AllowNonLoopback); err != nil {
			return err
		}
	}
	if c.Proxy.Socks5Addr == c.Proxy.HTTPAddr {
		return fmt.Errorf("proxy.socks5_addr and proxy.http_addr must differ (both %q)", c.Proxy.Socks5Addr)
	}
	if dnsAddr, enabled := c.Proxy.DNSListenAddr(); enabled {
		// The DNS mux is an unauthenticated open resolver into every
		// configured network; same loopback guard as the proxies.
		if err := validateListenAddr("proxy.dns_listen", dnsAddr, c.Proxy.AllowNonLoopback); err != nil {
			return err
		}
		if dnsAddr == c.Proxy.Socks5Addr || dnsAddr == c.Proxy.HTTPAddr {
			return fmt.Errorf("proxy.dns_listen %q must differ from proxy.socks5_addr and proxy.http_addr", dnsAddr)
		}
	}
	if c.Proxy.DNSUpstream != "" {
		upstream, err := normalizeDNSUpstream(c.Proxy.DNSUpstream)
		if err != nil {
			return err
		}
		c.Proxy.DNSUpstream = upstream
	}

	if c.StateDir == "" {
		var err error
		c.StateDir, err = DefaultStateDir()
		if err != nil {
			return err
		}
	} else {
		var err error
		c.StateDir, err = expandHome(c.StateDir)
		if err != nil {
			return err
		}
	}

	if c.ControlSocket == "" {
		c.ControlSocket = DefaultControlSocket(c.StateDir)
	} else {
		var err error
		c.ControlSocket, err = expandHome(c.ControlSocket)
		if err != nil {
			return err
		}
	}

	if len(c.Networks) == 0 {
		return errors.New("at least one [[networks]] entry is required")
	}

	seenNames := make(map[string]string, len(c.Networks)) // lowercased -> original
	seenIdentity := make(map[string]string)               // controlURL|hostname -> name
	domainOwners := make(map[string][]domainClaim)
	cidrOwners := make(map[netip.Prefix][]domainClaim)

	for i := range c.Networks {
		n := &c.Networks[i]
		n.Name = strings.TrimSpace(n.Name)
		if !validNameRe.MatchString(n.Name) {
			return fmt.Errorf("networks[%d].name %q must match %s", i, n.Name, validNameRe.String())
		}
		// Names become state directory names; reject case-insensitive
		// collisions so two nodes never share a state dir on a
		// case-insensitive filesystem.
		if prev, dup := seenNames[strings.ToLower(n.Name)]; dup {
			return fmt.Errorf("duplicate network name %q (conflicts with %q)", n.Name, prev)
		}
		seenNames[strings.ToLower(n.Name)] = n.Name

		if n.Hostname == "" {
			n.Hostname = "netmuxor-" + strings.ToLower(n.Name)
		}
		n.Hostname = strings.ToLower(strings.TrimSpace(n.Hostname))
		if !validLabelRe.MatchString(n.Hostname) {
			return fmt.Errorf("network %q hostname %q must be a single DNS label (letters, digits, hyphens)", n.Name, n.Hostname)
		}

		n.ControlURL = strings.TrimRight(strings.TrimSpace(n.ControlURL), "/")
		if n.ControlURL != "" {
			if err := validateHTTPURL("control_url", n.ControlURL, true); err != nil {
				return fmt.Errorf("network %q: %w", n.Name, err)
			}
		}
		identity := strings.ToLower(n.ControlURL) + "|" + n.Hostname
		if prev, dup := seenIdentity[identity]; dup {
			return fmt.Errorf("networks %q and %q share control_url %q and hostname %q; node names would collide on that control server", prev, n.Name, n.ControlURL, n.Hostname)
		}
		seenIdentity[identity] = n.Name

		if n.authKeyRef != "" && n.AuthKey != n.authKeyValue {
			// AuthKey was replaced after load; the env: reference no
			// longer describes it.
			n.authKeyRef = ""
			n.authKeyValue = ""
		}
		if strings.HasPrefix(n.AuthKey, "env:") {
			envName := strings.TrimPrefix(n.AuthKey, "env:")
			if envName == "" {
				return fmt.Errorf("network %q has empty env: auth_key variable name", n.Name)
			}
			val, ok := os.LookupEnv(envName)
			if !ok || val == "" {
				return fmt.Errorf("network %q requires environment variable %s to be set", n.Name, envName)
			}
			n.authKeyRef = n.AuthKey
			n.authKeyValue = val
			n.AuthKey = val
		}

		if len(n.Domains) == 0 && len(n.CIDRs) == 0 && !n.AutoDiscoverEnabled() {
			return fmt.Errorf("network %q must specify at least one domain suffix or CIDR (or leave auto_discover enabled)", n.Name)
		}

		normalizedDomains := make([]string, 0, len(n.Domains))
		seenLocal := make(map[string]struct{})
		for _, d := range n.Domains {
			norm := NormalizeDomain(d)
			if norm == "" {
				return fmt.Errorf("network %q contains empty domain", n.Name)
			}
			if err := ValidateDomain(norm); err != nil {
				return fmt.Errorf("network %q domain %q: %w", n.Name, d, err)
			}
			if _, dup := seenLocal[norm]; dup {
				continue
			}
			seenLocal[norm] = struct{}{}
			domainOwners[norm] = append(domainOwners[norm], domainClaim{name: n.Name, priority: n.Priority})
			normalizedDomains = append(normalizedDomains, norm)
		}
		n.Domains = normalizedDomains

		normalizedCIDRs := make([]string, 0, len(n.CIDRs))
		seenLocalCIDR := make(map[netip.Prefix]struct{})
		for _, rawCIDR := range n.CIDRs {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
			if err != nil {
				return fmt.Errorf("network %q invalid CIDR %q: %w", n.Name, rawCIDR, err)
			}
			pfx = pfx.Masked()
			if _, dup := seenLocalCIDR[pfx]; dup {
				continue
			}
			seenLocalCIDR[pfx] = struct{}{}
			cidrOwners[pfx] = append(cidrOwners[pfx], domainClaim{name: n.Name, priority: n.Priority})
			normalizedCIDRs = append(normalizedCIDRs, pfx.String())
		}
		n.CIDRs = normalizedCIDRs

		n.DeckNexusURL = strings.TrimRight(strings.TrimSpace(n.DeckNexusURL), "/")
		if n.DeckNexusURL != "" {
			// Credentials are sent to this URL; plaintext HTTP is only
			// acceptable to a loopback portal (local development).
			if err := validateHTTPURL("decknexus_url", n.DeckNexusURL, false); err != nil {
				return fmt.Errorf("network %q: %w", n.Name, err)
			}
		}
	}

	// The same domain/CIDR may be claimed by several networks (failover),
	// but only with distinct priorities so the winner is unambiguous.
	for domain, claims := range domainOwners {
		if err := checkClaims("domain", domain, claims); err != nil {
			return err
		}
	}
	for pfx, claims := range cidrOwners {
		if err := checkClaims("CIDR", pfx.String(), claims); err != nil {
			return err
		}
	}

	return nil
}

type domainClaim struct {
	name     string
	priority int
}

func checkClaims(kind, what string, claims []domainClaim) error {
	if len(claims) < 2 {
		return nil
	}
	seen := make(map[int]string, len(claims))
	for _, cl := range claims {
		if prev, dup := seen[cl.priority]; dup {
			return fmt.Errorf("%s %q assigned to both %q and %q with the same priority %d; set distinct priority values to make one primary and the other failover", kind, what, prev, cl.name, cl.priority)
		}
		seen[cl.priority] = cl.name
	}
	return nil
}

func validateListenAddr(key, addr string, allowNonLoopback bool) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("%s %q must be host:port: %w", key, addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("%s %q has invalid port %q", key, addr, portStr)
	}
	if allowNonLoopback {
		return nil
	}
	if host == "" || strings.EqualFold(host, "localhost") {
		if host == "" {
			return fmt.Errorf("%s %q binds all interfaces; the proxy is unauthenticated, so bind a loopback address or set proxy.allow_non_loopback = true", key, addr)
		}
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%s host %q is not an IP address or localhost; bind a loopback IP or set proxy.allow_non_loopback = true", key, host)
	}
	if !ip.IsLoopback() {
		return fmt.Errorf("%s %q is not a loopback address; the proxy is unauthenticated and would be an open proxy into every configured network — set proxy.allow_non_loopback = true to accept that", key, addr)
	}
	return nil
}

// normalizeDNSUpstream validates a proxy.dns_upstream value (host or
// host:port) and returns it as host:port, defaulting the port to 53.
func normalizeDNSUpstream(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		// No port (or a bare IPv6 address): treat the whole value as host.
		host, portStr = strings.Trim(s, "[]"), "53"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("proxy.dns_upstream %q has invalid port %q", raw, portStr)
	}
	if host == "" {
		return "", fmt.Errorf("proxy.dns_upstream %q has an empty host", raw)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		if err := ValidateDomain(NormalizeDomain(host)); err != nil {
			return "", fmt.Errorf("proxy.dns_upstream host %q is not an IP address or valid hostname", host)
		}
		host = NormalizeDomain(host)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// validateHTTPURL checks that raw is an http(s) URL with a host. When
// allowPlainHTTP is false, http is only accepted for loopback hosts.
func validateHTTPURL(field, raw string, allowPlainHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s %q is not a valid URL", field, raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowPlainHTTP || isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("%s %q uses plaintext http; credentials would be sent unencrypted (use https, or a loopback portal for local development)", field, raw)
	default:
		return fmt.Errorf("%s %q has unsupported scheme %q (want https)", field, raw, u.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// ValidateDomain checks that d is a syntactically valid domain suffix.
func ValidateDomain(d string) error {
	if len(d) == 0 || len(d) > 253 {
		return fmt.Errorf("invalid domain length")
	}
	for _, label := range strings.Split(d, ".") {
		if !validLabelRe.MatchString(label) {
			return fmt.Errorf("invalid label %q (letters, digits, hyphens; no leading/trailing hyphen)", label)
		}
	}
	return nil
}

// Save validates and writes cfg as TOML to path (defaulting to
// DefaultConfigPath if empty), atomically and with 0600 permissions.
// env: auth_key references are written back as references, never expanded.
func Save(path string, cfg *Config) error {
	expandedPath, err := resolveConfigPath(path)
	if err != nil {
		return err
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		return err
	}
	data, err := encodeConfig(cfg)
	if err != nil {
		return err
	}
	return writeFileAtomic(expandedPath, data)
}

// encodeConfig renders cfg as TOML with env: references restored.
func encodeConfig(cfg *Config) ([]byte, error) {
	clone := *cfg
	clone.Networks = make([]NetworkConfig, len(cfg.Networks))
	for i, n := range cfg.Networks {
		if n.authKeyRef != "" {
			n.AuthKey = n.authKeyRef
		}
		clone.Networks[i] = n
	}
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(&clone); err != nil {
		return nil, fmt.Errorf("encode config: %w", err)
	}
	return buf.Bytes(), nil
}

// writeFileAtomic writes data to path via a same-directory temp file,
// fsync, and rename, so a crash never leaves a truncated config. The
// result always has 0600 permissions, even if the file existed before.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".netmuxor-config-*")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace config %q: %w", path, err)
	}
	// Best-effort directory fsync so the rename itself is durable.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func resolveConfigPath(path string) (string, error) {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return "", err
		}
	}
	return expandHome(path)
}

// UpsertNetwork loads path (or initializes a default config if missing),
// inserts or replaces netCfg by Name, and saves. When the existing file
// uses the conventional layout (flat [[networks]] tables), only that
// network's table is rewritten and the rest of the file — comments,
// ordering, env: references — is preserved byte-for-byte. Otherwise it
// falls back to a full re-encode (env: references still preserved).
func UpsertNetwork(path string, netCfg NetworkConfig) (*Config, error) {
	expandedPath, err := resolveConfigPath(path)
	if err != nil {
		return nil, err
	}

	raw, readErr := os.ReadFile(expandedPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, fmt.Errorf("read config %q: %w", expandedPath, readErr)
	}

	var cfg *Config
	if readErr == nil {
		cfg, err = Parse(raw)
		if err != nil {
			return nil, err
		}
	} else {
		cfg = &Config{
			Proxy: ProxyConfig{
				Socks5Addr: DefaultSocks5Addr,
				HTTPAddr:   DefaultHTTPAddr,
				Fallback:   FallbackDirect,
			},
		}
	}

	replaced := false
	for i := range cfg.Networks {
		if cfg.Networks[i].Name == netCfg.Name {
			cfg.Networks[i] = netCfg
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.Networks = append(cfg.Networks, netCfg)
	}

	if err := cfg.normalizeAndValidate(); err != nil {
		return nil, err
	}

	if readErr == nil {
		if edited, ok := editNetworkTable(raw, cfg, netCfg.Name); ok {
			// The edited document must parse back to the same set of
			// networks, or we fall back to a full re-encode.
			if reparsed, err := Parse(edited); err == nil && sameNetworkNames(reparsed, cfg) {
				if err := writeFileAtomic(expandedPath, edited); err != nil {
					return nil, err
				}
				return cfg, nil
			}
		}
	}

	data, err := encodeConfig(cfg)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(expandedPath, data); err != nil {
		return nil, err
	}
	return cfg, nil
}

func sameNetworkNames(a, b *Config) bool {
	if len(a.Networks) != len(b.Networks) {
		return false
	}
	names := make(map[string]bool, len(a.Networks))
	for _, n := range a.Networks {
		names[n.Name] = true
	}
	for _, n := range b.Networks {
		if !names[n.Name] {
			return false
		}
	}
	return true
}

// editNetworkTable rewrites (or appends) the [[networks]] table for the
// named network in a conventionally laid-out config, preserving every
// other byte. It reports false when the layout is not recognized (inline
// networks array, dotted keys, sub-tables inside a network, ...).
func editNetworkTable(raw []byte, cfg *Config, name string) ([]byte, bool) {
	var target *NetworkConfig
	for i := range cfg.Networks {
		if cfg.Networks[i].Name == name {
			target = &cfg.Networks[i]
			break
		}
	}
	if target == nil {
		return nil, false
	}
	block, err := encodeNetworkTable(*target)
	if err != nil {
		return nil, false
	}

	lines := strings.SplitAfter(string(raw), "\n")
	type section struct {
		start, end int // line range [start,end)
		header     string
	}
	var sections []section
	cur := section{start: 0, header: ""}
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			if !strings.HasSuffix(trimmed, "]") {
				return nil, false // multi-line or malformed header
			}
			cur.end = i
			sections = append(sections, cur)
			cur = section{start: i, header: trimmed}
		}
	}
	cur.end = len(lines)
	sections = append(sections, cur)

	networkIdx := 0
	for _, sec := range sections {
		if sec.header == "" {
			// Top-level keys: an inline `networks = [...]` is not editable.
			for _, line := range lines[sec.start:sec.end] {
				if k, _, ok := splitKey(line); ok && k == "networks" {
					return nil, false
				}
			}
			continue
		}
		if sec.header != "[[networks]]" {
			continue
		}
		// Identify this table by its name key; bail on anything fancy.
		tableName := ""
		for _, line := range lines[sec.start+1 : sec.end] {
			k, v, ok := splitKey(line)
			if !ok {
				continue
			}
			if strings.Contains(k, ".") {
				return nil, false
			}
			if k == "name" {
				unq, err := strconv.Unquote(strings.TrimSpace(v))
				if err != nil {
					return nil, false
				}
				tableName = unq
			}
		}
		if tableName == "" {
			return nil, false
		}
		if tableName == name {
			var b strings.Builder
			for _, line := range lines[:sec.start] {
				b.WriteString(line)
			}
			b.WriteString(block)
			for _, line := range lines[sec.end:] {
				b.WriteString(line)
			}
			return []byte(b.String()), true
		}
		networkIdx++
	}
	_ = networkIdx

	// Not present yet: append a new table at the end.
	var b strings.Builder
	b.Write(raw)
	if len(raw) > 0 && !strings.HasSuffix(string(raw), "\n") {
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(block)
	return []byte(b.String()), true
}

// splitKey extracts the key and raw value from a `key = value` line,
// ignoring comments and blank lines.
func splitKey(line string) (key, value string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	eq := strings.Index(trimmed, "=")
	if eq < 0 {
		return "", "", false
	}
	return strings.TrimSpace(trimmed[:eq]), strings.TrimSpace(trimmed[eq+1:]), true
}

// encodeNetworkTable renders one [[networks]] table.
func encodeNetworkTable(n NetworkConfig) (string, error) {
	if n.authKeyRef != "" {
		n.AuthKey = n.authKeyRef
	}
	// Encode via a wrapper so BurntSushi emits [[networks]] for us, then
	// keep only that table.
	wrapper := struct {
		Networks []NetworkConfig `toml:"networks"`
	}{Networks: []NetworkConfig{n}}
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(wrapper); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// NormalizeDomain lowercases a domain/suffix and strips a leading "*."
// wildcard, leading/trailing dots, and spaces.
func NormalizeDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	d = strings.TrimPrefix(d, "*.")
	d = strings.Trim(d, ".")
	return d
}

// SortedNetworkNames returns network names in deterministic order.
func SortedNetworkNames(networks []NetworkConfig) []string {
	names := make([]string, len(networks))
	for i, n := range networks {
		names[i] = n.Name
	}
	sort.Strings(names)
	return names
}

func expandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("expand home directory in %q: %w", p, err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}
