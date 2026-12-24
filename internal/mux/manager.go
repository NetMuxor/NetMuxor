package mux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"netmuxor/internal/config"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

// NetworkStatus describes the live status of a managed tsnet node.
type NetworkStatus struct {
	Name              string   `json:"name"`
	BackendState      string   `json:"backend_state"`
	TailscaleIPs      []string `json:"tailscale_ips,omitempty"`
	AuthURL           string   `json:"auth_url,omitempty"`
	ControlURL        string   `json:"control_url,omitempty"`
	Domains           []string `json:"domains"`
	CIDRs             []string `json:"cidrs,omitempty"`
	Priority          int      `json:"priority,omitempty"`
	MagicDNSSuffix    string   `json:"magic_dns_suffix,omitempty"`
	PeerCount         int      `json:"peer_count"`
	Health            []string `json:"health,omitempty"`
	DiscoveredDomains []string `json:"discovered_domains,omitempty"`
	DiscoveredHosts   int      `json:"discovered_hosts,omitempty"`
	DiscoveredCIDRs   int      `json:"discovered_cidrs,omitempty"`
	Error             string   `json:"error,omitempty"`
}

// nodeHandle abstracts one embedded tsnet node so the manager's
// lifecycle logic can be tested without a real tailnet.
type nodeHandle interface {
	Start() error
	Close() error
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
	Status(ctx context.Context) (*ipnstate.Status, error)
}

type tsnetNode struct{ srv *tsnet.Server }

func (n *tsnetNode) Start() error { return n.srv.Start() }
func (n *tsnetNode) Close() error { return n.srv.Close() }
func (n *tsnetNode) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return n.srv.Dial(ctx, network, addr)
}
func (n *tsnetNode) Status(ctx context.Context) (*ipnstate.Status, error) {
	lc, err := n.srv.LocalClient()
	if err != nil {
		return nil, err
	}
	return lc.Status(ctx)
}

// nodeFactory builds (but does not start) a node for a network config.
type nodeFactory func(cfg *config.Config, netCfg config.NetworkConfig, logOut io.Writer) (nodeHandle, error)

func defaultNodeFactory(cfg *config.Config, netCfg config.NetworkConfig, logOut io.Writer) (nodeHandle, error) {
	nodeDir := filepath.Join(cfg.StateDir, netCfg.Name)
	if err := os.MkdirAll(nodeDir, 0o700); err != nil {
		return nil, fmt.Errorf("create node state dir %q: %w", nodeDir, err)
	}
	name := netCfg.Name
	srv := &tsnet.Server{
		Dir:        nodeDir,
		Hostname:   netCfg.Hostname,
		ControlURL: netCfg.ControlURL,
		AuthKey:    netCfg.AuthKey,
		Ephemeral:  netCfg.Ephemeral,
		UserLogf: func(format string, args ...any) {
			fmt.Fprintf(logOut, "[netmuxor/%s] %s\n", name, fmt.Sprintf(format, args...))
		},
		Logf: func(string, ...any) {},
	}
	if cfg.Verbose {
		srv.Logf = func(format string, args ...any) {
			fmt.Fprintf(logOut, "[netmuxor/%s] %s\n", name, fmt.Sprintf(format, args...))
		}
	}
	return &tsnetNode{srv: srv}, nil
}

type managedNode struct {
	cfg        config.NetworkConfig
	handle     nodeHandle
	startErr   error
	status     *ipnstate.Status
	statusErr  error
	discovered DiscoveredRoutes
}

// Manager manages the lifecycle of embedded tsnet.Server instances.
//
// Networks are isolated from each other: one node failing to start, or
// sitting in NeedsLogin, never takes the others down — the router
// simply has no healthy candidate for its routes until it recovers.
// A background refresh loop polls each node's status and feeds the
// router discovered routes (MagicDNS suffix, peer IPs/hostnames,
// primary subnet routes) plus per-network health.
type Manager struct {
	mu       sync.Mutex
	cfg      *config.Config
	nodes    map[string]*managedNode
	order    []string
	router   *Router
	logOut   io.Writer
	factory  nodeFactory
	refresh  time.Duration
	stopCh   chan struct{}
	stopOnce sync.Once
	closed   bool
}

// NewManager constructs a Manager for all networks in cfg. The Router
// is available immediately (empty until Start) so listeners can bind
// before any node starts.
func NewManager(cfg *config.Config, logOut io.Writer) *Manager {
	if logOut == nil {
		logOut = os.Stderr
	}
	sysDialer := &net.Dialer{Timeout: 15 * time.Second}
	return &Manager{
		cfg:     cfg,
		nodes:   make(map[string]*managedNode),
		router:  &Router{direct: DialFunc(sysDialer.DialContext)},
		logOut:  logOut,
		factory: defaultNodeFactory,
		refresh: 10 * time.Second,
		stopCh:  make(chan struct{}),
	}
}

// Router returns the manager's live router.
func (m *Manager) Router() *Router { return m.router }

// Start builds and starts all tsnet nodes concurrently and begins the
// status refresh loop. Individual node failures are logged and
// reflected in Status; Start only returns an error for infrastructure
// problems that prevent serving at all (e.g. the state dir).
func (m *Manager) Start(ctx context.Context) (*Router, error) {
	if err := os.MkdirAll(m.cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir %q: %w", m.cfg.StateDir, err)
	}

	m.mu.Lock()
	for _, netCfg := range m.cfg.Networks {
		node, err := m.buildNodeLocked(netCfg)
		if err != nil {
			// Record the failure as a node so status shows it; other
			// networks still start.
			node = &managedNode{cfg: netCfg, startErr: err}
			fmt.Fprintf(m.logOut, "[netmuxor/%s] failed to initialize: %v\n", netCfg.Name, err)
		}
		m.nodes[netCfg.Name] = node
		m.order = append(m.order, netCfg.Name)
	}
	m.rebuildRouterLocked()
	m.mu.Unlock()

	m.startNodes(ctx, m.snapshotNodes())
	m.refreshAll(ctx)
	go m.refreshLoop()
	return m.router, nil
}

func (m *Manager) buildNodeLocked(netCfg config.NetworkConfig) (*managedNode, error) {
	handle, err := m.factory(m.cfg, netCfg, m.logOut)
	if err != nil {
		return nil, err
	}
	return &managedNode{cfg: netCfg, handle: handle}, nil
}

func (m *Manager) snapshotNodes() []*managedNode {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*managedNode, 0, len(m.order))
	for _, name := range m.order {
		if n := m.nodes[name]; n != nil {
			out = append(out, n)
		}
	}
	return out
}

// startNodes starts nodes concurrently, recording per-node errors
// instead of failing the whole fleet.
func (m *Manager) startNodes(ctx context.Context, nodes []*managedNode) {
	var wg sync.WaitGroup
	for _, n := range nodes {
		if n.handle == nil {
			continue
		}
		wg.Add(1)
		go func(node *managedNode) {
			defer wg.Done()
			if err := node.handle.Start(); err != nil {
				m.mu.Lock()
				node.startErr = err
				m.mu.Unlock()
				fmt.Fprintf(m.logOut, "[netmuxor/%s] start failed (other networks unaffected): %v\n", node.cfg.Name, err)
			}
		}(n)
	}
	wg.Wait()
}

// rebuildRouterLocked pushes the current config, dialers, discovered
// routes, and health into the router. Caller holds m.mu.
func (m *Manager) rebuildRouterLocked() {
	dialers := make(map[string]Dialer, len(m.order))
	discovered := make(map[string]DiscoveredRoutes, len(m.order))
	health := make(map[string]NetworkHealth, len(m.order))
	networks := make([]config.NetworkConfig, 0, len(m.order))
	for _, name := range m.order {
		n := m.nodes[name]
		if n == nil {
			continue
		}
		networks = append(networks, n.cfg)
		if n.handle != nil {
			dialers[name] = n.handle
		} else {
			// Keep the network in the table with a dialer that explains
			// itself, so routes fail with the real cause.
			err := n.startErr
			dialers[name] = DialFunc(func(context.Context, string, string) (net.Conn, error) {
				return nil, fmt.Errorf("network %q failed to initialize: %w", name, err)
			})
		}
		if n.cfg.AutoDiscoverEnabled() {
			discovered[name] = n.discovered
		}
		h := NetworkHealth{}
		if n.status != nil {
			h.State = n.status.BackendState
			h.AuthURL = n.status.AuthURL
		} else if n.startErr != nil {
			h.State = "Stopped"
		}
		health[name] = h
	}
	if err := m.router.Update(networks, dialers, discovered, health, m.cfg.Proxy.Fallback); err != nil {
		fmt.Fprintf(m.logOut, "[netmuxor] router update failed: %v\n", err)
	}
}

func (m *Manager) refreshLoop() {
	ticker := time.NewTicker(m.refresh)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.refreshAll(context.Background())
		}
	}
}

// refreshAll polls every node's status concurrently (each with its own
// timeout, so one hung node cannot stall the rest) and updates the
// router if anything changed.
func (m *Manager) refreshAll(ctx context.Context) {
	nodes := m.snapshotNodes()
	var wg sync.WaitGroup
	for _, n := range nodes {
		if n.handle == nil {
			continue
		}
		wg.Add(1)
		go func(node *managedNode) {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			st, err := node.handle.Status(sctx)
			m.mu.Lock()
			node.statusErr = err
			if err == nil {
				node.status = st
				if node.cfg.AutoDiscoverEnabled() {
					node.discovered = discoverRoutes(st)
				}
			}
			m.mu.Unlock()
		}(n)
	}
	wg.Wait()

	m.mu.Lock()
	if !m.closed {
		m.rebuildRouterLocked()
	}
	m.mu.Unlock()
}

// discoverRoutes extracts routable names and prefixes from a node's
// live status: the MagicDNS suffix, exact peer hostnames (full and
// short), peer Tailscale IPs, primary subnet routes, and extra DNS
// records. Default routes are excluded by the router.
func discoverRoutes(st *ipnstate.Status) DiscoveredRoutes {
	var out DiscoveredRoutes
	suffix := ""
	if st.CurrentTailnet != nil {
		suffix = st.CurrentTailnet.MagicDNSSuffix
	}
	if suffix == "" {
		suffix = st.MagicDNSSuffix
	}
	if suffix != "" {
		out.Domains = append(out.Domains, suffix)
	}

	seenHost := make(map[string]bool)
	seenPrefix := make(map[netip.Prefix]bool)
	addHost := func(h string) {
		h = config.NormalizeDomain(h)
		if h == "" || seenHost[h] {
			return
		}
		seenHost[h] = true
		out.Hosts = append(out.Hosts, h)
	}
	addHostIPs := func(h string, ips []netip.Addr) {
		h = config.NormalizeDomain(h)
		if h == "" || len(ips) == 0 {
			return
		}
		if out.HostIPs == nil {
			out.HostIPs = make(map[string][]netip.Addr)
		}
		seen := make(map[netip.Addr]bool, len(out.HostIPs[h]))
		for _, ip := range out.HostIPs[h] {
			seen[ip] = true
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			if !seen[ip] {
				seen[ip] = true
				out.HostIPs[h] = append(out.HostIPs[h], ip)
			}
		}
	}
	addPrefix := func(p netip.Prefix) {
		p = p.Masked()
		if p.Bits() == 0 || seenPrefix[p] {
			return
		}
		seenPrefix[p] = true
		out.CIDRs = append(out.CIDRs, p)
	}
	addPeer := func(ps *ipnstate.PeerStatus) {
		if ps == nil {
			return
		}
		if ps.DNSName != "" {
			addHost(ps.DNSName)
			addHostIPs(ps.DNSName, ps.TailscaleIPs)
			// Short name ("box" for box.<suffix>) so bare hostnames
			// route too instead of falling through to direct.
			if label, _, ok := strings.Cut(config.NormalizeDomain(ps.DNSName), "."); ok {
				addHost(label)
				addHostIPs(label, ps.TailscaleIPs)
			}
		}
		for _, ip := range ps.TailscaleIPs {
			addPrefix(netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
		}
		if ps.PrimaryRoutes != nil {
			for _, p := range ps.PrimaryRoutes.AsSlice() {
				addPrefix(p)
			}
		}
	}
	addPeer(st.Self)
	for _, ps := range st.Peer {
		addPeer(ps)
	}
	for _, rec := range st.ExtraRecords {
		addHost(rec.Name)
		if ip, err := netip.ParseAddr(strings.TrimSpace(rec.Value)); err == nil {
			addHostIPs(rec.Name, []netip.Addr{ip})
		}
	}

	sort.Strings(out.Hosts)
	sort.Slice(out.CIDRs, func(i, j int) bool {
		return out.CIDRs[i].String() < out.CIDRs[j].String()
	})
	return out
}

// Reload applies a new config to the running daemon: networks are
// added, removed, or restarted only when their node-defining fields
// changed; route-only changes (domains, CIDRs, priority,
// auto_discover, fallback) apply without touching the node. Changes
// to listener addresses, the control socket, or the state dir require
// a restart and are reported as an error with nothing applied.
func (m *Manager) Reload(ctx context.Context, newCfg *config.Config) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("manager is closed")
	}
	var restart []string
	if newCfg.Proxy.Socks5Addr != m.cfg.Proxy.Socks5Addr {
		restart = append(restart, "proxy.socks5_addr")
	}
	if newCfg.Proxy.HTTPAddr != m.cfg.Proxy.HTTPAddr {
		restart = append(restart, "proxy.http_addr")
	}
	if newAddr, newOn := newCfg.Proxy.DNSListenAddr(); func() bool {
		oldAddr, oldOn := m.cfg.Proxy.DNSListenAddr()
		return newAddr != oldAddr || newOn != oldOn
	}() {
		restart = append(restart, "proxy.dns_listen")
	}
	if newCfg.Proxy.DNSUpstream != m.cfg.Proxy.DNSUpstream {
		restart = append(restart, "proxy.dns_upstream")
	}
	if newCfg.ControlSocket != m.cfg.ControlSocket {
		restart = append(restart, "control_socket")
	}
	if newCfg.StateDir != m.cfg.StateDir {
		restart = append(restart, "state_dir")
	}
	if len(restart) > 0 {
		m.mu.Unlock()
		return fmt.Errorf("changing %s requires a restart; nothing applied", strings.Join(restart, ", "))
	}

	oldCfg := m.cfg
	m.cfg = newCfg
	newByName := make(map[string]config.NetworkConfig, len(newCfg.Networks))
	for _, n := range newCfg.Networks {
		newByName[n.Name] = n
	}

	var toStart []*managedNode
	var toClose []*managedNode
	newOrder := make([]string, 0, len(newCfg.Networks))
	for _, netCfg := range newCfg.Networks {
		newOrder = append(newOrder, netCfg.Name)
		existing := m.nodes[netCfg.Name]
		switch {
		case existing == nil:
			node, err := m.buildNodeLocked(netCfg)
			if err != nil {
				node = &managedNode{cfg: netCfg, startErr: err}
				fmt.Fprintf(m.logOut, "[netmuxor/%s] failed to initialize on reload: %v\n", netCfg.Name, err)
			} else {
				toStart = append(toStart, node)
			}
			m.nodes[netCfg.Name] = node
			fmt.Fprintf(m.logOut, "[netmuxor] reload: added network %q\n", netCfg.Name)
		case nodeDefiningChanged(existing.cfg, netCfg):
			toClose = append(toClose, existing)
			node, err := m.buildNodeLocked(netCfg)
			if err != nil {
				node = &managedNode{cfg: netCfg, startErr: err}
				fmt.Fprintf(m.logOut, "[netmuxor/%s] failed to reinitialize on reload: %v\n", netCfg.Name, err)
			} else {
				toStart = append(toStart, node)
			}
			m.nodes[netCfg.Name] = node
			fmt.Fprintf(m.logOut, "[netmuxor] reload: restarting network %q (node settings changed)\n", netCfg.Name)
		default:
			existing.cfg = netCfg // route-only update
		}
	}
	for name, node := range m.nodes {
		if _, keep := newByName[name]; !keep {
			toClose = append(toClose, node)
			delete(m.nodes, name)
			fmt.Fprintf(m.logOut, "[netmuxor] reload: removed network %q\n", name)
		}
	}
	m.order = newOrder
	m.rebuildRouterLocked()
	m.mu.Unlock()

	_ = oldCfg
	for _, n := range toClose {
		if n.handle != nil {
			_ = n.handle.Close()
		}
	}
	m.startNodes(ctx, toStart)
	m.refreshAll(ctx)
	return nil
}

// nodeDefiningChanged reports whether fields baked into the tsnet node
// changed, requiring a node restart. Route fields are excluded.
func nodeDefiningChanged(a, b config.NetworkConfig) bool {
	return a.ControlURL != b.ControlURL ||
		a.Hostname != b.Hostname ||
		a.AuthKey != b.AuthKey ||
		a.Ephemeral != b.Ephemeral
}

// Status returns the latest snapshot for every managed network. It
// never blocks on a live node query; the refresh loop keeps snapshots
// current.
func (m *Manager) Status(ctx context.Context) []NetworkStatus {
	nodes := m.snapshotNodes()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]NetworkStatus, 0, len(nodes))
	for _, n := range nodes {
		st := NetworkStatus{
			Name:       n.cfg.Name,
			ControlURL: n.cfg.ControlURL,
			Domains:    append([]string(nil), n.cfg.Domains...),
			CIDRs:      append([]string(nil), n.cfg.CIDRs...),
			Priority:   n.cfg.Priority,
		}
		if st.Domains == nil {
			st.Domains = []string{}
		}
		if st.ControlURL == "" {
			st.ControlURL = "https://controlplane.tailscale.com"
		}
		switch {
		case n.startErr != nil:
			st.BackendState = "Error"
			st.Error = n.startErr.Error()
		case n.status != nil:
			st.BackendState = n.status.BackendState
			st.AuthURL = n.status.AuthURL
			st.Health = append([]string(nil), n.status.Health...)
			st.PeerCount = len(n.status.Peer)
			if n.status.CurrentTailnet != nil {
				st.MagicDNSSuffix = n.status.CurrentTailnet.MagicDNSSuffix
			}
			if st.MagicDNSSuffix == "" {
				st.MagicDNSSuffix = n.status.MagicDNSSuffix
			}
			for _, ip := range n.status.TailscaleIPs {
				st.TailscaleIPs = append(st.TailscaleIPs, ip.String())
			}
			if n.statusErr != nil {
				st.Error = "status refresh: " + n.statusErr.Error()
			}
		case n.statusErr != nil:
			st.BackendState = "Error"
			st.Error = n.statusErr.Error()
		default:
			st.BackendState = "Starting"
		}
		if n.cfg.AutoDiscoverEnabled() {
			st.DiscoveredDomains = append([]string(nil), n.discovered.Domains...)
			st.DiscoveredHosts = len(n.discovered.Hosts)
			st.DiscoveredCIDRs = len(n.discovered.CIDRs)
		}
		out = append(out, st)
	}
	return out
}

// Explain describes how a host would be routed right now.
func (m *Manager) Explain(host string) Decision {
	return m.router.Explain(host)
}

// Close shuts down the refresh loop and all embedded tsnet servers.
// It is idempotent.
func (m *Manager) Close() error {
	m.stopOnce.Do(func() { close(m.stopCh) })
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	nodes := make([]*managedNode, 0, len(m.nodes))
	for _, n := range m.nodes {
		nodes = append(nodes, n)
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	errCh := make(chan error, len(nodes))
	for _, n := range nodes {
		if n.handle == nil {
			continue
		}
		wg.Add(1)
		go func(node *managedNode) {
			defer wg.Done()
			if err := node.handle.Close(); err != nil {
				errCh <- fmt.Errorf("close network %q: %w", node.cfg.Name, err)
			}
		}(n)
	}
	wg.Wait()
	close(errCh)
	var errs []error
	for err := range errCh {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
