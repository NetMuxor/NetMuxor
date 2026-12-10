package mux

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"netmuxor/internal/config"
	"tailscale.com/tsnet"
)

// NetworkStatus describes the live status of a managed tsnet node.
type NetworkStatus struct {
	Name         string   `json:"name"`
	BackendState string   `json:"backend_state"`
	TailscaleIPs []string `json:"tailscale_ips,omitempty"`
	AuthURL      string   `json:"auth_url,omitempty"`
	ControlURL   string   `json:"control_url,omitempty"`
	Domains      []string `json:"domains"`
	Error        string   `json:"error,omitempty"`
}

type managedNode struct {
	cfg config.NetworkConfig
	srv *tsnet.Server
}

// Manager manages the lifecycle of embedded tsnet.Server instances.
type Manager struct {
	cfg    *config.Config
	nodes  []*managedNode
	logOut io.Writer
}

// NewManager constructs a Manager for all networks in cfg.
func NewManager(cfg *config.Config, logOut io.Writer) *Manager {
	if logOut == nil {
		logOut = os.Stderr
	}
	return &Manager{
		cfg:    cfg,
		logOut: logOut,
	}
}

// Start initializes and starts all tsnet nodes concurrently, returning a Router wired to them.
func (m *Manager) Start(ctx context.Context) (*Router, error) {
	if err := os.MkdirAll(m.cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir %q: %w", m.cfg.StateDir, err)
	}

	nodes := make([]*managedNode, len(m.cfg.Networks))
	dialers := make(map[string]Dialer, len(m.cfg.Networks))

	for i, netCfg := range m.cfg.Networks {
		nodeDir := filepath.Join(m.cfg.StateDir, netCfg.Name)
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
				fmt.Fprintf(m.logOut, "[netmuxor/%s] %s\n", name, fmt.Sprintf(format, args...))
			},
			Logf: func(string, ...any) {},
		}

		nodes[i] = &managedNode{cfg: netCfg, srv: srv}
		dialers[netCfg.Name] = srv
	}

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		startErr error
	)
	for _, n := range nodes {
		wg.Add(1)
		go func(node *managedNode) {
			defer wg.Done()
			if err := node.srv.Start(); err != nil {
				errMu.Lock()
				if startErr == nil {
					startErr = fmt.Errorf("start network %q: %w", node.cfg.Name, err)
				}
				errMu.Unlock()
			}
		}(n)
	}
	wg.Wait()

	m.nodes = nodes
	if startErr != nil {
		_ = m.Close()
		return nil, startErr
	}

	router, err := NewRouter(m.cfg.Networks, dialers, m.cfg.Proxy.Fallback)
	if err != nil {
		_ = m.Close()
		return nil, err
	}
	return router, nil
}

// Status queries every managed tsnet node's LocalClient for live state, IPs, and AuthURL.
func (m *Manager) Status(ctx context.Context) []NetworkStatus {
	out := make([]NetworkStatus, len(m.nodes))
	var wg sync.WaitGroup

	for i, n := range m.nodes {
		wg.Add(1)
		go func(idx int, node *managedNode) {
			defer wg.Done()
			st := NetworkStatus{
				Name:       node.cfg.Name,
				ControlURL: node.cfg.ControlURL,
				Domains:    append([]string(nil), node.cfg.Domains...),
			}
			if st.ControlURL == "" {
				st.ControlURL = "https://controlplane.tailscale.com"
			}

			lc, err := node.srv.LocalClient()
			if err != nil {
				st.BackendState = "Error"
				st.Error = err.Error()
				out[idx] = st
				return
			}

			ipnSt, err := lc.Status(ctx)
			if err != nil {
				st.BackendState = "Error"
				st.Error = err.Error()
				out[idx] = st
				return
			}

			st.BackendState = ipnSt.BackendState
			st.AuthURL = ipnSt.AuthURL
			for _, ip := range ipnSt.TailscaleIPs {
				st.TailscaleIPs = append(st.TailscaleIPs, ip.String())
			}
			out[idx] = st
		}(i, n)
	}

	wg.Wait()
	return out
}

// Close shuts down all embedded tsnet servers.
func (m *Manager) Close() error {
	var firstErr error
	for _, n := range m.nodes {
		if n == nil || n.srv == nil {
			continue
		}
		if err := n.srv.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
