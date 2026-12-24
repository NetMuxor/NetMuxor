package mux

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"

	"netmuxor/internal/config"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

type fakeNode struct {
	mu       sync.Mutex
	startErr error
	status   *ipnstate.Status
	started  bool
	closed   bool
}

func (f *fakeNode) Start() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = true
	return f.startErr
}
func (f *fakeNode) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}
func (f *fakeNode) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}
func (f *fakeNode) Status(ctx context.Context) (*ipnstate.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status == nil {
		return &ipnstate.Status{BackendState: "Running"}, nil
	}
	return f.status, nil
}

func runningStatus() *ipnstate.Status {
	routes := views.SliceOf([]netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")})
	return &ipnstate.Status{
		BackendState: "Running",
		TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
		CurrentTailnet: &ipnstate.TailnetStatus{
			Name:            "example",
			MagicDNSSuffix:  "tail1234.ts.net",
			MagicDNSEnabled: true,
		},
		Self: &ipnstate.PeerStatus{
			DNSName:      "laptop.tail1234.ts.net.",
			TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")},
		},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			{}: {
				DNSName:       "box.tail1234.ts.net.",
				TailscaleIPs:  []netip.Addr{netip.MustParseAddr("100.64.0.5")},
				PrimaryRoutes: &routes,
				Online:        true,
			},
		},
	}
}

func testManager(t *testing.T, cfg *config.Config, fakes map[string]*fakeNode) *Manager {
	t.Helper()
	m := NewManager(cfg, io.Discard)
	m.factory = func(cfg *config.Config, netCfg config.NetworkConfig, logOut io.Writer) (nodeHandle, error) {
		if f, ok := fakes[netCfg.Name]; ok {
			return f, nil
		}
		return &fakeNode{}, nil
	}
	return m
}

func baseCfg(dir string) *config.Config {
	return &config.Config{
		StateDir:      dir,
		ControlSocket: dir + "/control.sock",
		Proxy:         config.ProxyConfig{Socks5Addr: "127.0.0.1:1055", HTTPAddr: "127.0.0.1:1056", Fallback: config.FallbackDirect},
		Networks: []config.NetworkConfig{
			{Name: "good", Domains: []string{"good.internal"}},
			{Name: "bad", Domains: []string{"bad.internal"}},
		},
	}
}

func TestManagerIsolatesFailingNodeAndDiscovers(t *testing.T) {
	dir := t.TempDir()
	fakes := map[string]*fakeNode{
		"good": {status: runningStatus()},
		"bad":  {startErr: errors.New("auth key expired")},
	}
	m := testManager(t, baseCfg(dir), fakes)
	router, err := m.Start(context.Background())
	if err != nil {
		t.Fatalf("Start must not fail because one node failed: %v", err)
	}
	defer m.Close()

	// Discovered routes from the good node are live.
	for input, want := range map[string]string{
		"box.tail1234.ts.net:22": "good",
		"box:22":                 "good",
		"100.64.0.5:22":          "good",
		"10.9.0.7:443":           "good",
		"app.good.internal:80":   "good",
	} {
		if got, _, err := router.Resolve(input); err != nil || got != want {
			t.Errorf("Resolve(%q) = %q, %v; want %q", input, got, err, want)
		}
	}

	statuses := m.Status(context.Background())
	if len(statuses) != 2 {
		t.Fatalf("expected 2 statuses, got %+v", statuses)
	}
	var good, bad *NetworkStatus
	for i := range statuses {
		switch statuses[i].Name {
		case "good":
			good = &statuses[i]
		case "bad":
			bad = &statuses[i]
		}
	}
	if good.BackendState != "Running" || good.PeerCount != 1 || good.MagicDNSSuffix != "tail1234.ts.net" {
		t.Errorf("unexpected good status: %+v", good)
	}
	if bad.Error == "" {
		t.Errorf("bad node error not surfaced: %+v", bad)
	}
}

func TestManagerReload(t *testing.T) {
	dir := t.TempDir()
	fakes := map[string]*fakeNode{
		"good":  {status: runningStatus()},
		"bad":   {},
		"extra": {status: runningStatus()},
	}
	cfg := baseCfg(dir)
	m := testManager(t, cfg, fakes)
	if _, err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// Route-only change + add a network + remove one.
	newCfg := baseCfg(dir)
	newCfg.Networks = []config.NetworkConfig{
		{Name: "good", Domains: []string{"renamed.internal"}},
		{Name: "extra", Domains: []string{"extra.internal"}},
	}
	if err := m.Reload(context.Background(), newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if fakes["good"].closed {
		t.Error("route-only change must not restart the node")
	}
	if !fakes["bad"].closed {
		t.Error("removed network's node must be closed")
	}
	if !fakes["extra"].started {
		t.Error("added network's node must be started")
	}
	if got, _, _ := m.Router().Resolve("app.renamed.internal:80"); got != "good" {
		t.Errorf("renamed domain routes to %q, want good", got)
	}
	if got, _, _ := m.Router().Resolve("app.extra.internal:80"); got != "extra" {
		t.Errorf("extra domain routes to %q, want extra", got)
	}

	// Listener change requires restart and applies nothing.
	badCfg := baseCfg(dir)
	badCfg.Proxy.Socks5Addr = "127.0.0.1:9999"
	badCfg.Networks = newCfg.Networks
	if err := m.Reload(context.Background(), badCfg); err == nil {
		t.Fatal("expected restart-required error")
	}
	if got, _, _ := m.Router().Resolve("app.extra.internal:80"); got != "extra" {
		t.Errorf("failed reload must not change routing, got %q", got)
	}

	// Node-defining change restarts that node.
	restartCfg := baseCfg(dir)
	restartCfg.Networks = []config.NetworkConfig{
		{Name: "good", Domains: []string{"renamed.internal"}, Hostname: "new-name"},
		{Name: "extra", Domains: []string{"extra.internal"}},
	}
	if err := m.Reload(context.Background(), restartCfg); err != nil {
		t.Fatalf("Reload restart: %v", err)
	}
	if !fakes["good"].closed {
		t.Error("hostname change must restart the node")
	}
}

func TestManagerCloseIdempotent(t *testing.T) {
	dir := t.TempDir()
	m := testManager(t, baseCfg(dir), map[string]*fakeNode{})
	if _, err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestManagerReloadDNSChangeRequiresRestart(t *testing.T) {
	dir := t.TempDir()
	m := testManager(t, baseCfg(dir), map[string]*fakeNode{"good": {status: runningStatus()}, "bad": {}})
	if _, err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// Discovered host IPs are retained for DNS synthesis.
	if ips, network, known := m.Router().LookupHostIPs("box"); !known || network != "good" ||
		len(ips) != 1 || ips[0].String() != "100.64.0.5" {
		t.Errorf("LookupHostIPs(box) = %v, %q, %v", ips, network, known)
	}

	for _, mutate := range []func(*config.Config){
		func(c *config.Config) { addr := "127.0.0.1:2053"; c.Proxy.DNSListen = &addr },
		func(c *config.Config) { empty := ""; c.Proxy.DNSListen = &empty },
		func(c *config.Config) { c.Proxy.DNSUpstream = "9.9.9.9:53" },
	} {
		newCfg := baseCfg(dir)
		mutate(newCfg)
		if err := m.Reload(context.Background(), newCfg); err == nil {
			t.Error("DNS listener/upstream change must require restart")
		}
	}
}
