package mux

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"netmuxor/internal/config"
)

func failDialer(err error) Dialer {
	return DialFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, err
	})
}

func okDialer() Dialer {
	return DialFunc(func(context.Context, string, string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
}

func TestRouterPriorityFailover(t *testing.T) {
	networks := []config.NetworkConfig{
		{Name: "primary", Domains: []string{"shared.internal"}, Priority: 10},
		{Name: "backup", Domains: []string{"shared.internal"}, Priority: 20},
	}
	dialers := map[string]Dialer{
		"primary": failDialer(errors.New("boom")),
		"backup":  okDialer(),
	}
	r, err := NewRouter(networks, dialers, config.FallbackDirect)
	if err != nil {
		t.Fatal(err)
	}
	dec := r.Explain("db.shared.internal:5432")
	if dec.Network != "primary" || len(dec.Candidates) != 2 {
		t.Fatalf("unexpected decision: %+v", dec)
	}
	conn, err := r.Dial(context.Background(), "tcp", "db.shared.internal:5432")
	if err != nil {
		t.Fatalf("failover dial failed: %v", err)
	}
	_ = conn.Close()
}

func TestRouterNoFailoverToLessSpecific(t *testing.T) {
	networks := []config.NetworkConfig{
		{Name: "specific", Domains: []string{"dev.hs.internal"}},
		{Name: "broad", Domains: []string{"hs.internal"}},
	}
	dialers := map[string]Dialer{
		"specific": failDialer(errors.New("boom")),
		"broad":    okDialer(),
	}
	r, err := NewRouter(networks, dialers, config.FallbackDirect)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Dial(context.Background(), "tcp", "api.dev.hs.internal:443"); err == nil {
		t.Fatal("expected dial to fail rather than fall through to less-specific network")
	} else if !strings.Contains(err.Error(), `"specific"`) {
		t.Fatalf("error should name the network: %v", err)
	}
}

func TestRouterHealthAware(t *testing.T) {
	networks := []config.NetworkConfig{
		{Name: "primary", Domains: []string{"shared.internal"}, Priority: 10},
		{Name: "backup", Domains: []string{"shared.internal"}, Priority: 20},
	}
	dialers := map[string]Dialer{"primary": okDialer(), "backup": okDialer()}
	r, err := NewRouter(networks, dialers, config.FallbackDirect)
	if err != nil {
		t.Fatal(err)
	}
	health := map[string]NetworkHealth{
		"primary": {State: "NeedsLogin", AuthURL: "https://login.example/abc"},
		"backup":  {State: "Running"},
	}
	if err := r.Update(networks, dialers, nil, health, config.FallbackDirect); err != nil {
		t.Fatal(err)
	}
	if dec := r.Explain("db.shared.internal"); dec.Network != "backup" {
		t.Fatalf("expected healthy backup to win, got %+v", dec)
	}

	// All matching networks down: fail fast with state + auth URL.
	health["backup"] = NetworkHealth{State: "Stopped"}
	if err := r.Update(networks, dialers, nil, health, config.FallbackDirect); err != nil {
		t.Fatal(err)
	}
	_, err = r.Dial(context.Background(), "tcp", "db.shared.internal:5432")
	if !errors.Is(err, ErrNetworkUnavailable) {
		t.Fatalf("expected ErrNetworkUnavailable, got %v", err)
	}
	if !strings.Contains(err.Error(), "NeedsLogin") || !strings.Contains(err.Error(), "login.example") {
		t.Fatalf("error should carry state and auth URL: %v", err)
	}
}

func TestRouterDiscoveredRoutes(t *testing.T) {
	networks := []config.NetworkConfig{
		{Name: "hs1", Domains: []string{"hs1.internal"}},
		{Name: "ts1"},
		{Name: "other"},
	}
	dialers := map[string]Dialer{"hs1": okDialer(), "ts1": okDialer(), "other": okDialer()}
	r, err := NewRouter(networks, dialers, config.FallbackDirect)
	if err != nil {
		t.Fatal(err)
	}
	discovered := map[string]DiscoveredRoutes{
		"ts1": {
			Domains: []string{"tail1234.ts.net"},
			Hosts:   []string{"box.tail1234.ts.net", "box"},
			CIDRs: []netip.Prefix{
				netip.MustParsePrefix("100.64.0.5/32"),
				netip.MustParsePrefix("10.9.0.0/24"),
				netip.MustParsePrefix("0.0.0.0/0"), // exit-node default: must be ignored
			},
		},
		// A discovered claim must not steal another net's config claim.
		"other": {Domains: []string{"hs1.internal"}},
	}
	if err := r.Update(networks, dialers, discovered, nil, config.FallbackDirect); err != nil {
		t.Fatal(err)
	}
	tests := map[string]string{
		"box.tail1234.ts.net:22": "ts1",
		"box:22":                 "ts1",
		"100.64.0.5:22":          "ts1",
		"10.9.0.7:443":           "ts1",
		"8.8.8.8:53":             "direct",
		"app.hs1.internal:80":    "hs1",
	}
	for input, want := range tests {
		got, _, err := r.Resolve(input)
		if err != nil {
			t.Errorf("Resolve(%q): %v", input, err)
			continue
		}
		if got != want {
			t.Errorf("Resolve(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestPACRejectAndIPv6(t *testing.T) {
	networks := []config.NetworkConfig{
		{Name: "hs1", Domains: []string{"hs1.internal"}, CIDRs: []string{"fd42::/48", "10.42.0.0/24"}},
	}
	r, err := NewRouter(networks, map[string]Dialer{"hs1": okDialer()}, config.FallbackReject)
	if err != nil {
		t.Fatal(err)
	}
	pac := r.GeneratePAC("127.0.0.1:1056")
	if strings.Contains(pac, `"DIRECT"`) {
		t.Errorf("fallback=reject PAC must not return DIRECT:\n%s", pac)
	}
	for _, want := range []string{
		`netmuxorIP6InNet(host, "fd42::", 48)`,
		`isIP4 && isInNet(host, "10.42.0.0", "255.255.255.0")`,
	} {
		if !strings.Contains(pac, want) {
			t.Errorf("PAC missing %q:\n%s", want, pac)
		}
	}
	if _, err := r.Dial(context.Background(), "tcp", "example.com:443"); !errors.Is(err, ErrNoRoute) {
		t.Errorf("expected ErrNoRoute, got %v", err)
	}
}
