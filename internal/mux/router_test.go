package mux

import (
	"context"
	"net"
	"strings"
	"testing"

	"netmuxor/internal/config"
)

func dummyDialer(tag string) Dialer {
	return DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, nil
	})
}

func TestRouterResolve(t *testing.T) {
	networks := []config.NetworkConfig{
		{Name: "hs-root", Domains: []string{"hs.internal"}},
		{Name: "hs-sub", Domains: []string{"dev.hs.internal"}},
		{Name: "ts-work", Domains: []string{"work.ts.net"}},
	}
	dialers := map[string]Dialer{
		"hs-root": dummyDialer("hs-root"),
		"hs-sub":  dummyDialer("hs-sub"),
		"ts-work": dummyDialer("ts-work"),
	}

	r, err := NewRouter(networks, dialers, config.FallbackDirect)
	if err != nil {
		t.Fatalf("NewRouter failed: %v", err)
	}

	tests := []struct {
		input   string
		wantNet string
	}{
		{"hs.internal", "hs-root"},
		{"app.hs.internal:8080", "hs-root"},
		{"API.DEV.HS.INTERNAL.:443", "hs-sub"},
		{"dev.hs.internal", "hs-sub"},
		{"not-hs.internal", "direct"},
		{"git.work.ts.net:22", "ts-work"},
		{"example.com:443", "direct"},
	}

	for _, tc := range tests {
		gotNet, _, err := r.Resolve(tc.input)
		if err != nil {
			t.Errorf("Resolve(%q) unexpected error: %v", tc.input, err)
			continue
		}
		if gotNet != tc.wantNet {
			t.Errorf("Resolve(%q) = %q, want %q", tc.input, gotNet, tc.wantNet)
		}
	}
}

func TestRouterRejectFallback(t *testing.T) {
	networks := []config.NetworkConfig{
		{Name: "hs1", Domains: []string{"hs1.internal"}},
	}
	dialers := map[string]Dialer{
		"hs1": dummyDialer("hs1"),
	}

	r, err := NewRouter(networks, dialers, config.FallbackReject)
	if err != nil {
		t.Fatalf("NewRouter failed: %v", err)
	}

	if netName, _, err := r.Resolve("box.hs1.internal:22"); err != nil || netName != "hs1" {
		t.Fatalf("expected hs1 match, got (%q, %v)", netName, err)
	}

	if _, _, err := r.Resolve("example.com:443"); err == nil {
		t.Fatal("expected error for unmatched host with fallback=reject")
	}
}

func TestGeneratePAC(t *testing.T) {
	networks := []config.NetworkConfig{
		{Name: "hs1", Domains: []string{"hs1.internal"}},
		{Name: "ts-work", Domains: []string{"work.ts.net"}},
	}
	dialers := map[string]Dialer{
		"hs1":     dummyDialer("hs1"),
		"ts-work": dummyDialer("ts-work"),
	}

	r, err := NewRouter(networks, dialers, config.FallbackDirect)
	if err != nil {
		t.Fatalf("NewRouter failed: %v", err)
	}

	pac := r.GeneratePAC("127.0.0.1:1056")
	for _, want := range []string{
		"FindProxyForURL(url, host)",
		`PROXY 127.0.0.1:1056`,
		`"hs1.internal"`,
		`".hs1.internal"`,
		`"work.ts.net"`,
		`".work.ts.net"`,
		`return "DIRECT";`,
	} {
		if !strings.Contains(pac, want) {
			t.Errorf("PAC missing %q:\n%s", want, pac)
		}
	}
}

func TestRouterCIDRAndPAC(t *testing.T) {
	networks := []config.NetworkConfig{
		{Name: "axon-broad", CIDRs: []string{"10.42.0.0/16", "fd42::/48"}},
		{Name: "axon-specific", CIDRs: []string{"10.42.10.0/24"}},
	}
	dialers := map[string]Dialer{
		"axon-broad":    dummyDialer("axon-broad"),
		"axon-specific": dummyDialer("axon-specific"),
	}

	r, err := NewRouter(networks, dialers, config.FallbackDirect)
	if err != nil {
		t.Fatalf("NewRouter failed: %v", err)
	}

	tests := []struct {
		input   string
		wantNet string
	}{
		{"10.42.1.5:8080", "axon-broad"},
		{"10.42.10.99:22", "axon-specific"},
		{"[fd42::10]:443", "axon-broad"},
		{"10.99.0.1:80", "direct"},
	}
	for _, tc := range tests {
		got, _, err := r.Resolve(tc.input)
		if err != nil {
			t.Errorf("Resolve(%q) failed: %v", tc.input, err)
			continue
		}
		if got != tc.wantNet {
			t.Errorf("Resolve(%q) = %q, want %q", tc.input, got, tc.wantNet)
		}
	}

	pac := r.GeneratePAC("127.0.0.1:1056")
	for _, want := range []string{
		`isInNet(host, "10.42.10.0", "255.255.255.0")`,
		`isInNet(host, "10.42.0.0", "255.255.0.0")`,
	} {
		if !strings.Contains(pac, want) {
			t.Errorf("PAC missing CIDR check %q:\n%s", want, pac)
		}
	}
}
