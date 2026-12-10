package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseValidWithDefaults(t *testing.T) {
	t.Setenv("HS1_KEY", "tskey-auth-secret")

	raw := `
[[networks]]
name = "hs1"
control_url = "https://hs1.example.com"
auth_key = "env:HS1_KEY"
domains = [".HS1.internal.", "sub.example.org"]

[[networks]]
name = "ts-work"
hostname = "laptop-work"
domains = ["work.ts.net"]
ephemeral = true
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if cfg.Proxy.Socks5Addr != DefaultSocks5Addr {
		t.Errorf("expected default socks5 addr %q, got %q", DefaultSocks5Addr, cfg.Proxy.Socks5Addr)
	}
	if cfg.Proxy.HTTPAddr != DefaultHTTPAddr {
		t.Errorf("expected default http addr %q, got %q", DefaultHTTPAddr, cfg.Proxy.HTTPAddr)
	}
	if cfg.Proxy.Fallback != FallbackDirect {
		t.Errorf("expected default fallback %q, got %q", FallbackDirect, cfg.Proxy.Fallback)
	}
	if cfg.StateDir == "" {
		t.Error("expected non-empty StateDir")
	}
	if cfg.ControlSocket == "" {
		t.Error("expected non-empty ControlSocket")
	}

	if len(cfg.Networks) != 2 {
		t.Fatalf("expected 2 networks, got %d", len(cfg.Networks))
	}

	hs1 := cfg.Networks[0]
	if hs1.Hostname != "netmuxor-hs1" {
		t.Errorf("expected default hostname netmuxor-hs1, got %q", hs1.Hostname)
	}
	if hs1.AuthKey != "tskey-auth-secret" {
		t.Errorf("expected expanded auth key, got %q", hs1.AuthKey)
	}
	if hs1.Domains[0] != "hs1.internal" || hs1.Domains[1] != "sub.example.org" {
		t.Errorf("unexpected normalized domains: %v", hs1.Domains)
	}

	tsWork := cfg.Networks[1]
	if tsWork.Hostname != "laptop-work" {
		t.Errorf("expected hostname laptop-work, got %q", tsWork.Hostname)
	}
	if !tsWork.Ephemeral {
		t.Error("expected ephemeral = true")
	}
}

func TestParseValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		toml    string
		wantErr string
	}{
		{
			name:    "no networks",
			toml:    `[proxy]`,
			wantErr: "at least one [[networks]]",
		},
		{
			name: "invalid fallback",
			toml: `
[proxy]
fallback = "invalid"
[[networks]]
name = "hs1"
domains = ["hs1.internal"]
`,
			wantErr: "proxy.fallback",
		},
		{
			name: "unsafe network name",
			toml: `
[[networks]]
name = "../evil"
domains = ["hs1.internal"]
`,
			wantErr: "must match",
		},
		{
			name: "duplicate network name",
			toml: `
[[networks]]
name = "hs1"
domains = ["a.internal"]
[[networks]]
name = "hs1"
domains = ["b.internal"]
`,
			wantErr: "duplicate network name",
		},
		{
			name: "duplicate domain across networks",
			toml: `
[[networks]]
name = "hs1"
domains = ["shared.internal"]
[[networks]]
name = "hs2"
domains = [".SHARED.internal."]
`,
			wantErr: "assigned to both",
		},
		{
			name: "missing env var",
			toml: `
[[networks]]
name = "hs1"
auth_key = "env:NETMUXOR_MISSING_ENV_VAR_XYZ"
domains = ["hs1.internal"]
`,
			wantErr: "requires environment variable",
		},
		{
			name: "unknown key",
			toml: `
bogus = true
[[networks]]
name = "hs1"
domains = ["hs1.internal"]
`,
			wantErr: "unknown config key",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.toml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestLoadExpandsHome(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	content := `
state_dir = "~/custom-netmuxor"
control_socket = "~/custom-netmuxor/ctrl.sock"
[[networks]]
name = "hs1"
domains = ["hs1.internal"]
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	wantState := filepath.Join(home, "custom-netmuxor")
	if cfg.StateDir != wantState {
		t.Errorf("expected StateDir %q, got %q", wantState, cfg.StateDir)
	}
	wantSock := filepath.Join(home, "custom-netmuxor", "ctrl.sock")
	if cfg.ControlSocket != wantSock {
		t.Errorf("expected ControlSocket %q, got %q", wantSock, cfg.ControlSocket)
	}
}

func TestCIDRValidationAndUpsertNetwork(t *testing.T) {
	if _, err := Parse([]byte(`
[[networks]]
name = "hs1"
cidrs = ["not-a-cidr"]
`)); err == nil || !strings.Contains(err.Error(), "invalid CIDR") {
		t.Fatalf("expected invalid CIDR error, got %v", err)
	}

	if _, err := Parse([]byte(`
[[networks]]
name = "hs1"
cidrs = ["10.42.0.5/24"]
[[networks]]
name = "hs2"
cidrs = ["10.42.0.0/24"]
`)); err == nil || !strings.Contains(err.Error(), "assigned to both") {
		t.Fatalf("expected duplicate CIDR error, got %v", err)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "netmuxor", "config.toml")

	cfg, err := UpsertNetwork(cfgPath, NetworkConfig{
		Name:         "axonwall",
		ControlURL:   "https://mesh.axonwall.com",
		Hostname:     "laptop-axon",
		AuthKey:      "hskey-123",
		CIDRs:        []string{"10.42.1.5/24"},
		DeckNexusURL: "https://portal.axonwall.com/",
	})
	if err != nil {
		t.Fatalf("UpsertNetwork insert failed: %v", err)
	}
	if len(cfg.Networks) != 1 || cfg.Networks[0].CIDRs[0] != "10.42.1.0/24" {
		t.Fatalf("unexpected inserted network: %+v", cfg.Networks)
	}
	if cfg.Networks[0].DeckNexusURL != "https://portal.axonwall.com" {
		t.Fatalf("expected trimmed DeckNexusURL, got %q", cfg.Networks[0].DeckNexusURL)
	}

	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("expected 0600 permissions on config file, got %o", perm)
	}

	// Update existing network by name
	cfg2, err := UpsertNetwork(cfgPath, NetworkConfig{
		Name:         "axonwall",
		ControlURL:   "https://mesh.axonwall.com",
		Hostname:     "laptop-axon",
		AuthKey:      "hskey-123",
		Domains:      []string{"axonwall.internal"},
		CIDRs:        []string{"10.42.1.0/24", "10.42.2.0/24"},
		DeckNexusURL: "https://portal.axonwall.com",
	})
	if err != nil {
		t.Fatalf("UpsertNetwork update failed: %v", err)
	}
	if len(cfg2.Networks) != 1 || len(cfg2.Networks[0].CIDRs) != 2 {
		t.Fatalf("expected 1 updated network with 2 CIDRs, got %+v", cfg2.Networks)
	}
}
