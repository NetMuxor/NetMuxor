package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpsertPreservesCommentsAndEnvRef(t *testing.T) {
	t.Setenv("HS1_KEY", "tskey-super-secret")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	original := `# my precious comment
state_dir = "` + filepath.Join(dir, "state") + `"

[proxy]
socks5_addr = "127.0.0.1:1055"
http_addr = "127.0.0.1:1056"
fallback = "direct"

# hs1 is the lab net
[[networks]]
name = "hs1"
control_url = "https://hs1.example.com"
hostname = "laptop-hs1"
auth_key = "env:HS1_KEY"
domains = ["hs1.internal"]
`
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	// Sync-style upsert of a second network must not touch hs1's table,
	// the comments, or expand the env: reference.
	if _, err := UpsertNetwork(cfgPath, NetworkConfig{
		Name:    "axonwall",
		Domains: []string{"axonwall.internal"},
		CIDRs:   []string{"10.42.0.0/24"},
	}); err != nil {
		t.Fatalf("UpsertNetwork: %v", err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{"# my precious comment", "# hs1 is the lab net", `auth_key = "env:HS1_KEY"`, "axonwall"} {
		if !strings.Contains(s, want) {
			t.Errorf("config missing %q after upsert:\n%s", want, s)
		}
	}
	if strings.Contains(s, "tskey-super-secret") {
		t.Errorf("expanded secret leaked into config file:\n%s", s)
	}
	if info, _ := os.Stat(cfgPath); info.Mode().Perm() != 0o600 {
		t.Errorf("expected 0600 after upsert, got %o", info.Mode().Perm())
	}

	// Replacing hs1's CIDRs rewrites only its table; the env ref in the
	// replacement (loaded, expanded, copied) must round-trip as a ref.
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	hs1 := cfg.Networks[0]
	hs1.CIDRs = []string{"10.1.0.0/24"}
	if _, err := UpsertNetwork(cfgPath, hs1); err != nil {
		t.Fatalf("UpsertNetwork replace: %v", err)
	}
	raw, _ = os.ReadFile(cfgPath)
	s = string(raw)
	if strings.Contains(s, "tskey-super-secret") || !strings.Contains(s, `auth_key = "env:HS1_KEY"`) {
		t.Errorf("env ref not preserved on replace:\n%s", s)
	}
	if !strings.Contains(s, "# my precious comment") || !strings.Contains(s, "10.1.0.0/24") {
		t.Errorf("comment or new CIDR missing:\n%s", s)
	}

	// Replacing the key with a literal drops the reference.
	hs1.AuthKey = "tskey-new-literal"
	if _, err := UpsertNetwork(cfgPath, hs1); err != nil {
		t.Fatalf("UpsertNetwork literal key: %v", err)
	}
	raw, _ = os.ReadFile(cfgPath)
	if !strings.Contains(string(raw), "tskey-new-literal") || strings.Contains(string(raw), "env:HS1_KEY") {
		t.Errorf("literal key replacement wrong:\n%s", raw)
	}
}

func TestValidationHardening(t *testing.T) {
	tests := []struct {
		name    string
		toml    string
		wantErr string
	}{
		{
			name:    "non-loopback bind rejected",
			toml:    "[proxy]\nsocks5_addr = \"0.0.0.0:1055\"\n[[networks]]\nname = \"hs1\"\ndomains = [\"hs1.internal\"]\n",
			wantErr: "allow_non_loopback",
		},
		{
			name:    "wildcard domain normalized",
			toml:    "[[networks]]\nname = \"hs1\"\ndomains = [\"*.hs1.internal\"]\n",
			wantErr: "",
		},
		{
			name:    "invalid domain label",
			toml:    "[[networks]]\nname = \"hs1\"\ndomains = [\"bad_domain.internal\"]\n",
			wantErr: "invalid label",
		},
		{
			name:    "invalid hostname",
			toml:    "[[networks]]\nname = \"hs1\"\nhostname = \"my_laptop\"\ndomains = [\"hs1.internal\"]\n",
			wantErr: "single DNS label",
		},
		{
			name:    "case-insensitive name collision",
			toml:    "[[networks]]\nname = \"HS1\"\ndomains = [\"a.internal\"]\n[[networks]]\nname = \"hs1\"\ndomains = [\"b.internal\"]\n",
			wantErr: "duplicate network name",
		},
		{
			name:    "same control and hostname",
			toml:    "[[networks]]\nname = \"a\"\ncontrol_url = \"https://hs.example.com\"\nhostname = \"laptop\"\ndomains = [\"a.internal\"]\n[[networks]]\nname = \"b\"\ncontrol_url = \"https://hs.example.com/\"\nhostname = \"laptop\"\ndomains = [\"b.internal\"]\n",
			wantErr: "would collide",
		},
		{
			name:    "decknexus plaintext http",
			toml:    "[[networks]]\nname = \"a\"\ndecknexus_url = \"http://portal.example.com\"\ndomains = [\"a.internal\"]\n",
			wantErr: "plaintext http",
		},
		{
			name:    "duplicate domain distinct priorities ok",
			toml:    "[[networks]]\nname = \"a\"\ndomains = [\"shared.internal\"]\npriority = 10\n[[networks]]\nname = \"b\"\ndomains = [\"shared.internal\"]\npriority = 20\n",
			wantErr: "",
		},
		{
			name:    "no domains with auto_discover off",
			toml:    "[[networks]]\nname = \"a\"\nauto_discover = false\n",
			wantErr: "at least one domain",
		},
		{
			name:    "no domains with auto_discover on ok",
			toml:    "[[networks]]\nname = \"a\"\ncontrol_url = \"https://hs.example.com\"\n",
			wantErr: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.toml))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected success, got %v", err)
				}
				_ = cfg
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestSaveAtomicAndPerms(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sub", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Networks: []NetworkConfig{{Name: "hs1", Domains: []string{"hs1.internal"}}}}
	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("expected 0600, got %o", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(cfgPath))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".netmuxor-config-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

func TestDNSConfigDefaultsAndValidation(t *testing.T) {
	base := "\n[[networks]]\nname = \"hs1\"\ndomains = [\"hs1.internal\"]\n"

	// Unset dns_listen defaults to enabled on DefaultDNSAddr.
	cfg, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if addr, enabled := cfg.Proxy.DNSListenAddr(); !enabled || addr != DefaultDNSAddr {
		t.Errorf("default DNS listen = %q, %v; want %q, true", addr, enabled, DefaultDNSAddr)
	}

	// Explicit empty disables.
	cfg, err = Parse([]byte("[proxy]\ndns_listen = \"\"\n" + base))
	if err != nil {
		t.Fatal(err)
	}
	if _, enabled := cfg.Proxy.DNSListenAddr(); enabled {
		t.Error("dns_listen = \"\" must disable the DNS mux")
	}

	// Non-loopback refused without allow_non_loopback.
	if _, err := Parse([]byte("[proxy]\ndns_listen = \"0.0.0.0:1053\"\n" + base)); err == nil ||
		!strings.Contains(err.Error(), "allow_non_loopback") {
		t.Errorf("non-loopback dns_listen: err = %v", err)
	}
	if _, err := Parse([]byte("[proxy]\ndns_listen = \"0.0.0.0:1053\"\nallow_non_loopback = true\n" + base)); err != nil {
		t.Errorf("allow_non_loopback dns_listen: %v", err)
	}

	// Collision with the SOCKS5 listener refused.
	if _, err := Parse([]byte("[proxy]\ndns_listen = \"127.0.0.1:1055\"\n" + base)); err == nil {
		t.Error("dns_listen colliding with socks5_addr must fail")
	}

	// Upstream normalization: bare host gets :53, host:port kept.
	cfg, err = Parse([]byte("[proxy]\ndns_upstream = \"9.9.9.9\"\n" + base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Proxy.DNSUpstream != "9.9.9.9:53" {
		t.Errorf("dns_upstream = %q, want 9.9.9.9:53", cfg.Proxy.DNSUpstream)
	}
	cfg, err = Parse([]byte("[proxy]\ndns_upstream = \"[::1]:5353\"\n" + base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Proxy.DNSUpstream != "[::1]:5353" {
		t.Errorf("dns_upstream = %q, want [::1]:5353", cfg.Proxy.DNSUpstream)
	}
	if _, err := Parse([]byte("[proxy]\ndns_upstream = \"bad host!:53\"\n" + base)); err == nil {
		t.Error("invalid dns_upstream host must fail")
	}
	if _, err := Parse([]byte("[proxy]\ndns_upstream = \"1.1.1.1:99999\"\n" + base)); err == nil {
		t.Error("invalid dns_upstream port must fail")
	}
}

func TestDNSUpstreamFromResolvConf(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(path, []byte("# comment\nsearch example.com\nnameserver 192.168.1.1\nnameserver 8.8.8.8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := dnsUpstreamFromResolvConf(path); got != "192.168.1.1:53" {
		t.Errorf("got %q, want 192.168.1.1:53", got)
	}
	if got := dnsUpstreamFromResolvConf(filepath.Join(dir, "missing")); got != DefaultDNSUpstream {
		t.Errorf("missing file: got %q, want %q", got, DefaultDNSUpstream)
	}
}
