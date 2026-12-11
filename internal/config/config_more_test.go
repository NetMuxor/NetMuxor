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
