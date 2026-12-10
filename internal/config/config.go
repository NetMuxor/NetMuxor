package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

const (
	DefaultSocks5Addr = "127.0.0.1:1055"
	DefaultHTTPAddr   = "127.0.0.1:1056"
	FallbackDirect    = "direct"
	FallbackReject    = "reject"
)

var validNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Config holds the full NetMuxor configuration.
type Config struct {
	Proxy         ProxyConfig     `toml:"proxy"`
	StateDir      string          `toml:"state_dir"`
	ControlSocket string          `toml:"control_socket"`
	Networks      []NetworkConfig `toml:"networks"`
}

// ProxyConfig configures the unified SOCKS5 and HTTP/PAC listeners.
type ProxyConfig struct {
	Socks5Addr string `toml:"socks5_addr"`
	HTTPAddr   string `toml:"http_addr"`
	Fallback   string `toml:"fallback"`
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

	seenNames := make(map[string]struct{}, len(c.Networks))
	seenDomains := make(map[string]string)
	seenCIDRs := make(map[netip.Prefix]string)

	for i := range c.Networks {
		n := &c.Networks[i]
		n.Name = strings.TrimSpace(n.Name)
		if !validNameRe.MatchString(n.Name) {
			return fmt.Errorf("networks[%d].name %q must match %s", i, n.Name, validNameRe.String())
		}
		if _, dup := seenNames[n.Name]; dup {
			return fmt.Errorf("duplicate network name %q", n.Name)
		}
		seenNames[n.Name] = struct{}{}

		if n.Hostname == "" {
			n.Hostname = "netmuxor-" + n.Name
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
			n.AuthKey = val
		}

		if len(n.Domains) == 0 && len(n.CIDRs) == 0 {
			return fmt.Errorf("network %q must specify at least one domain suffix or CIDR", n.Name)
		}

		normalizedDomains := make([]string, 0, len(n.Domains))
		for _, d := range n.Domains {
			norm := NormalizeDomain(d)
			if norm == "" {
				return fmt.Errorf("network %q contains empty domain", n.Name)
			}
			if owner, dup := seenDomains[norm]; dup {
				return fmt.Errorf("domain %q assigned to both %q and %q", norm, owner, n.Name)
			}
			seenDomains[norm] = n.Name
			normalizedDomains = append(normalizedDomains, norm)
		}
		n.Domains = normalizedDomains

		normalizedCIDRs := make([]string, 0, len(n.CIDRs))
		for _, rawCIDR := range n.CIDRs {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(rawCIDR))
			if err != nil {
				return fmt.Errorf("network %q invalid CIDR %q: %w", n.Name, rawCIDR, err)
			}
			pfx = pfx.Masked()
			if owner, dup := seenCIDRs[pfx]; dup {
				return fmt.Errorf("CIDR %q assigned to both %q and %q", pfx.String(), owner, n.Name)
			}
			seenCIDRs[pfx] = n.Name
			normalizedCIDRs = append(normalizedCIDRs, pfx.String())
		}
		n.CIDRs = normalizedCIDRs

		n.DeckNexusURL = strings.TrimRight(strings.TrimSpace(n.DeckNexusURL), "/")
	}

	return nil
}

// Save validates and writes cfg as TOML to path (defaulting to DefaultConfigPath if empty) with 0600 permissions.
func Save(path string, cfg *Config) error {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return err
		}
	}
	expandedPath, err := expandHome(path)
	if err != nil {
		return err
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		return err
	}

	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(cfg); err != nil {
		return fmt.Errorf("encode config: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(expandedPath), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.WriteFile(expandedPath, buf.Bytes(), 0o600); err != nil {
		return fmt.Errorf("write config %q: %w", expandedPath, err)
	}
	return nil
}

// UpsertNetwork loads path (or initializes default config if missing), inserts or replaces netCfg by Name, and saves.
func UpsertNetwork(path string, netCfg NetworkConfig) (*Config, error) {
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

	var cfg *Config
	if _, err := os.Stat(expandedPath); err == nil {
		cfg, err = Load(expandedPath)
		if err != nil {
			return nil, err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		cfg = &Config{
			Proxy: ProxyConfig{
				Socks5Addr: DefaultSocks5Addr,
				HTTPAddr:   DefaultHTTPAddr,
				Fallback:   FallbackDirect,
			},
		}
	} else {
		return nil, fmt.Errorf("stat config %q: %w", expandedPath, err)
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

	if err := Save(expandedPath, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// NormalizeDomain lowercases a domain/suffix and strips leading/trailing dots and spaces.
func NormalizeDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	d = strings.Trim(d, ".")
	return d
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
