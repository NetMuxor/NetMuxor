package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
	"netmuxor/internal/config"
	"netmuxor/internal/control"
	"netmuxor/internal/decknexus"
	"netmuxor/internal/mux"
	"netmuxor/internal/proxy"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "up":
		err = runUp(args)
	case "status":
		err = runStatus(args)
	case "dial":
		err = runDial(args)
	case "pac":
		err = runPAC(args)
	case "init":
		err = runInit(args)
	case "decknexus":
		err = runDeckNexus(args)
	case "version", "-v", "--version":
		fmt.Printf("netmuxor v%s\n", version)
		return
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `NetMuxor v%s - Headscale/Tailscale userspace muxer

Usage:
  netmuxor <command> [flags]

Commands:
  up         Start embedded tsnet nodes and unified SOCKS5 + HTTP/PAC proxies
  status     Show live status of managed networks from the running daemon
  dial       Dial host:port over SOCKS5 and bridge stdin/stdout (SSH ProxyCommand)
  pac        Print the generated Proxy Auto-Config (PAC) script
  init       Create a starter configuration file
  decknexus  Enroll or sync granted subnets from a DeckNexus portal
  version    Print NetMuxor version
`, version)
}

func runUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.toml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mgr := mux.NewManager(cfg, os.Stderr)
	fmt.Fprintf(os.Stderr, "[netmuxor] starting %d network(s)...\n", len(cfg.Networks))
	router, err := mgr.Start(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = mgr.Close()
	}()

	ctrlSrv, err := control.StartServer(cfg.ControlSocket, mgr)
	if err != nil {
		return err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = ctrlSrv.Close(shutCtx)
	}()

	socksLn, err := net.Listen("tcp", cfg.Proxy.Socks5Addr)
	if err != nil {
		return fmt.Errorf("listen SOCKS5 %q: %w", cfg.Proxy.Socks5Addr, err)
	}
	defer socksLn.Close()

	httpLn, err := net.Listen("tcp", cfg.Proxy.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen HTTP %q: %w", cfg.Proxy.HTTPAddr, err)
	}
	defer httpLn.Close()

	socksSrv := proxy.NewSOCKS5Server(router, func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "[netmuxor/socks5] "+format+"\n", args...)
	})
	httpHandler := proxy.NewHTTPHandler(router, cfg.Proxy.HTTPAddr, func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "[netmuxor/http] "+format+"\n", args...)
	})
	httpSrv := &http.Server{Handler: httpHandler}

	errCh := make(chan error, 2)
	go func() {
		if err := socksSrv.Serve(ctx, socksLn); err != nil {
			errCh <- fmt.Errorf("socks5 server: %w", err)
		}
	}()
	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http proxy server: %w", err)
		}
	}()

	fmt.Fprintf(os.Stderr, "[netmuxor] SOCKS5 listening on %s\n", cfg.Proxy.Socks5Addr)
	fmt.Fprintf(os.Stderr, "[netmuxor] HTTP/PAC listening on http://%s/proxy.pac\n", cfg.Proxy.HTTPAddr)
	fmt.Fprintf(os.Stderr, "[netmuxor] control socket at %s (fallback=%s)\n", cfg.ControlSocket, cfg.Proxy.Fallback)

	select {
	case <-ctx.Done():
		fmt.Fprintf(os.Stderr, "\n[netmuxor] shutting down...\n")
	case err := <-errCh:
		return err
	}

	_ = socksLn.Close()
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	return nil
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.toml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	statuses, err := control.ClientStatus(ctx, cfg.ControlSocket)
	if err != nil {
		return err
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NETWORK\tSTATE\tIPS\tDOMAINS\tAUTH / NOTE")
	for _, st := range statuses {
		ips := strings.Join(st.TailscaleIPs, ",")
		if ips == "" {
			ips = "-"
		}
		domains := strings.Join(st.Domains, ",")
		note := "-"
		if st.Error != "" {
			note = st.Error
		} else if st.AuthURL != "" {
			note = st.AuthURL
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", st.Name, st.BackendState, ips, domains, note)
	}
	return tw.Flush()
}

func runDial(args []string) error {
	fs := flag.NewFlagSet("dial", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.toml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	rest := fs.Args()
	if len(rest) != 2 {
		return errors.New("usage: netmuxor dial [-config path] <host> <port>")
	}
	host := rest[0]
	portNum, err := strconv.Atoi(rest[1])
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid port %q", rest[1])
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	conn, err := proxy.DialSOCKS5(ctx, cfg.Proxy.Socks5Addr, host, uint16(portNum))
	cancel()
	if err != nil {
		return err
	}
	defer conn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(conn, os.Stdin)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(os.Stdout, conn)
	}()
	wg.Wait()
	return nil
}

func runPAC(args []string) error {
	fs := flag.NewFlagSet("pac", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.toml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	dialers := make(map[string]mux.Dialer, len(cfg.Networks))
	noop := mux.DialFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("not dialing")
	})
	for _, n := range cfg.Networks {
		dialers[n.Name] = noop
	}

	router, err := mux.NewRouter(cfg.Networks, dialers, cfg.Proxy.Fallback)
	if err != nil {
		return err
	}
	fmt.Print(router.GeneratePAC(cfg.Proxy.HTTPAddr))
	return nil
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to write starter config.toml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	target := *cfgPath
	if target == "" {
		var err error
		target, err = config.DefaultConfigPath()
		if err != nil {
			return err
		}
	}

	if _, err := os.Stat(target); err == nil {
		return fmt.Errorf("config file already exists at %q", target)
	}

	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	if err := os.WriteFile(target, []byte(starterConfigTemplate), 0o600); err != nil {
		return fmt.Errorf("write config %q: %w", target, err)
	}

	fmt.Printf("Created starter config at %s\n", target)
	return nil
}

func runDeckNexus(args []string) error {
	if len(args) < 1 {
		printDeckNexusUsage()
		return errors.New("missing decknexus subcommand (expected enroll or sync)")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "enroll":
		return runDeckNexusEnroll(rest)
	case "sync":
		return runDeckNexusSync(rest)
	case "-h", "--help", "help":
		printDeckNexusUsage()
		return nil
	default:
		printDeckNexusUsage()
		return fmt.Errorf("unknown decknexus subcommand %q", sub)
	}
}

func printDeckNexusUsage() {
	fmt.Fprintf(os.Stderr, `Usage:
  netmuxor decknexus <action> [flags]

Actions:
  enroll   Authenticate to DeckNexus, mint a Headscale pre-auth key, sync granted CIDRs, and save to config.toml
  sync     Refresh granted CIDRs from DeckNexus for an already-configured network
`)
}

func runDeckNexusEnroll(args []string) error {
	fs := flag.NewFlagSet("decknexus enroll", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.toml")
	portalURL := fs.String("url", "", "DeckNexus portal URL (e.g. https://portal.axonwall.com)")
	name := fs.String("name", "", "network name in config.toml (defaults to portal host slug)")
	domainsRaw := fs.String("domains", "", "comma-separated domain suffixes to route (optional if granted CIDRs exist)")
	hostname := fs.String("hostname", "", "node hostname (optional)")
	username := fs.String("user", os.Getenv("DECKNEXUS_USERNAME"), "DeckNexus username (or DECKNEXUS_USERNAME)")
	password := fs.String("password", os.Getenv("DECKNEXUS_PASSWORD"), "DeckNexus password (or DECKNEXUS_PASSWORD)")
	ephemeral := fs.Bool("ephemeral", false, "mint ephemeral Headscale node key")
	reusable := fs.Bool("reusable", false, "mint reusable pre-auth key (admins only)")
	ttlMinutes := fs.Int("ttl", 60, "pre-auth key TTL in minutes")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*portalURL) == "" {
		return errors.New("-url is required")
	}

	netName := strings.TrimSpace(*name)
	if netName == "" {
		netName = slugFromPortalURL(*portalURL)
	}

	user, pass, err := resolveCredentials(*username, *password)
	if err != nil {
		return err
	}

	client, err := decknexus.NewClient(*portalURL)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pub, err := client.PublicConfig(ctx)
	if err != nil {
		return err
	}
	if _, err := client.Login(ctx, user, pass); err != nil {
		return err
	}
	preAuth, err := client.MintPreAuthKey(ctx, decknexus.PreAuthOptions{
		Reusable:   *reusable,
		Ephemeral:  *ephemeral,
		TTLMinutes: *ttlMinutes,
	})
	if err != nil {
		return err
	}
	nexusResp, err := client.Nexus(ctx)
	if err != nil {
		return err
	}

	cidrs := decknexus.GrantedCIDRs(nexusResp)
	domains := splitCSV(*domainsRaw)
	if len(domains) == 0 && len(cidrs) == 0 {
		return errors.New("DeckNexus returned no granted CIDRs and no -domains were specified; pass -domains to configure routing")
	}

	targetCfg := *cfgPath
	if targetCfg == "" {
		var derr error
		targetCfg, derr = config.DefaultConfigPath()
		if derr != nil {
			return derr
		}
	}

	netCfg := config.NetworkConfig{
		Name:         netName,
		ControlURL:   pub.HeadscalePublicURL,
		Hostname:     strings.TrimSpace(*hostname),
		AuthKey:      preAuth.PreAuthKey.Key,
		Domains:      domains,
		CIDRs:        cidrs,
		DeckNexusURL: strings.TrimRight(strings.TrimSpace(*portalURL), "/"),
		Ephemeral:    *ephemeral,
	}

	if _, err := config.UpsertNetwork(targetCfg, netCfg); err != nil {
		return err
	}

	fmt.Printf("Enrolled %q via %s\n", netName, pub.PortalName)
	fmt.Printf("  Headscale control URL: %s\n", pub.HeadscalePublicURL)
	fmt.Printf("  Granted CIDRs (%d):    %s\n", len(cidrs), formatOrNone(cidrs))
	fmt.Printf("  Routed domains (%d):   %s\n", len(domains), formatOrNone(domains))
	fmt.Printf("  Config saved (0600):   %s (pre-auth key stored securely)\n", targetCfg)
	return nil
}

func runDeckNexusSync(args []string) error {
	fs := flag.NewFlagSet("decknexus sync", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.toml")
	name := fs.String("name", "", "configured network name to sync")
	username := fs.String("user", os.Getenv("DECKNEXUS_USERNAME"), "DeckNexus username (or DECKNEXUS_USERNAME)")
	password := fs.String("password", os.Getenv("DECKNEXUS_PASSWORD"), "DeckNexus password (or DECKNEXUS_PASSWORD)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*name) == "" {
		return errors.New("-name is required")
	}

	targetCfg := *cfgPath
	if targetCfg == "" {
		var derr error
		targetCfg, derr = config.DefaultConfigPath()
		if derr != nil {
			return derr
		}
	}

	cfg, err := config.Load(targetCfg)
	if err != nil {
		return err
	}

	var found *config.NetworkConfig
	for i := range cfg.Networks {
		if cfg.Networks[i].Name == *name {
			found = &cfg.Networks[i]
			break
		}
	}
	if found == nil {
		return fmt.Errorf("network %q not found in %s", *name, targetCfg)
	}
	if found.DeckNexusURL == "" {
		return fmt.Errorf("network %q has no decknexus_url configured", *name)
	}

	user, pass, err := resolveCredentials(*username, *password)
	if err != nil {
		return err
	}

	client, err := decknexus.NewClient(found.DeckNexusURL)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if _, err := client.Login(ctx, user, pass); err != nil {
		return err
	}
	nexusResp, err := client.Nexus(ctx)
	if err != nil {
		return err
	}

	cidrs := decknexus.GrantedCIDRs(nexusResp)
	if len(cidrs) == 0 && len(found.Domains) == 0 {
		return errors.New("DeckNexus returned no granted CIDRs and network has no domains configured")
	}

	updated := *found
	updated.CIDRs = cidrs
	if _, err := config.UpsertNetwork(targetCfg, updated); err != nil {
		return err
	}

	fmt.Printf("Synced %q from %s\n", updated.Name, updated.DeckNexusURL)
	fmt.Printf("  Granted CIDRs (%d): %s\n", len(cidrs), formatOrNone(cidrs))
	return nil
}

func resolveCredentials(user, pass string) (string, string, error) {
	u := strings.TrimSpace(user)
	p := pass
	if u == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return "", "", errors.New("DeckNexus username required (-user or DECKNEXUS_USERNAME)")
		}
		fmt.Fprint(os.Stderr, "DeckNexus username: ")
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", "", fmt.Errorf("read username: %w", err)
		}
		u = strings.TrimSpace(line)
	}
	if p == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return "", "", errors.New("DeckNexus password required (-password or DECKNEXUS_PASSWORD)")
		}
		fmt.Fprint(os.Stderr, "DeckNexus password: ")
		rawPass, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", "", fmt.Errorf("read password: %w", err)
		}
		p = string(rawPass)
	}
	if u == "" || p == "" {
		return "", "", errors.New("username and password cannot be empty")
	}
	return u, p, nil
}

func slugFromPortalURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "decknexus"
	}
	host := strings.ToLower(u.Hostname())
	var b strings.Builder
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return "decknexus"
	}
	if len(slug) > 48 {
		slug = slug[:48]
	}
	return slug
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func formatOrNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}

const starterConfigTemplate = `# NetMuxor configuration
# Primary system tailscaled can stay untouched when fallback = "direct".

[proxy]
socks5_addr = "127.0.0.1:1055"
http_addr   = "127.0.0.1:1056"
fallback    = "direct" # "direct" (OS stack / primary tailscaled) or "reject"

# Example secondary Headscale network:
[[networks]]
name        = "hs1"
control_url = "https://hs1.example.com"
hostname    = "laptop-hs1"
domains     = ["hs1.internal"]
# auth_key  = "env:NETMUXOR_HS1_KEY"

# Example secondary Tailscale tailnet:
# [[networks]]
# name     = "ts-work"
# hostname = "laptop-work"
# domains  = ["work-tailnet.ts.net"]
`
