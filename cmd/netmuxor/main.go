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

// version is stamped at build time via -ldflags "-X main.version=..."
// (CMake does this from the project version); this default applies to
// plain `go build`.
var version = "0.3.0"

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
	case "route":
		err = runRoute(args)
	case "reload":
		err = runReload(args)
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
  up         Start embedded tsnet nodes and unified SOCKS5 + HTTP/PAC + DNS proxies
  status     Show live status of managed networks from the running daemon
  route      Explain which network a host/IP would route through, and why
  reload     Ask the running daemon to re-read config.toml and apply it live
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
	resolvedCfgPath := *cfgPath
	if resolvedCfgPath == "" {
		resolvedCfgPath, err = config.DefaultConfigPath()
		if err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mgr := mux.NewManager(cfg, os.Stderr)
	router := mgr.Router()

	// Bind listeners before starting any node: a port clash or a second
	// daemon must fail fast without registering ephemeral nodes or
	// consuming auth keys.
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

	dnsAddr, dnsEnabled := cfg.Proxy.DNSListenAddr()
	var dnsUDP *net.UDPConn
	var dnsTCP net.Listener
	if dnsEnabled {
		udpAddr, err := net.ResolveUDPAddr("udp", dnsAddr)
		if err != nil {
			return fmt.Errorf("resolve DNS listen %q: %w", dnsAddr, err)
		}
		dnsUDP, err = net.ListenUDP("udp", udpAddr)
		if err != nil {
			return fmt.Errorf("listen DNS %q (udp): %w", dnsAddr, err)
		}
		defer dnsUDP.Close()
		dnsTCP, err = net.Listen("tcp", dnsAddr)
		if err != nil {
			return fmt.Errorf("listen DNS %q (tcp): %w", dnsAddr, err)
		}
		defer dnsTCP.Close()
	}

	reload := func(rctx context.Context) error {
		newCfg, err := config.Load(resolvedCfgPath)
		if err != nil {
			return err
		}
		if err := mgr.Reload(rctx, newCfg); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "[netmuxor] config reloaded: %d network(s), fallback=%s\n", len(newCfg.Networks), newCfg.Proxy.Fallback)
		return nil
	}

	ctrlSrv, err := control.StartServer(cfg.ControlSocket, mgr, reload)
	if err != nil {
		return err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = ctrlSrv.Close(shutCtx)
	}()

	fmt.Fprintf(os.Stderr, "[netmuxor] starting %d network(s)...\n", len(cfg.Networks))
	if _, err := mgr.Start(ctx); err != nil {
		return err
	}
	defer func() {
		_ = mgr.Close()
	}()
	for _, st := range mgr.Status(ctx) {
		if st.Error != "" {
			fmt.Fprintf(os.Stderr, "[netmuxor/%s] degraded: %s\n", st.Name, st.Error)
		} else if st.AuthURL != "" {
			fmt.Fprintf(os.Stderr, "[netmuxor/%s] needs authentication: %s\n", st.Name, st.AuthURL)
		}
	}

	// SIGHUP reloads the config live (same as `netmuxor reload`).
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)
	go func() {
		for range hupCh {
			rctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			if err := reload(rctx); err != nil {
				fmt.Fprintf(os.Stderr, "[netmuxor] reload failed (keeping previous config): %v\n", err)
			}
			cancel()
		}
	}()

	socksSrv := proxy.NewSOCKS5Server(router, func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "[netmuxor/socks5] "+format+"\n", args...)
	})
	httpHandler := proxy.NewHTTPHandler(router, cfg.Proxy.HTTPAddr, func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "[netmuxor/http] "+format+"\n", args...)
	})
	httpSrv := &http.Server{
		Handler:           httpHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 4)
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
	if dnsEnabled {
		dnsSrv := proxy.NewDNSServer(router, cfg.Proxy.DNSUpstreamAddr(), func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "[netmuxor/dns] "+format+"\n", args...)
		})
		go func() {
			if err := dnsSrv.ServeUDP(ctx, dnsUDP); err != nil {
				errCh <- fmt.Errorf("dns server (udp): %w", err)
			}
		}()
		go func() {
			if err := dnsSrv.ServeTCP(ctx, dnsTCP); err != nil {
				errCh <- fmt.Errorf("dns server (tcp): %w", err)
			}
		}()
	}

	fmt.Fprintf(os.Stderr, "[netmuxor] SOCKS5 listening on %s\n", cfg.Proxy.Socks5Addr)
	fmt.Fprintf(os.Stderr, "[netmuxor] HTTP/PAC listening on http://%s/proxy.pac\n", cfg.Proxy.HTTPAddr)
	if dnsEnabled {
		fmt.Fprintf(os.Stderr, "[netmuxor] DNS mux listening on %s (udp+tcp, upstream %s)\n", dnsAddr, cfg.Proxy.DNSUpstreamAddr())
	}
	fmt.Fprintf(os.Stderr, "[netmuxor] control socket at %s (fallback=%s)\n", cfg.ControlSocket, cfg.Proxy.Fallback)

	var runErr error
	select {
	case <-ctx.Done():
		fmt.Fprintf(os.Stderr, "\n[netmuxor] shutting down...\n")
	case runErr = <-errCh:
	}

	_ = socksLn.Close()
	if dnsUDP != nil {
		_ = dnsUDP.Close()
	}
	if dnsTCP != nil {
		_ = dnsTCP.Close()
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	return runErr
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

	if dnsAddr, enabled := cfg.Proxy.DNSListenAddr(); enabled {
		fmt.Printf("DNS mux: %s (udp+tcp, upstream %s, fallback=%s)\n", dnsAddr, cfg.Proxy.DNSUpstreamAddr(), cfg.Proxy.Fallback)
	} else {
		fmt.Println("DNS mux: disabled (proxy.dns_listen = \"\")")
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NETWORK\tSTATE\tPEERS\tIPS\tROUTES\tAUTH / NOTE")
	for _, st := range statuses {
		ips := strings.Join(st.TailscaleIPs, ",")
		if ips == "" {
			ips = "-"
		}
		routes := append([]string(nil), st.Domains...)
		routes = append(routes, st.CIDRs...)
		for _, d := range st.DiscoveredDomains {
			routes = append(routes, d+" (discovered)")
		}
		if st.DiscoveredHosts > 0 || st.DiscoveredCIDRs > 0 {
			routes = append(routes, fmt.Sprintf("+%d hosts/+%d cidrs discovered", st.DiscoveredHosts, st.DiscoveredCIDRs))
		}
		note := "-"
		if st.Error != "" {
			note = st.Error
		} else if st.AuthURL != "" {
			note = st.AuthURL
		} else if len(st.Health) > 0 {
			note = strings.Join(st.Health, "; ")
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", st.Name, st.BackendState, st.PeerCount, ips, strings.Join(routes, ","), note)
	}
	return tw.Flush()
}

func runRoute(args []string) error {
	fs := flag.NewFlagSet("route", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.toml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) != 1 {
		return errors.New("usage: netmuxor route [-config path] <host[:port]|ip[:port]>")
	}
	host := rest[0]

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dec, err := control.ClientRoute(ctx, cfg.ControlSocket, host)
	if err != nil {
		// Daemon not running: answer from config alone and say so —
		// discovered routes and health are unavailable offline.
		dialers := make(map[string]mux.Dialer, len(cfg.Networks))
		noop := mux.DialFunc(func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("not dialing")
		})
		for _, n := range cfg.Networks {
			dialers[n.Name] = noop
		}
		router, rerr := mux.NewRouter(cfg.Networks, dialers, cfg.Proxy.Fallback)
		if rerr != nil {
			return rerr
		}
		offline := router.Explain(host)
		dec = &offline
		fmt.Println("(daemon not reachable; config-only answer, discovered routes/health unavailable)")
	}

	fmt.Printf("%s -> %s (fallback=%s)\n", dec.Host, orNone(dec.Network), dec.Fallback)
	for i, c := range dec.Candidates {
		marker := " "
		if c.Network == dec.Network {
			marker = "*"
		}
		state := c.State
		if state == "" {
			state = "unknown"
		}
		fmt.Printf(" %s %d. %-16s via %-28s source=%s priority=%d state=%s\n",
			marker, i+1, c.Network, c.Rule, c.Source, c.Priority, state)
	}
	if dec.Note != "" {
		fmt.Println(dec.Note)
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "(rejected)"
	}
	return s
}

func runReload(args []string) error {
	fs := flag.NewFlagSet("reload", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.toml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	if err := control.ClientReload(ctx, cfg.ControlSocket); err != nil {
		return err
	}
	fmt.Println("Daemon reloaded config.")
	return nil
}

// notifyDaemonReload asks a running daemon to apply the config just
// written, reporting whether it took effect live.
func notifyDaemonReload(cfgPath string) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Printf("  Live reload:   skipped (config reload check failed: %v)\n", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	if err := control.ClientReload(ctx, cfg.ControlSocket); err != nil {
		fmt.Printf("  Live reload:   daemon not reachable; changes apply on next `netmuxor up` (%v)\n", err)
		return
	}
	fmt.Println("  Live reload:   applied to the running daemon")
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

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(conn, os.Stdin)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(os.Stdout, conn)
		done <- struct{}{}
	}()
	// Whichever direction ends first ends the session: if the remote
	// closes, don't hang waiting on stdin (SSH ProxyCommand would
	// otherwise wedge), and vice versa.
	<-done
	_ = conn.Close()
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

	cidrs, skipped := decknexus.GrantedCIDRsDetailed(nexusResp)
	domains := splitCSV(*domainsRaw)

	targetCfg := *cfgPath
	if targetCfg == "" {
		var derr error
		targetCfg, derr = config.DefaultConfigPath()
		if derr != nil {
			return derr
		}
	}

	// Re-enrolling an existing network merges into its entry instead of
	// clobbering locally configured domains/hostname/priority.
	netCfg := config.NetworkConfig{Name: netName}
	if existing, err := config.Load(targetCfg); err == nil {
		for _, n := range existing.Networks {
			if n.Name == netName {
				netCfg = n
				break
			}
		}
	}
	if len(domains) == 0 {
		domains = netCfg.Domains
	}
	if len(domains) == 0 && len(cidrs) == 0 {
		return errors.New("DeckNexus returned no granted CIDRs and no -domains were specified; pass -domains to configure routing")
	}
	netCfg.ControlURL = pub.HeadscalePublicURL
	if strings.TrimSpace(*hostname) != "" {
		netCfg.Hostname = strings.TrimSpace(*hostname)
	}
	netCfg.AuthKey = preAuth.PreAuthKey.Key
	netCfg.Domains = domains
	netCfg.CIDRs = cidrs
	netCfg.DeckNexusURL = strings.TrimRight(strings.TrimSpace(*portalURL), "/")
	if *ephemeral {
		netCfg.Ephemeral = true
	}

	if _, err := config.UpsertNetwork(targetCfg, netCfg); err != nil {
		return err
	}

	fmt.Printf("Enrolled %q via %s\n", netName, pub.PortalName)
	fmt.Printf("  Headscale control URL: %s\n", pub.HeadscalePublicURL)
	fmt.Printf("  Granted CIDRs (%d):    %s\n", len(cidrs), formatOrNone(cidrs))
	if len(skipped) > 0 {
		fmt.Printf("  WARNING unparsable granted prefixes skipped: %s\n", strings.Join(skipped, ", "))
	}
	fmt.Printf("  Routed domains (%d):   %s\n", len(domains), formatOrNone(domains))
	fmt.Printf("  Config saved (0600):   %s (pre-auth key stored securely)\n", targetCfg)
	notifyDaemonReload(targetCfg)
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

	cidrs, skipped := decknexus.GrantedCIDRsDetailed(nexusResp)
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
	if len(skipped) > 0 {
		fmt.Printf("  WARNING unparsable granted prefixes skipped: %s\n", strings.Join(skipped, ", "))
	}
	notifyDaemonReload(targetCfg)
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
# Edit while the daemon runs, then apply live with: netmuxor reload
# (or SIGHUP). Check routing with: netmuxor route <host>

[proxy]
socks5_addr = "127.0.0.1:1055"
http_addr   = "127.0.0.1:1056"
dns_listen  = "127.0.0.1:1053" # DNS mux (udp+tcp); "" disables it
# dns_upstream = "1.1.1.1" # resolver for unmatched names when
# fallback = "direct" (default: first nameserver in /etc/resolv.conf)
fallback    = "direct" # "direct" (OS stack / primary tailscaled) or "reject"
# The proxies are unauthenticated; non-loopback binds require:
# allow_non_loopback = true

# Example secondary Headscale network. Domains/CIDRs listed here are
# explicit routes; by default NetMuxor also auto-discovers each net's
# MagicDNS suffix, peer hostnames/IPs, and subnet routes from its live
# status (auto_discover = false to opt out).
[[networks]]
name        = "hs1"
control_url = "https://hs1.example.com"
hostname    = "laptop-hs1"
domains     = ["hs1.internal"]
# auth_key  = "env:NETMUXOR_HS1_KEY"
# priority  = 10 # lower wins when two nets claim the same domain/CIDR;
#                # the other becomes a failover candidate

# Example secondary Tailscale tailnet:
# [[networks]]
# name     = "ts-work"
# hostname = "laptop-work"
# domains  = ["work-tailnet.ts.net"]
`
