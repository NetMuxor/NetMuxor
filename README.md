# NetMuxor

NetMuxor is a single-binary Headscale/Tailscale userspace muxer written in Go. It embeds multiple `tailscale.com/tsnet` nodes in-process and exposes a unified local SOCKS5 proxy, HTTP/CONNECT proxy, and PAC endpoint that routes connections by hostname suffix—leaving your primary system `tailscaled` (TUN + MagicDNS) untouched.

## Features

- **Single binary, zero root**: Runs unprivileged userspace `tsnet` nodes with per-network state under `~/.local/share/netmuxor/<name>`.
- **Unified hostname-based routing**: One SOCKS5 port (`127.0.0.1:1055`) and one HTTP/PAC port (`127.0.0.1:1056`) route requests to the right Headscale or Tailscale network using longest-suffix-wins domain matching and longest-prefix-wins CIDR matching.
- **Auto-discovered routes**: Each node's live status feeds the route table — its MagicDNS suffix, peer hostnames (full and short, e.g. `box`), peer `100.x` IPs, primary subnet routes, and extra DNS records route through the right net with no manual enumeration. Opt out per network with `auto_discover = false`.
- **Per-network isolation**: One net failing to start or sitting in `NeedsLogin` never takes the others down; its routes fail fast with the state (and auth URL) instead of hanging. `netmuxor status` shows state, peers, health, and discovered routes per net.
- **Priority + failover**: Two nets may claim the same domain/CIDR with distinct `priority` values (lower wins); dials fail over to the next candidate, and health-aware selection skips nets that cannot dial.
- **Hot reload**: Edit `config.toml`, then `netmuxor reload` (or SIGHUP) — networks are added/removed/restarted as needed and route-only changes apply without touching nodes. DeckNexus enroll/sync apply live the same way. `netmuxor route <host>` explains any routing decision.
- **Primary tailnet coexistence**: With `fallback = "direct"` (the default), unmatched hosts—including your primary system `tailscaled` tailnet and the public internet—dial directly via the OS network stack.
- **Drop-in SSH integration**: `netmuxor dial %h %p` acts as an SSH `ProxyCommand` without needing `nc -X 5`.
- **Browser PAC auto-config**: Serve `http://127.0.0.1:1056/proxy.pac` so only matching tailnet/headscale domains traverse the proxy. The PAC mirrors the router, including IPv6 CIDRs and `fallback = "reject"`.
- **Safe by default**: The unauthenticated proxies refuse non-loopback binds unless `proxy.allow_non_loopback = true`; config writes are atomic `0600`, preserve comments and `env:` auth-key references, and never expand secrets to disk.

## Quickstart

### 1. Build

```bash
go build -o bin/netmuxor ./cmd/netmuxor
```

Or with CMake, which installs to `/usr/local/bin` by default:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
sudo cmake --install build   # -> /usr/local/bin/netmuxor
```

`ctest --test-dir build` runs the Go test suite; `sudo cmake --build build --target uninstall` removes the installed files. Override the destination with `-DCMAKE_INSTALL_PREFIX=/some/prefix` at configure time.

### 2. Configure

Generate a starter config at `~/.config/netmuxor/config.toml` (or copy `config.example.toml`):

```bash
./bin/netmuxor init
```

Edit `~/.config/netmuxor/config.toml` with your Headscale `control_url`, Tailscale/Headscale `domains`, and optional `auth_key` (`env:VAR_NAME` is supported).

### 3. Start NetMuxor

```bash
./bin/netmuxor up
```

On first launch without an `auth_key`, each node prints its interactive login URL to stderr (prefixed with `[netmuxor/<name>]`). You can also inspect live status and login URLs in another terminal:

```bash
./bin/netmuxor status
./bin/netmuxor route db.hs1.internal   # which net, via which rule, and why
./bin/netmuxor reload                  # after editing config.toml
```

A network needs no `domains`/`cidrs` at all if auto-discovery is on (the default): once it authenticates, its MagicDNS suffix, peers, and subnet routes become routable automatically. Explicit `domains`/`cidrs` remain useful for split-DNS names and subnets the control plane doesn't advertise, and always outrank discovered claims.

## Client Integration

### SSH (`~/.ssh/config`)

Route specific Headscale/Tailscale suffixes through NetMuxor automatically:

```sshconfig
Host *.hs1.internal *.work-tailnet.ts.net
    ProxyCommand /path/to/netmuxor dial %h %p
```

Your primary system `tailscaled` hosts can continue connecting directly with zero changes.

### Browsers (PAC)

Point your browser or desktop proxy settings to:

```text
http://127.0.0.1:1056/proxy.pac
```

Or use `netmuxor pac` to inspect the generated PAC script.

### CLI tools (`curl`, etc.)

```bash
curl --proxy socks5h://127.0.0.1:1055 http://service.hs1.internal:8080/healthz
```

## DeckNexus Integration

If you run [DeckNexus](https://decknexus.axonwall.com) in front of Headscale + Axonwall firewalls, NetMuxor can authenticate directly against your DeckNexus portal, mint a Headscale Pre-Auth Key, and sync all granted Axonwall subnet CIDRs into `config.toml` automatically:

### Enroll a DeckNexus portal

```bash
./bin/netmuxor decknexus enroll \
  -url https://portal.axonwall.com \
  -name axonwall \
  -domains axonwall.internal
```

NetMuxor will prompt for your DeckNexus credentials (or read `DECKNEXUS_USERNAME` / `DECKNEXUS_PASSWORD`), fetch `/api/config/public` for the Headscale URL, mint a key via `/api/decks/preauth`, fetch granted subnets from `/api/nexus`, and write the network entry to `~/.config/netmuxor/config.toml` (`0600` permissions).

### Refresh granted subnets after LDAP group changes

```bash
./bin/netmuxor decknexus sync -name axonwall
```

Requests to any synced CIDR (e.g., `10.42.1.25:5432`) are matched via longest-prefix-wins in NetMuxor's SOCKS5, HTTP/CONNECT, and PAC (`isInNet(...)`) routers. Both enroll and sync preserve the rest of your config file (comments and `env:` references included) and, when the daemon is running, apply the change live via reload — no restart needed.

## Primary Tailnet Coexistence & Migration Path

- **Coexistence (Default)**: Keep your primary `tailscaled` systemd service running with full L3 TUN and MagicDNS (`100.100.100.100`). Only configure your *secondary* Headscale and Tailscale networks in NetMuxor. Because `fallback = "direct"`, any host not matching a NetMuxor domain dials through your normal OS stack (including your primary `tailscaled`).
- **Migration**: If you later want NetMuxor to manage your primary tailnet too, add it as another `[[networks]]` entry in `config.toml`, authenticate it via `netmuxor up`, and stop/disable the system `tailscaled` service once verified. (Note: `tsnet` userspace networking supports TCP/UDP proxying via SOCKS5/HTTP; raw ICMP `ping` or L3 subnet routing still requires a kernel TUN daemon.)
