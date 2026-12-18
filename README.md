# kill-switch

Kernel-level VPN Kill Switch with a lightweight native UI.

Currently supports **macOS** (`pf` packet filter + native SwiftUI/AppKit app) for **Clash Mi**, **Clash Verge Rev**, and **Mihomo (Clash Meta)** TUN clients — with a clean structure for future Windows (`Windows Defender Firewall`) and Linux (`nftables`) backends.

## Why?

- **Clash Verge Rev** on macOS uses a raw BSD `utun` without Apple's `NEPacketTunnelProvider` kill switch — if the core crashes or stops, traffic silently falls back to your ISP.
- **Clash Mi** on macOS includes Apple's `include_all_networks` kill switch while connected, but intentionally stops the tunnel on `Cmd+Q` / Disconnect.
- **`kill-switch`** adds an OS-kernel `pf` firewall anchor (`com.killswitch.vpn`) that blocks **100% of non-VPN IPv4, IPv6, and router DNS (`port 53`) leaks**, even when the VPN app is closed (`Cmd+Q`), disconnected, or crashed.

## How macOS `pf` Protection Works

When **LOCKED**, outbound traffic on physical interfaces (Wi-Fi / Ethernet / Tether) is strictly `block drop` except:

1. **Loopback (`lo0`) & active Mihomo TUN** (`172.19.0.1` for Clash Mi, `198.18.0.1` for Clash Verge Rev — disappears instantly when the tunnel stops, independent of dynamic `utunN` numbering).
2. **Router DNS leak guard:** explicit `block drop` to RFC1918 `{10/8, 172.16/12, 192.168/16}` port `53` outside the TUN.
3. **LAN, DHCP (`67:68`), and Tailscale mesh (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`)** so local routers, AirDrop, and Tailscale peers keep working.
4. **Encrypted DoH (`1.1.1.1:443`, `9.9.9.9:443` TCP)** so Mihomo can resolve domain-based VPN servers when reconnecting under lockdown.
5. **Your VPN server IPs (`<vpn_servers>`) & optional `DIRECT` domains (`<vpn_direct>`)** auto-discovered from Clash Mi, Clash Verge Rev, `~/.config/mihomo`, and optional `~/vpn-hub` (resolved via DoH `1.1.1.1` with automatic fake-IP filtering for `172.19.0.0/16` and `198.18.0.0/15`).
6. **Everything else (IPv4 + IPv6):** `block drop out quick`.

## Quick Start (macOS)

Requires macOS 13+ and Xcode Command Line Tools (`xcode-select --install`).

```bash
git clone https://github.com/timeofjohnny/kill-switch.git
cd kill-switch
./macos/scripts/build_app.sh
open "/Applications/VPN Kill Switch.app"
```

1. Open **VPN Kill Switch** from `/Applications`, Spotlight, or Dock.
2. Click **One-Click Setup (Admin Password)** inside the window and authenticate once with macOS password / Touch ID.
   - This installs a root-owned helper at `/usr/local/libexec/vpn-ks` (`root:wheel`, `0755`), symlinks `/usr/local/bin/vpn-ks`, and writes a `visudo`-validated rule at `/etc/sudoers.d/kill-switch` allowing passwordless `on`, `off`, `status`, `status --json`, `sync`, `boot-enable`, and `boot-disable` **only** on that root-owned file.
3. Toggle the Kill Switch on/off, enable **Enable on Mac Startup**, manage **Direct Domains (Bypass VPN)**, or sync server IPs in **1 click without a password**.
   - **Direct Domains** lets you add, toggle (comment/uncomment `# [off]`), group (collapsible dropdowns via `# from <parent>` inline comments), or remove bypass domains right inside the app with smart subdomain detection, **opt-in timeout suggestions** (24h cached, with source-domain attribution and shared global CDN filtering), zero third-party APIs, and **pre-dial DNS-to-`pf` synchronization (`vpn-ks-dns`)**.
   - **Pre-dial DNS-to-`pf` Bridge (`vpn-ks-dns`, `127.0.0.1:10535`):** a lightweight native Swift `LaunchDaemon` (~150 KB, 0.0% idle CPU) that forwards Mihomo `DIRECT`-scoped DNS queries over encrypted DoH (`1.1.1.1` / `9.9.9.9`) and **synchronously runs `pfctl -T add`** for domains strictly matching your active `direct-domains.txt` *before* returning the DNS reply (with automatic `pfctl -T expire` cleanup). Eliminates first-load timeouts and broken images on short-TTL rotating CDNs without opening broad CDN CIDRs or affecting normal VPN traffic.
   - **Zero-Terminal Helper Updates:** when a newer `vpn-ks` CLI or `vpn-ks-dns` bridge is bundled in the app, the UI automatically offers a 1-click **Update** button.
   - **Enable on Mac Startup** installs a lightweight, zero-network `LaunchDaemon` (`/Library/LaunchDaemons/com.killswitch.vpn.boot.plist`, associated with `VPN Kill Switch.app` in macOS Login Items) that arms `pf` offline at early boot from cached `/etc/pf.anchors/` tables, self-heals `/etc/pf.conf` after macOS updates, and guards against boot races with Apple's `com.apple.pfctl`.
   - Works as a regular Dock/Spotlight window (ideal for notched MacBooks with limited menu bar space), with an optional **Menu Bar Icon** toggle right inside the window.
   - Dynamic Liquid Glass Dock icon reflects live status (emerald-cyan lock = LOCKED, gold-cyan `!` = Setup/Partial, dark slate slash = OFF) with **0.0% idle CPU** (pure kernel `kqueue` watcher, no background polling timer).
   - Quitting the UI (`Cmd+Q`) never changes the kernel `pf` state.

## CLI Usage

After setup, `vpn-ks` is available globally via `/usr/local/bin/vpn-ks`:

```bash
vpn-ks sync             # discover VPN server IPs & DIRECT domains (no sudo needed)
sudo vpn-ks direct-sync # fast sync of DIRECT domains & learned subdomains only
sudo vpn-ks on          # sync tables + enable kernel pf Kill Switch
sudo vpn-ks off         # disable Kill Switch & restore normal access
sudo vpn-ks boot-enable # install LaunchDaemon to auto-enable Kill Switch at Mac startup
sudo vpn-ks boot-disable# remove startup LaunchDaemon
sudo vpn-ks status      # show active TUN, pf status, startup mode, and server IP count
sudo vpn-ks status --json
```

### Custom DIRECT Domains & Extra Search Paths

- Optional file for custom `DIRECT` bypass domains (one per line):
  `~/Library/Application Support/vpn-ks/direct-domains.txt`
- Optional colon-separated extra directories to scan for YAML proxy/provider files:
  `VPN_KS_EXTRA_DIRS="/path/one:/path/two"`

## Complete Uninstall (macOS)

```bash
sudo ./macos/scripts/uninstall_privileged.sh
rm -rf "/Applications/VPN Kill Switch.app"
```

## Security Model

- The sudoers rule **never** grants `NOPASSWD` to user-writable files — only to `/usr/local/libexec/vpn-ks` owned by `root:wheel` (`0755`).
- `/etc/sudoers.d/kill-switch` is verified with `visudo -cf` before installation.
- `vpn-ks off` flushes the anchor, clears the anchor file (so rebooting never re-arms a disabled kill switch), and releases its own `pfctl -E` reference token via `pfctl -X`.

## Roadmap

- [x] macOS `pf` Kill Switch CLI (`Clash Mi` + `Clash Verge Rev` + `Mihomo`)
- [x] Native macOS SwiftUI/AppKit app (Dock window + optional menu bar + 1-click setup)
- [ ] Windows backend (`Windows Defender Firewall`)
- [ ] Linux backend (`nftables`)

## License

[MIT](LICENSE)
