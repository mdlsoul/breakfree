# breakfree Architecture

`breakfree` unifies transparent proxying (`xray-core` / `sing-box`), encrypted DNS (`dnscrypt-proxy2`), fail-closed leak protection (per-service and strict global kill-switch), Device ACLs, packet processing for direct connections (`zapret2` / `nfqws2`), inbound servers, atomic geodata updates, and bounded diagnostics on OpenWrt 23.05, 24.10 (`opkg`), and 25.12+ (`apk`) using `ucode`, `fw4`/nftables, `procd`, and LuCI.

## Traffic & Control Flow

![Sites in rules go through xray or sing-box to the proxy server, other sites through Zapret2, other ports straight through Linux](images/en/arch-traffic.svg)

This is the picture with the default route set to direct. With the proxy as the default route, all ports go through xray or sing-box.

![While the proxy is on, it answers DNS. When it is off, a protected site gets no address](images/en/arch-dns.svg)

### In detail

This example uses the Selective profile, enabled protection and router DNS through `dnscrypt-proxy2` on port 5353. The listener and upstream depend on the detected DNS setup.

- LAN Client
  - DNS (:53)
    - Device ACL action=direct -> skip both DNS redirects, use the client's configured DNS
    - breakfree proxy UP -> inet breakfree dstnat (-1) -> core DNS (:1053)
      - Matched proxy/FakeDNS rule -> FakeIP (198.18.0.0/16, 2001:2::/48)
      - Proxy node hostnames -> local dnscrypt-proxy2 (:5353)
      - Direct/unmatched domains -> local dnscrypt-proxy2 (:5353)
    - breakfree proxy DOWN -> fw4 dstnat (10-breakfree-guard) -> dnsmasq (:53) -> dnscrypt-proxy2 (:5353)
      - `blocked-names.txt` (kill_switch=1 rules) -> 0.0.0.0 / ::
      - `allowed-names.txt` (proxy node hosts) -> exempt from name blocking
      - other domains -> normal encrypted DNS
  - TCP/UDP Data
    - inet `breakfree_guard` (own table; loaded together with fw4, so a firewall restart cannot drop it):
      - Device ACLs in order, first match wins: action=block drops LAN->WAN (LAN-to-LAN preserved), action=direct skips the protected sets
      - Drop FakeDNS pools (198.18.0.0/16, 2001:2::/48) when killswitch=1
      - Protected IP/CIDR/geoip sets (`breakfree_protected_v4`/`v6`, persisted in `/etc/breakfree/protected-cidrs.json`) dropped when proxy is DOWN
      - Optional reject DoT (853/tcp, 853/udp)
      - In `strict` mode when proxy DOWN: drop all forwarded LAN->WAN traffic
    - inet breakfree (also retained during a planned core swap):
      - Bypass RFC1918/reserved, node endpoint IPs, core mark 0xff and direct mark 0xfe
      - Apply ordered device overrides, including direct bypass and proxy ACL port filters
      - Capture FakeDNS pools (all ports) -> TProxy (:12345, mark 0x1)
      - Skip `bypass_tcp_ports` / `bypass_udp_ports` for real addresses
      - Capture proxy and block rule IP/CIDR/geoip sets (all TCP/UDP ports) and custom rule ports -> TProxy
      - Automatic capture -> TCP 80,443 and UDP 443 for a direct default, all ports otherwise
      - (proxied and blocked UDP and MAC-based proxy devices use extra listeners, see below)
    - Direct WAN egress (oifname @wan):
      - zapret2 (nfqws2) queues initial packets on configured ports, optionally excluding known node IPs

`block_quic` targets UDP 80 and 443 on proxy routes. The core applies it to proxy rules without explicit ports and the proxy default. Proxy device rules without a UDP port filter also have a prerouting drop.

### AmneziaWG and WARP

`procd` runs one `breakfree-awg` process per active tunnel. xray or sing-box connects to its authenticated SOCKS5 server on `127.0.0.1`. The tunnel's UDP socket uses mark 255 to bypass TProxy and zapret2. No network interface or system route is created. If the tunnel fails, the core cannot send that traffic directly.

## Packet Mark Allocation

| Mark | Owner | Purpose |
|---|---|---|
| `0x00000001` | `breakfree` TProxy | Policy route (`ip rule fwmark 0x1 lookup 100` -> `lo`) |
| `0x000000fe` (254) | `breakfree` Direct outbound | Direct outbound sockets from `xray`/`sing-box` bypass TProxy loop while staying eligible for `zapret2` |
| `0x000000ff` (255) | Proxy core and `breakfree-awg` | Proxy and tunnel sockets bypass TProxy and `zapret2` (the core enforces `so_mark` / `routing_mark` even on `Extra`/`Custom JSON`) |
| `0x40000000` | `zapret2` (`nfqws2`) | Set by `nfqws2` on every packet it sends itself |
| `0x20000000` | `zapret2` (`nfqws2`) | Packets queued to `nfqws2` after source NAT. Its own packets keep this mark and skip conntrack, otherwise fw4 drops them as invalid |
| `0x02000000` in the connection mark | `breakfree` TProxy | UDP handed to the core. ICMP errors of such a connection are dropped, so a late answer cannot make a device contact the server directly |

The bitmasks are disjoint by design so `breakfree` and `zapret2` never collide.

## Traffic Counters

The traffic totals of the Overview page come from a table of their own, `inet breakfree_stats`, with the named counters `up_tcp`, `up_udp`, `down_tcp` and `down_udp`. It is loaded in the same transaction as `inet breakfree` and runs right after it (`mangle + 1`): packets from devices that carry the TProxy mark are counted in `prerouting`, answers of the core in `output`, where its sockets are recognized by `socket transparent 1`. Dropped packets are not counted.

| Event | Traffic totals |
|---|---|
| `breakfree reload` without a core restart, `fw4 reload`, `firewall restart` | Kept: `flush table` removes only the rules, and declaring a named counter again keeps its value |
| Core start or restart, also after a crash | Reset by `tproxy.sh started` before the new core starts, so they cover the same time as **Core uptime** |
| `firewall stop`, `nft flush ruleset` | Lost with the table. Counting starts from zero when the rules are loaded again |

If the reset fails, the table is removed and the page shows no totals until the rules are loaded again. The counters in `inet breakfree` and in the guard are for diagnostics and start again with each new table.

The set `active_devices` in `inet breakfree` holds the MAC addresses that sent traffic to the core in the last 5 minutes. It is updated in rules of its own, so a full set cannot affect traffic, and the support archive hides the addresses.

## UDP Receive Buffers

`xray` leaves its transparent UDP listeners at the kernel default buffer (208 KB), and a short burst overflows it. breakfree asks for 1 MB per listener (512 KB with up to 192 MB RAM) through `customSockopt`; the kernel limits the value to `rmem_max` and then doubles it. This needs xray 26.9.9 or newer, older versions apply the option only to TCP. The memory is used only while packets wait. `rmem_default` stays unchanged. `sing-box` 1.14.11 has no such option, so its listeners keep the default.

`xray` has one observatory, so all its balancers are checked with one URL, the first one set. `sing-box` checks each balancer with its own URL.

## UDP Session Separation

`xray` and `sing-box` identify a transparent UDP session by the client's source address and port only. The first packet picks the outbound, and later packets from the same socket reuse it even if they go to another address. An app that contacts a direct address first and a proxied one second would send the second packet out direct.

`inet breakfree` prevents this by reading the IP, port and source conditions back from the generated core config, in the same order (`udp_steer_v4`/`udp_steer_v6`), and sending proxied UDP, blocked UDP and FakeDNS addresses to three extra listeners with their own session tables. Each MAC-based device rule with `action=proxy` also has its own TCP and UDP listener, because the core cannot see MAC addresses and an address learned earlier can be stale. The ports are the first free ones after `tproxy_port`.

Not covered, because the decision needs packet contents or data nftables does not have: rules by detected protocol, domain rules matched on a real IP address, and `geoip:` categories above 16,384 subnets. Proxied traffic to different nodes from one UDP socket still uses the node chosen first.

## Zero-Leak Reload Protocol

![Valid settings pass the check, then the guard and the proxy change. With an error the old settings stay](images/en/arch-apply.svg)

1. Acquire exclusive `flock` on `/var/lock/breakfree.lock`.
2. Generate all outputs to temporary staging paths (`.<name>.<pid>.tmp`).
3. Validate staged files BEFORE touching live state:
   - `xray run -test -config <staged>` or `sing-box check -c <staged>` (for core, bridge, AND each inbound server)
   - `breakfree-awg check <config>` for each required tunnel
   - `nft -c -f <staged-tproxy>` and `nft -c -f <staged-zapret>`
   - `fw4 -q check` (on DNS intercept and server WAN includes; rolled back on failure)
   If any check fails, remove temp files, record error in `/var/run/breakfree/status.json`, and change nothing else: core, servers, TProxy table, guard and name lists stay as they were in the last accepted config. This also holds after a reboot: `/etc/breakfree/accepted-guard.json` describes the last accepted guard, and it is loaded instead of the guard for a config that was never accepted. Two parts work on their own: an inbound server with an error (for example a port in use) is skipped while the rest of the config is accepted, and `zapret2` follows the current settings.
4. Apply Guard First:
   - Check the new guard (`nft -c`) and apply the `fw4` includes, then look at the rules in the kernel, because `fw4 reload` reports success even if `nft` refused them. Only then replace `inet breakfree_guard` in one nftables transaction. If any step fails, the guard in force has not been touched, the previous includes are restored and the config is rejected.
   - Runs that only refresh the guard (core crash, service stop, opening the strict gate) never adopt settings. They use the accepted config until a full run accepts another one. A config file with a syntax error is a rejected config too, not a disabled service, and switching breakfree off tears nothing down until that change is accepted. Such a run (`base.uc`) changes only the strict gate and does not load the configuration, lists or geodata. If an earlier run was interrupted, or the LAN interfaces changed in strict mode, the full generator decides.
   - Everything a config consists of is written next to its final place before the guard is replaced. If the flash or `/var/run` is full, the whole config is rejected. The renames that publish it are listed in a journal first, so a run that was killed, or a power cut, is finished by the next run or at boot.
   - Then atomically rename block/allow lists, send `SIGHUP` to `dnscrypt-proxy`, poll a newly blocked probe domain (up to 5 s) until `0.0.0.0` is returned, then `SIGHUP` `dnsmasq`. Only the host of a new node may be exempted earlier, if the current blocklist covers it: its address is needed for the check.
   - `/usr/share/nftables.d/ruleset-post/10-breakfree.nft` includes `/var/run/breakfree/fw4.d/*.nft`, so every firewall start loads the guard, TProxy and zapret2 tables in the same transaction. These files are copies of the tables in use, so a firewall reload during a core swap cannot load rules that the running core does not have yet. `firewall stop` still removes every table on the router, including these.
5. Diff-Aware Proxy Core Swap:
   - Compare the SHA-256 of the staged `core.json` with the one the running core was started with (`core.running.sha256`), and its launch parameters.
   - On a normal reload with unchanged hash and launch parameters, refresh `inet breakfree` via `nft -f` without restarting the running core. The traffic totals are kept. Device rule changes can still reset active connections.
   - If changed, swap `core.json` and re-register `procd` instances. The new `inet breakfree` replaces the old one after the old core has exited, so a core never gets traffic steered for other rules. Every table names the core config it was made for, and `tproxy.sh` refuses to load it while a core with another config runs. A core that is still there after 15 seconds is killed. If nftables refuses a table, no core runs until it is loaded, so the traffic it covers is dropped. In `strict` mode the gate can be closed without free space, and it opens only when the running core, the table in the kernel and the accepted config belong together. `inet breakfree` always drops captured traffic while no core listens, so no kind of restart lets it out. In `strict` mode the guard also drops all forwarded traffic until the new core listens.
   - If the core crashes, in per-service mode `logwrap.sh` removes `inet breakfree` and `inet breakfree_stats` until the core listens again: unprotected traffic goes direct, protected traffic stays blocked by the guard. In `strict` mode it blocks all forwarded traffic, normally within a few milliseconds of the crash. A core that does not listen within 60 seconds is restarted.
6. Sync `zapret2` independently without restarting the proxy core.

## Atomic Geodata & Scheduled Updates

- `geodata.uc` downloads `geosite.dat` and `geoip.dat` into RAM under `/tmp`, verifies minimum size (`>= 16 KB`), rejects HTML error pages, extracts configured `geosite:`/`geoip:` tags and performs reverse domain/IP lookups natively in `ucode` (zero `geoview` dependency), and tests against active `xray` config before atomic rename into `v2ray_asset_dir`.
- Managed cron jobs in `/etc/crontabs/root` (all cleaned on uninstall in `prerm`):
  - `# breakfree-ttl`: auto-reverts elevated `info`/`debug` logging back to `none` after `log_debug_ttl_min`.
  - `# breakfree-geodata`: periodic atomic geodata refresh when `geodata_auto_update=1`.
  - `# breakfree-subs`: hourly `subscribe.uc update-due --apply` checking each enabled subscription's `update_interval_hours`.
  - `# breakfree-lists`: hourly `rulelist.uc update-due --apply` refreshing remote URL rule lists cleanly into `/etc/breakfree/lists/<id>.txt`.

## File Layout on Router

| Path | Owner / Lifecycle |
|---|---|
| `/etc/config/breakfree` | Package conffile (`chmod 600`, secrets never world-readable) |
| `/etc/init.d/breakfree-guard` | Early boot guard (`START=17`) |
| `/etc/init.d/breakfree` | Main `procd` service (proxy core, AmneziaWG tunnels, inbound servers, UDP buffer profiles, cron, zapret2) |
| `/usr/share/breakfree/*.uc` | Native `ucode` modules (`load`, `base`, `match`, `toml`, `dns`, `core`, `awg`, `server`, `nft`, `zapret`, `subscribe`, `rulelist`, `geodata`, `probe`, `generate`, `status`, `subfilter`, `rollback`, `packages`, `redact`, `diag`, `migrate`) |
| `/etc/breakfree/awg/<id>.json` | Last working port and set of packet options |
| `/var/run/breakfree/awg/<id>.json` | Tunnel settings, keys and local SOCKS5 credentials (`chmod 600`) |
| `/usr/share/breakfree/*.sh` | `dnscrypt.sh`, `logwrap.sh`, `tproxy.sh`, `zapret.sh` |
| `/etc/breakfree/*.txt` | Persistent `blocked-names.txt`, `allowed-names.txt`, `zapret-*-exclude.txt` (`keep.d`) |
| `/etc/breakfree/lists/` | Atomic downloaded remote rule lists (`<id>.txt`, `keep.d`) |
| `/etc/breakfree/subs/` | Subscription JSON node caches (`<id>.json`, `chmod 600`, `keep.d`) |
| `/etc/breakfree/hwid` | Stable router ID (SHA-256 of `machine-id` or MAC address, never the raw value), created only when HWID headers are enabled for a subscription (`keep.d`) |
| `/etc/breakfree/protected-cidrs.json` | Persisted protected IP/CIDR/`geoip:` ranges for `fw4` guard (`keep.d`) |
| `/etc/breakfree/dns-pre-setup.json` | Optional `chmod 600` rollback snapshot created by opt-in `dns.uc setup` |
| `/etc/hotplug.d/dhcp/90-breakfree-acl` | Refreshes MAC-based Device ACLs on DHCP lease updates |
| `/etc/hotplug.d/iface/90-breakfree-wan` | Re-syncs `zapret2` WAN exclusions on WAN interface changes |
| `/var/run/breakfree/status.json` | Atomic status & capability report read by CLI and LuCI |
| `/var/run/breakfree/core.json` | Active validated xray/sing-box JSON config (`chmod 600`) |
| `/var/run/breakfree/bridge.json` | Optional validated authenticated loopback bridge config (`127.0.0.1:18100+`, `chmod 600`) |
| `/var/run/breakfree/cores.json` | Versions of the installed engines, asked again when their files change |
| `/var/run/breakfree/bridge.secret` | Ephemeral per-run random SOCKS5 bridge credentials (`chmod 600`, scrubbed by `redact.uc`) |
| `/var/run/breakfree/servers/*.json` | Validated per-server inbound configs (`chmod 600`) |
| `/usr/share/rpcd/ucode/luci.breakfree` | LuCI `rpcd` backend (`ubus call luci.breakfree ...`) |
| `/www/luci-static/resources/breakfree/` | `common.js`, `awg.js`, `entry.js`, `qr.js`, `breakfree.css` |
| `/www/luci-static/resources/view/breakfree/` | `status.js`, `rules.js`, `nodes.js`, `servers.js`, `diagnostics.js`, `settings.js` |

## Future Considerations

- **Optional Third Core (`mihomo`)**: Deferred post-v1.0; Clash/mihomo YAML subscription feeds are already natively parsed by `subscribe.uc` for `xray-core` and `sing-box`.
