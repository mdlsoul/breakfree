# breakfree UCI Configuration Schema (`/etc/config/breakfree`)

Reference for `breakfree` v1.1.x. Always restrict permissions (`chmod 600 /etc/config/breakfree`) because node and server sections contain credentials. Apply changes with `uci commit breakfree && chmod 600 /etc/config/breakfree && /etc/init.d/breakfree reload` (never edit `/var/run/breakfree/*` directly; `generate.uc` stages and validates everything before touching live state).

## 1. `config globals 'main'`

| Option | Default | Allowed values / notes |
| --- | --- | --- |
| `config_version` | `'1'` | Internal schema version; keep `'1'`. |
| `enabled` | `'1'` | `'1'` active, `'0'` passive (proxy stopped; use `'0'` when pre-seeding before cutover). |
| `active_profile` | `'selective'` | Section ID of a `config profile` (e.g. `'selective'`, `'global_proxy'`). |
| `core` | `'auto'` | `'auto'`, `'xray'`, `'sing-box'`. `'auto'` picks engine per node and enables loopback bridge if both are needed. |
| `tproxy_port` | `'12345'` | Local TProxy listener port. |
| `dns_port` | `'1053'` | Core internal DNS listener port (collides with Nikki/Mihomo if both run). |
| `socks_port` | `'1080'` | Local SOCKS5 inbound port on `127.0.0.1` (collides with Nikki/Mihomo if both run). |
| `ipv6` | `'1'` | `'1'` or `'0'`. Set `'0'` on IPv4-only WANs. |
| `udp_tproxy` | `'1'` | `'1'` or `'0'`. Transparent UDP capture. |
| `fakedns_enabled` | `'1'` | `'1'` or `'0'`. Master switch for FakeDNS. |
| `fakedns_v4` | `'198.18.0.0/16'` | IPv4 FakeDNS pool CIDR (must not overlap LAN/WAN). |
| `fakedns_v6` | `'2001:2::/48'` | IPv6 FakeDNS pool CIDR. |
| `remote_dns` | `'https://1.1.1.1/dns-query'` | Upstream DNS used by proxy core for proxied queries. |
| `remote_dns_detour` | `'proxy'` | `'proxy'` or `'direct'`. |
| `dns_strategy` | `'UseIP'` | `'UseIP'`, `'UseIPv4'`, `'UseIPv6'`. |
| `capture_tcp_mode` | `'auto'` | `'auto'`, `'common'`, `'all'`, `'custom'`. `'auto'` uses `'all'` when profile default is `proxy`/`block`, else `'common'`. |
| `capture_tcp_ports` | `'80,443'` | Comma-separated ports/ranges used when `capture_tcp_mode='custom'`. |
| `capture_udp_mode` | `'auto'` | `'auto'`, `'common'`, `'all'`, `'custom'`. |
| `capture_udp_ports` | `'443'` | Comma-separated ports/ranges used when `capture_udp_mode='custom'`. |
| `bypass_tcp_ports` | `''` | Ports excluded from TProxy capture. |
| `bypass_udp_ports` | `''` | UDP ports excluded from TProxy capture. |
| `block_quic` | `'1'` | `'1'` blocks UDP/443 on proxied connections when appropriate for TLS fallback. |
| `tune_udp_buffers` | `'1'` | `'1'` raises `net.core.rmem_max` / `wmem_max` for QUIC/Hysteria2. |
| `udp_buffer_profile` | `'recommended'` | `'default'`, `'recommended'` (4 MB), `'high'` (8 MB), `'custom'`. |
| `udp_buffer_kb` | `'4096'` | Buffer size in KB (`256`..`32768`) when `udp_buffer_profile='custom'`. |
| `geodata_source` | `'loyalsoldier'` | `'loyalsoldier'`, `'v2fly'`, `'runetfreedom'`, `'custom'`. |
| `geosite_url` / `geoip_url` | `''` | Custom URLs when `geodata_source='custom'`. |
| `geodata_auto_update` | `'1'` | `'1'` installs daily cron (`04:15`) checking `geodata_update_interval_days`. |
| `geodata_update_interval_days` | `'3'` | Refresh interval in days. |
| `v2ray_asset_dir` | `'/usr/share/v2ray'` | Directory holding `geosite.dat` and `geoip.dat`. |
| `dnscrypt_protocol` | `'doh'` | `'doh'`, `'dnscrypt'`, `'both'`. Managed by `dns.uc`. |
| `dnscrypt_providers` | (list) | Provider IDs: `cloudflare`, `google`, `quad9`, `quad9_nofilter`, `adguard`, `quad9_dnscrypt`, `quad9_dnscrypt_nofilter`, `adguard_dnscrypt`, `adguard_dnscrypt_nofilter`, `cisco_dnscrypt`. |
| `dnscrypt_custom_stamps` | (list) | Custom `sdns://...` stamps or public resolver names. |
| `log_level` | `'none'` | `'none'`, `'warning'`, `'info'`, `'debug'`. `info`/`debug` auto-revert to `'none'` after `log_debug_ttl_min`. |
| `log_max_kb` | `'256'` | Bounded RAM log cap per process. |
| `log_debug_ttl_min` | `'15'` | Minutes before `info`/`debug` auto-reverts via cron. |
| `log_blocked_dns` | `'0'` | `'1'` logs blocked queries from `dnscrypt-proxy2`. |
| `remote_syslog_enabled` | `'0'` | `'1'` enables remote syslog forwarding. |
| `remote_syslog_host` | `''` | Remote syslog host/IP. |
| `remote_syslog_port` | `'514'` | Remote syslog port. |
| `remote_syslog_proto` | `'udp'` | `'udp'` or `'tcp'`. |
| `remote_syslog_tag` | `'breakfree'` | Syslog tag prefix. |

## 2. `config killswitch 'killswitch'`

| Option | Default | Allowed values / notes |
| --- | --- | --- |
| `enabled` | `'1'` | `'1'` active, `'0'` disabled (set `'0'` during pre-seed). |
| `mode` | `'per_service'` | `'per_service'` (blocks rules with `kill_switch='1'` via secure DNS + `inet breakfree_guard`) or `'strict'` (blocks ALL forwarded LAN->WAN traffic whenever proxy core is down). Never enable `'strict'` during initial cutover. |
| `fake_pool_guard` | `'1'` | `'1'` drops leaked packets to `fakedns_v4` / `fakedns_v6` in `forward`. |
| `dns_intercept` | `'1'` | `'1'` redirects plain LAN TCP/UDP `:53` to the router in `fw4 dstnat`. |
| `block_dot` | `'1'` | `'1'` rejects LAN TCP/UDP `:853` (DoT / DoQ) so devices cannot bypass router DNS. |
| `flush_conntrack` | `'0'` | `'1'` flushes `/proc/net/nf_conntrack` on proxy stop/core swap. |

## 3. `config zapret 'zapret'`

| Option | Default | Allowed values / notes |
| --- | --- | --- |
| `enabled` | `'0'` | `'1'` enables built-in `nfqws2` via `/etc/init.d/breakfree-zapret`. |
| `auto_exclude_nodes` | `'1'` | `'1'` resolves and excludes all configured proxy node IPs from Zapret2. |
| `ports_tcp` | `'80,443'` | Comma-separated TCP ports/ranges or `'all'`. |
| `ports_udp` | `'443'` | Comma-separated UDP ports/ranges or `'all'`. |
| `pkt_out_tcp` / `pkt_in_tcp` | `'9'` / `'3'` | Original / reply packet window queued to `nfqws2`. |
| `pkt_out_udp` / `pkt_in_udp` | `'5'` / `'3'` | Original / reply UDP packet window queued to `nfqws2`. |
| `mark_pre` / `mark_post` | `'0x40000000'` / `'0x20000000'` | Reserved Zapret2 marks; do not change unless avoiding a deliberate conflict. |
| `strategy_preset` | `'tls_multisplit'` | `'tls_multisplit'`, `'tls_quic_split'`, `'tls_quic_messengers'`, `'custom'`. |
| `custom_args` | `''` | Raw `nfqws2` args when `strategy_preset='custom'`. Supports `--ipset=list:<id>` and `--ipset-exclude=list:<id>`. |
| `exclude_hosts` / `exclude_ips` / `exclude_list` | (lists) | Domains, IPs/CIDRs, or `rule_list` IDs excluded from Zapret2. |

## 4. `config profile '<id>'`

Built-in IDs: `selective`, `global_proxy`.

| Option | Default | Notes |
| --- | --- | --- |
| `name` | required | Display name. |
| `default_action` | `'direct'` | `'direct'`, `'proxy'`, `'block'`. |
| `default_node` | `''` | Node ID, `'bal:<balancer_id>'`, or `'iface:<dev>'` used when `default_action='proxy'` or a rule omits `node`. |
| `fakedns` | `'1'` | `'1'` enables FakeDNS for this profile. |
| `real_dns_for_geoip` | `'0'` | `'1'` resolves real IPs for `geoip:` matching (default `'1'` in `global_proxy`). |

## 5. `config node '<id>'`

Do **not** echo raw share URIs or `parse_link` / `awg_import` JSON output into chat (both return `uuid` and `password` in cleartext!). Parse from a router-side `umask 077` file (or old UCI config) and write straight to UCI, printing only the ID and protocol:

```sh
# Example: import a URI from a chmod-600 file /tmp/uri.txt into node ID 'node_main' without printing secrets
ucode -e '
import * as fs from "fs";
import * as uci from "uci";
let load = loadfile("/usr/share/breakfree/load.uc")();
let uri = trim(fs.readfile("/tmp/uri.txt") || "");
fs.unlink("/tmp/uri.txt");
let res = load("core").parse_share_link(uri);
if (!res || res.error || !res.node) { print(`ERR: ${res?.error || "invalid URI"}\n`); exit(1); }
let id = "node_main", cur = uci.cursor();
if (cur.get("breakfree", id)) { print(`ERR: section ${id} already exists\n`); exit(1); }
if (!cur.set("breakfree", id, "node") || !cur.set("breakfree", id, "enabled", "1")) { print("ERR: uci set failed\n"); exit(1); }
for (let k, v in res.node) if (k != "id" && v != null && v != "") cur.set("breakfree", id, k, `${v}`);
if (!cur.commit("breakfree")) { print("ERR: uci commit failed\n"); exit(1); }
fs.chmod("/etc/config/breakfree", 0o600);
print(`OK id=${id} protocol=${res.node.protocol}\n`);
'
```

*(For an AmneziaWG `.conf` file on the router, use `load("awg").import_text(fs.readfile("/tmp/awg.conf") || "")` in the same pattern — it returns `{ ok: true, node: { ... } }` without printing keys to chat.)*

Core `node` options:
- Common: `name`, `enabled` (**set explicitly to `'1'`**; omitted means disabled), `protocol` (`'vless'`, `'hysteria2'`, `'trojan'`, `'vmess'`, `'shadowsocks'`, `'tuic'`, `'anytls'`, `'naive'`, `'wireguard'`, `'amneziawg'`, `'socks'`, `'http'`), `address`, `port`, `core` (`'auto'`/`'xray'`/`'sing-box'`), `detour` (parent node ID for chaining), `subscription` (owning subscription ID), `group`, `domain_strategy`.
- Auth: `uuid` (VLESS/VMess/TUIC), `password` (Hysteria2/Trojan/SS/TUIC/AnyTLS/Naive/SOCKS/HTTP), `username` (Naive/SOCKS/HTTP), `method` (Shadowsocks cipher), `flow` (e.g. `'xtls-rprx-vision'`), `vless_encryption`.
- TLS / REALITY: `security` (`'none'`, `'tls'`, `'reality'`), `sni`, `fingerprint`, `alpn`, `insecure` (`'0'`/`'1'`), `reality_pbk`, `reality_sid`, `reality_spx`, `reality_pqv`, `ech_config`, `tls_fragment`.
- Transport: `transport` (`'tcp'`, `'ws'`, `'grpc'`, `'httpupgrade'`, `'xhttp'`), `ws_path`, `ws_host`, `grpc_service`, `xhttp_path`, `xhttp_host`, `xhttp_mode`, `xhttp_extra`.
- Hysteria2 / TUIC: `up_mbps`, `down_mbps`, `obfs_type` (`'salamander'`), `obfs_password`, `hop_ports`, `hop_interval`, `congestion_control`.
- NaiveProxy: `naive_quic` (`'0'`/`'1'`), `naive_quic_cc`, `insecure_concurrency`, `udp_over_tcp` (`'0'`/`'1'`).
- WireGuard / AmneziaWG: `wg_private_key`, `wg_public_key`, `wg_preshared_key`, `wg_address`, `wg_dns`, `wg_mtu`, `wg_keepalive`, `wg_reserved`, `awg_params`, `warp` (`'1'`/`'0'`), `awg_mask` (`'none'`, `'auto'`, `'quic'`, `'simple'`, `'strong'`, `'custom'`; `awg_params` is used only when `awg_mask` is `'custom'` or empty; `'auto'` probes `1.1.1.1` through the tunnel, so use it only when the server reaches the public internet; plain WireGuard imports default to `'none'`, WARP defaults to `'auto'`).
- Raw override: `json_mode` (`'form'`/`'extra'`/`'custom'`), `custom_json`.

## 6. `config subscription '<id>'` and `config balancer '<id>'`

- **`subscription`**: `name`, `enabled` (**set explicitly to `'1'`** — controls scheduled updates; `subscribe.uc` does not use `auto_update`), `url`, `update_interval_hours`, `update_interval_auto` (`'0'`/`'1'`, honors provider `profile-update-interval` header), `user_agent`, `custom_user_agent`, `fetch_via` (`'direct'` default, `'active'`, `<node_id>`, `'bal:<id>'`, or `'iface:<dev>'`), `fetch_fallback_direct` (`'1'`/`'0'`), `send_hwid` (`'0'`/`'1'`), `filter_info_nodes` (`'1'`/`'0'`), `name_match`, `include`, `exclude`, `filter_proto`, `filter_transport`, `filter_security`, `liveness_method` (`'off'` default, `'urltest'`, `'tcp'`, or `'icmp'`).
  Fetch via CLI: `/etc/init.d/breakfree update_sub <sub_id>` (writes cached nodes to `/etc/breakfree/subs/<id>.json`). When `liveness_method` is enabled, `subscribe.uc` probes nodes matching ordinary filters during preview, manual updates, and scheduled `update-due` (including `--file` updates), annotates negative verdicts on cached nodes while keeping the full parsed cache, preserves the previous cache if all checks fail or an active dynamic balancer would become empty, retains UDP-only nodes unverified under `'tcp'`, and protects explicitly referenced nodes from automatic hiding.
- **`balancer`**: `name`, `enabled` (`'1'`/`'0'`), `strategy` (`'failover'`, `'lowest_latency'` / `'urltest'`, `'load_balance'`), `list member '<node_id>'` (or `list source_sub '<sub_id>'` + `sub_include`/`sub_exclude`/`sub_max`), `test_url`, `interval`, `tolerance`. Reference in rules/profiles as `bal:<balancer_id>`.

## 7. `config rule '<id>'` and `config rule_list '<id>'`

Rules are evaluated in ascending numeric `order` (first match wins; tie-broken by file order).

| Option | Requirement | Notes |
| --- | --- | --- |
| `name` | required | Rule label. |
| `profile` | optional (`''`) | Profile ID (`'selective'`, `'global_proxy'`), or `''` for all profiles. |
| `enabled` | **set explicitly (`'1'`)** | Omitted is treated as disabled by the backend! |
| `order` | optional (`'100'`) | Integer priority (lower runs first). |
| `action` | **set explicitly** | `'proxy'`, `'direct'`, `'block'`. Do not omit! |
| `node` | optional (`''`) | Target node ID, `'bal:<id>'`, or `'iface:<dev>'` (when `action='proxy'`; empty uses profile `default_node`). |
| `kill_switch` | **set explicitly (`'1'`/`'0'`)** | `'1'` adds matched domains to `/etc/breakfree/blocked-names.txt` and CIDRs to `inet breakfree_guard` (requires Secure DNS for domain fail-closed). Omitted means `'0'`. |
| `fakedns` | **set explicitly (`'1'`/`'0'`)** | `'1'` uses FakeDNS for domain entries in this rule. Omitted means `'0'` (off)! |
| `list entry` | list | Prefixes: `domain:example.com`, `full:api.example.com`, `geosite:openai`, `geoip:ru`, `1.2.3.0/24`, `2001:db8::/32`, or a bare substring without prefix (e.g. `openai`, matched as `*openai*` in `dnscrypt-proxy2` and `domain_keyword` in `sing-box`). Note: `keyword:` and `regexp:` prefixes are rejected by `match.uc`. |
| `list remote_list` | list | References `config rule_list '<id>'`. |
| `network` | optional (`'tcp,udp'`) | `'tcp,udp'`, `'tcp'`, `'udp'`. |
| `ports` | optional (`''`) | Port filter (e.g. `'443'` or `'80,443'`). |
| `source_ip` | optional (`''`) | Client IP/CIDR filter. |
| `list sniff_protocol` | list | Sniff match (`'http'`, `'tls'`, `'quic'`, `'bittorrent'`). |

- **`rule_list`**: `name`, `enabled` (`'1'`/`'0'`), `url`, `format` (`'auto'`/`'domains'`/`'ips'`), `auto_update` (`'1'`/`'0'`), `update_interval_hours`. Fetch via `/etc/init.d/breakfree update_list <list_id>`.

## 8. `config acl '<id>'` (Per-Device Rules)

Evaluated **before** site rules in ascending `order`.

| Option | Requirement | Notes |
| --- | --- | --- |
| `name` | required | Device label. |
| `enabled` | **set explicitly (`'1'`)** | Omitted is treated as disabled! |
| `order` | optional (`'100'`) | Integer priority. |
| `match_type` | optional (`'ip'`) | `'mac'` or `'ip'` (IPv4/IPv6/CIDR). |
| `target` | required | Lowercase MAC (`aa:bb:cc:dd:ee:ff`) or IP/CIDR. |
| `action` | **set explicitly** | `'proxy'`, `'direct'`, `'block'`. Do not omit! |
| `node` | optional (`''`) | Target node ID or `bal:<id>` when `action='proxy'`. |
| `tcp_ports` / `udp_ports` | optional (`''`) | Port limits when `action='proxy'`. |

## 9. `config server '<id>'` and `config user '<id>'` (Inbound VPN Servers)

- **`user`**: `name`, `uuid`, `password`.
- **`server`**: `name`, `enabled` (**set explicitly to `'1'`**), `protocol` (`'hysteria2'`, `'vless'`, `'trojan'`, `'shadowsocks'`, `'vmess'`, `'tuic'`, `'socks'`, `'http'`, `'mixed'`), `core` (`'auto'`/`'xray'`/`'sing-box'`), `listen` (`'::'`), `port`, `security` (`'tls'`/`'reality'`/`'none'`), `transport` (`'tcp'`/`'ws'`/`'grpc'`/`'httpupgrade'`/`'xhttp'`), `list users '<user_id>'`, `firewall_allow` (`'1'`/`'0'`), `accept_lan` (`'0'`/`'1'`), `outbound_mode` (`'direct'`, `'node'`, `'breakfree'`), `outbound_node`, `tls_cert` (`'/etc/breakfree/server.pem'`), `tls_key` (`'/etc/breakfree/server.key'`), `reality_dest`, `reality_private_key`, `list reality_server_names`, `list reality_short_ids`, `up_mbps`, `down_mbps`, `obfs_type`, `obfs_password`, `masquerade`.

## 10. Minimal Safe Pre-Seed Example (for Migration)

```sh
cat > /etc/config/breakfree <<'EOF'
config globals 'main'
	option config_version '1'
	option enabled '0'
	option active_profile 'selective'
	option core 'auto'
	option ipv6 '1'
	option geodata_source 'loyalsoldier'
	option geodata_auto_update '1'

config killswitch 'killswitch'
	option enabled '0'
	option mode 'per_service'
	option fake_pool_guard '1'
	option dns_intercept '1'
	option block_dot '1'

config zapret 'zapret'
	option enabled '0'
	option auto_exclude_nodes '1'
	option strategy_preset 'tls_multisplit'

config profile 'selective'
	option name 'Selective'
	option default_action 'direct'
	option fakedns '1'

config profile 'global_proxy'
	option name 'Global Proxy'
	option default_action 'proxy'
	option fakedns '1'
	option real_dns_for_geoip '1'
EOF
chmod 600 /etc/config/breakfree
```
