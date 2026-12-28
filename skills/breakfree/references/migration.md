# breakfree Migration Reference (OpenWrt)

Verified migration recipes for replacing existing OpenWrt proxy, DPI bypass, and DNS services with `breakfree` (v1.1.2). Always follow the pre-seed + detached `start-stop-daemon` cutover flow in [../SKILL.md](../SKILL.md) so you do not cut your own SSH/API connection mid-switch.

## Support & Verification Matrix

| Service | Mechanism group | Lab status | Tested version(s) | Key trap |
| --- | --- | --- | --- | --- |
| **Podkop** | 1. sing-box + FakeIP | Verified 25.12 & 24.10 | `0.7.24` | FakeIP `198.18.0.0/15` overlap; `kill -9` leaves `127.0.0.42` + `noresolv=1` in `dhcp` |
| **Forkop** | 1. sing-box + FakeIP | Verified 25.12 | `2.0.0` | `sing-box-forkop` conflicts with `apk add sing-box`; hidden `S98forkop-state` service |
| **OpenClash** | 1. Mihomo + FakeIP | Verified 25.12 | `v0.48.002` | Leaves `firewall.openclash` include after stop; crash leaves `127.0.0.1#7874` + `cachesize=0` |
| **Nikki** | 1. Mihomo + TProxy/TUN | Verified 25.12 | `v1.27.0` | Ports `1053`/`1080` collide with breakfree; leaves `firewall.nikki` + `99-nikki` hotplug |
| **Momo** | 1. sing-box + TProxy/TUN | Same mechanism as Nikki | - | Same default marks/tables/ports (`1053`/`1080`) as Nikki; uses `sing-box` |
| **HomeProxy** | 1. sing-box + fw4 | Not on stock OpenWrt (ImmortalWrt) | - | Shares routing **table 100** with breakfree; writes `dnsmasq` forwarders in `confdir` |
| **Passwall2** | 2. Passwall / chinadns-ng | Verified 25.12 | `26.12.1-r1` | `install.sh` hard-blocks; **leaves `table inet passwall2` + `firewall.passwall2` even after uninstall**; second service `passwall2_server` |
| **Passwall (v1)** | 2. Passwall / chinadns-ng | Same mechanism as Passwall2 | - | Same firewall include, `chinadns-ng`, and `dnsmasq` rewrite pattern |
| **PBR** | 3. Policy routing | Verified 25.12 | `1.2.4-r4` | `stop` leaves `pbr_*` chains inside `inet fw4` until `fw4 restart` / package removal |
| **ruantiblock** | 3. Policy routing | Legacy (last tagged 22.03) | - | Uses `dnsmasq-full` nftset + custom `/etc/nftables.d` + cron |
| **zapret (v1)** | 4. DPI nfqueue | Verified 25.12 | `v72.20260307` | Shares mark `0x40000000` (queue 200); leaves `/etc/hotplug.d/iface/90-zapret` |
| **zapret2 (standalone)** | 4. DPI nfqueue | Verified 25.12 & 24.10 | `v0.9.20260307` | **Queue 300 collision**: standalone `nfqws2` blocks breakfree's `nfqws2` from binding queue 300; leaves `90-zapret2` hotplug |
| **youtubeUnblock** | 4. DPI nfqueue | Verified 25.12 | `v1.3.1` | **Leaves `chain youtubeUnblock` inside `inet fw4`** even after uninstall + `fw4 reload` |
| **https-dns-proxy** | 5. DNS forwarder | Verified 25.12 | `2026.05.06-r1` | **Leaves `127.0.0.1#5053`/`5054` in `dhcp.@dnsmasq[0].server` even after uninstall** |
| **AdGuard Home** | 5. DNS taking `:53` | Verified 25.12 & 24.10 | `1.0.3-r1` | Moves `dnsmasq` to `:5353`; supports DoQ (ask user before replacing) |
| **SmartDNS** | 5. DNS forwarder (DoQ) | Verified 25.12 | `48.5-r1` | Rewrites `dnsmasq` (`127.0.0.1#6053`, `noresolv=1`); supports DoQ (ask user) |
| **AdGuard `dnsproxy`** | 5. DNS forwarder (DoQ) | Verified 25.12 | `0.86.0-r2` | Uses `127.0.0.1:5353`; `stop` does **not** restore `dhcp.@dnsmasq[0]`; supports DoQ (ask user) |
| **Unbound** | 5. DNS taking `:53` | Verified 25.12 | `1.26.3-r1` | Moves `dnsmasq` to `:5353`; must restore `port='53'` before `dns.uc setup` |
| **Stubby** | 5. DNS forwarder (DoT) | Same mechanism as `dnsproxy` | - | Detected by `dns.uc` (`FOREIGN_PROBES`); clean `dnsmasq` forwarder after stop |
| **Existing `dnscrypt-proxy2`** | 5. Existing DNSCrypt | Verified 25.12 & 24.10 | `2.1.15-r2` | Foreign `blocked_names_file` blocks attach; ensure `noresolv='1'` before `setup` |

## Shared Disarm & Rollback Procedure

Never roll back by running `/etc/init.d/breakfree stop` alone: `stop` leaves `inet breakfree_guard` armed (blocking all LAN->WAN traffic in `strict` mode) and leaves `main.enabled='1'` + enabled `rc.d` links so WAN `ifup`, cron, or reboot restarts `breakfree` beside the old service. Also disable migrated `acl` sections, because `nft.uc` emits `acl block` drops independently of `killswitch.enabled`. Always disarm `breakfree` first:

```sh
[ ! -f /etc/breakfree/dns-pre-setup.json ] || ucode /usr/share/breakfree/dns.uc rollback
uci set breakfree.main.enabled='0'
uci set breakfree.killswitch.enabled='0'
uci set breakfree.zapret.enabled='0'
for a in $(uci show breakfree 2>/dev/null | sed -n 's/^breakfree\.\([^.=]*\)=acl$/\1/p'); do
  uci set "breakfree.$a.enabled=0"
done
uci commit breakfree && chmod 600 /etc/config/breakfree
/etc/init.d/breakfree reload
for s in breakfree breakfree-guard breakfree-zapret; do /etc/init.d/$s disable 2>/dev/null || true; done
```

Then enable and start the old service.

---

## Group 1: sing-box / Mihomo TProxy & TUN + FakeIP

Shared note: FakeIP pools overlap (`198.18.0.0/15` or `198.18.0.1/16` vs breakfree `198.18.0.0/16`). Clients with cached FakeIPs may need a DNS cache flush or a few seconds to re-query after cutover.

### Podkop (`podkop` 0.7.24)
- **Detect:** `/etc/init.d/podkop`, `nft list table inet PodkopTable`, `ip rule show | grep podkop`, `dhcp.@dnsmasq[0].server='127.0.0.42'` (`sing-box` listens on `127.0.0.42:53` and `127.0.0.1:1602`).
- **Carry over (`/etc/config/podkop` -> `/etc/config/breakfree`):**
  Inspect sections on the router without printing `proxy_string` or private URLs into chat. For each `config section` in Podkop:

  | Podkop UCI option | `breakfree` UCI target | Notes |
  | --- | --- | --- |
  | `connection_type='proxy'` + `proxy_string` (share URI) | `config node '<id>'` | Parse directly on the router via `load("core").parse_share_link(...)` (see [uci-schema.md](uci-schema.md)); never echo the URI. If `proxy_string` is an `http(s)://` subscription URL, create `config subscription` instead. |
  | `connection_type='vpn'` + `interface` (e.g. `wg0`, `awg0`) | `rule.node='iface:<dev>'` (or `config node` with `protocol='amneziawg'`) | Either keep the kernel interface via `iface:<dev>` or ask if the user wants to import its WireGuard/AmneziaWG config as a `breakfree-awg` node. |
  | `connection_type='block'` | `rule.action='block'` | Set `enabled='1'` and `fakedns='1'` explicitly. |
  | `community_lists` (e.g. `russia_inside`, `youtube`, `discord`, `twitter`, `meta`, `google_ai`, `telegram`, `tiktok`) | `config rule` with `geosite:` entries or `config rule_list` | Map standard categories to `geosite:` (e.g. `geosite:google-gemini`, `geosite:youtube`, `geosite:discord`, `geosite:meta`, `geosite:twitter`, `geosite:telegram`, `geosite:tiktok`) or RU preset lists (`geosite:category-ru` direct + `russia_inside` list/geosite). Confirm the resulting rule list with the user. |
  | `user_domains` / `user_domains_text` | `config rule` (`list entry 'domain:<d>'`) | Normalize each domain to `domain:<host>` (strip leading `.` or whitespace). |
  | `user_subnets` / `user_subnets_text` | `config rule` (`list entry '<cidr>'`) | Add IPv4/IPv6 CIDRs directly to `list entry`. |
  | `local_domain_lists` / `local_subnet_lists` | `config rule` `list entry` (inline) | Read local files on the router and copy entries into a `config rule` (or keep as a managed list). |
  | `remote_domain_lists` / `remote_subnet_lists` | `config rule_list` + `rule.remote_list` | Plain-text domain/IP URLs map directly to `config rule_list` (`format='domains'` or `'ips'`). **Note:** Podkop `.srs` (binary sing-box rule-set) URLs are not plain text; replace them with the corresponding plain-text list URL or `geosite:`/`geoip:` entries and inform the user. |
  | `fully_routed_ips` | `config acl` (`match_type='ip'`, `action='proxy'`, `node='<id>'`) | Set `enabled='1'` explicitly; one ACL per LAN IP/CIDR. |
  | `routing_excluded_ips` | `config acl` (`match_type='ip'`, `action='direct'`) | Place at lower `order` (e.g. `50`) so exclusions take priority. |
  | `disable_quic='1'` | `breakfree.main.block_quic='1'` | Matches breakfree default `'1'`. |

- **Stop:** run the detached cutover in [../SKILL.md](../SKILL.md) with `OLD=podkop`. Clean stop deletes `PodkopTable`, `ip rule`, and restores `dnsmasq` from `podkop_noresolv`/`podkop_cachesize`.
- **Check for leftovers:**
  ```sh
  nft list tables | grep -i podkop || true
  uci show dhcp.@dnsmasq[0] | grep -E '127\.0\.0\.42|podkop_|noresolv|cachesize' || true
  ```
  If `podkop` crashed / was killed (`kill -9`), clean `dhcp`:
  ```sh
  uci -q del_list dhcp.@dnsmasq[0].server='127.0.0.42'
  uci set dhcp.@dnsmasq[0].noresolv='0'; uci set dhcp.@dnsmasq[0].cachesize='1000'
  uci -q delete dhcp.@dnsmasq[0].podkop_noresolv; uci -q delete dhcp.@dnsmasq[0].podkop_cachesize
  uci commit dhcp && /etc/init.d/dnsmasq restart
  ```
  Remove packages after approval: `apk del luci-app-podkop podkop` (or `opkg remove`). Keep `dnsmasq-full` (works fine with `breakfree`).
- **Roll back:** run the Shared Disarm procedure above, then `/etc/init.d/podkop enable && /etc/init.d/podkop start`.

### Forkop (`forkop` 2.0.0)
- **Detect:** `/etc/init.d/forkop`, `/etc/init.d/forkop-state` (`S98forkop-state`), package `sing-box-forkop`, `nft list table inet ForkopTable`, `fw4` rules commenting `forkop: TPROXY traffic` (mark `0x04000000`) and `forkop: redirected DNS` (port `1603`).
- **Carry over (`/etc/config/forkop` -> `/etc/config/breakfree`):**
  Forkop 2.0.0 uses `config section` (`action='connection'`, `community_lists`, `destinations`, `rule_set`, `rule_set_with_subnets`, `outbound_jsons`, `fully_routed_ips`; globals in `settings`: `routing_excluded_ips`, `dns_server`, `disable_quic`, `bittorrent_direct`) plus child UCI sections linked by `option section '<owner>'` (except `fallback_level`, linked by `option group '<fallback_group>'`):
  - `destinations` (single text field combining domains and CIDRs, separated by newlines, spaces, or commas, with optional `#` / `//` comments and `full:`, `keyword:`, `regex:` prefixes) -> strip comments, split entries, and map bare `example.com` -> `domain:example.com`, `full:x` -> `full:x`, CIDRs unchanged, `keyword:x` -> bare `x`, and flag `regex:` to the user (`match.uc` rejects `keyword:` and `regex:` prefixes, and bare domains without `domain:` match as substrings).
  - `community_lists` (2.0.0 names include `gemini` -> `geosite:google-gemini`, `chatgpt` -> `geosite:openai`, `claude` -> `geosite:anthropic`, plus `x`, `instagram`, `facebook`, `youtube`, `discord`, `telegram`, `tiktok` which map directly to `geosite:<name>` / `geoip:telegram`; former `russia_inside`/`meta` became `.srs` `rule_set` URLs) -> binary `.srs` entries in `rule_set` / `rule_set_with_subnets` cannot be loaded as plain `rule_list` (map to `geosite:` or plain URLs and inform the user).
  - `config connection_link` (`name`, `uri`) -> `config node` (parse `uri` on the router via `parse_share_link` without printing secrets).
  - `config subscription_url` (`url`) -> `config subscription` (`enabled='1'`, `url`).
  - `config section_interface` (`name`) -> `iface:<dev>` (or ask if the user wants to import a WireGuard/AmneziaWG interface as a `breakfree-awg` node).
  - `config fallback_group` + `config fallback_level` (linked by `group`) / `config urltest` -> `config balancer` (`strategy='failover'` or `'lowest_latency'`).
  - `bittorrent_direct='1'` -> add a `config rule` with `action='direct'`, `enabled='1'`, `fakedns='0'`, `list sniff_protocol 'bittorrent'`, low `order` (e.g. `20`).
  - `config tunnel` -> WireGuard/AmneziaWG/WARP tunnels map to `breakfree-awg` (`--with-awg`) or a WireGuard/AmneziaWG node; flag `kind='openvpn-client'` tunnels and raw `outbound_jsons` to the user (`custom_json` or keep external interface).
- **Stop:**
  - **Package collision:** `sing-box-forkop` breaks `apk add sing-box`. Install `breakfree` with `--core xray` during pre-seed, or switch to `--core sing-box` only after removing `forkop` and `sing-box-forkop`.
  - Run detached cutover with `OLD=forkop`. Also stop/disable the companion state daemon:
    ```sh
    /etc/init.d/forkop-state stop 2>/dev/null || true
    /etc/init.d/forkop-state disable 2>/dev/null || true
    ```
- **Check for leftovers:**
  ```sh
  ls /etc/rc.d/S* | grep -i forkop || true
  nft list table inet fw4 | grep -i forkop || true
  ```
  Remove packages (after approval): `apk del luci-app-forkop forkop luci-i18n-forkop-ru sing-box-forkop` (or Forkop's `--uninstall`), then `/etc/init.d/firewall reload`.
- **Roll back:** run the Shared Disarm procedure above, then `/etc/init.d/forkop-state enable && /etc/init.d/forkop enable && /etc/init.d/forkop start`.

### OpenClash (`luci-app-openclash` v0.48.002)
- **Detect:** `/etc/init.d/openclash`, `firewall.openclash=include` (`/var/etc/openclash.include`), `clash` listening on `:7874`/`:7890`/`:7891`/`:7892`, `ip rule fwmark 0x162 lookup 354`, `dhcp.@dnsmasq[0].server='127.0.0.1#7874'`, `cachesize='0'`.
- **Carry over (`/etc/config/openclash` & `/etc/openclash/config/*.yaml` -> `/etc/config/breakfree`):**
  Inspect subscription URLs and active YAML on the router without printing secrets:

  | OpenClash source | `breakfree` UCI target | Notes |
  | --- | --- | --- |
  | `config config_subscribe` (`address`) or YAML `proxy-providers` URLs | `config subscription` (`enabled='1'`, `url=...`) | `breakfree` parses Clash YAML subscriptions natively; run `/etc/init.d/breakfree update_sub <id>` after creating. |
  | YAML `proxies:` (static nodes) | `config node` | Map `type` (`vless`, `vmess`, `trojan`, `ss`->`shadowsocks`, `socks5`->`socks`, `hysteria2`, `tuic`, `anytls`, `wireguard`), `server`->`address`, `port`, auth, TLS/REALITY, transport. |
  | YAML `proxy-groups:` (`fallback`, `url-test`, `load-balance`) | `config balancer` | `fallback`->`failover`, `url-test`->`lowest_latency`, `load-balance`->`load_balance` (reference via `bal:<id>`). |
  | YAML `rules:` (`DOMAIN-SUFFIX`, `DOMAIN`, `DOMAIN-KEYWORD`, `IP-CIDR`, `GEOSITE`, `GEOIP`, `DST-PORT`) | `config rule` (ordered by `order`) | `DOMAIN-SUFFIX,x`->`domain:x`, `DOMAIN,x`->`full:x`, `DOMAIN-KEYWORD,x`->bare `x` (no `keyword:` prefix — `match.uc` rejects `keyword:`), `IP-CIDR,x`->`x`, `GEOSITE,x`->`geosite:x`, `GEOIP,x`->`geoip:x`, `SRC-IP-CIDR`->`acl` or `source_ip`. Group consecutive rules sharing the same action/target to keep UCI compact. |
  | YAML `rules:` final `MATCH,DIRECT` / `MATCH,PROXY` | `profile.default_action` | `'direct'` (`selective`) or `'proxy'` (`global_proxy`). |
  | YAML `rule-providers:` URLs | `config rule_list` | Works directly for plain domain/IP list URLs; convert Clash YAML `payload:` lists to plain lines or map to `geosite:`. |

- **Stop:** run detached cutover with `OLD=openclash`. Clean stop restores `dnsmasq` (`noresolv='0'`, `cachesize='1000'`) and removes `openclash*` chains from `inet fw4`.
- **Check for leftovers:** `stop` leaves `firewall.openclash` UCI include behind! Clean it and verify `dhcp`:
  ```sh
  uci -q delete firewall.openclash && uci commit firewall
  rm -f /var/etc/openclash.include
  uci show dhcp.@dnsmasq[0] | grep -E '7874|noresolv|cachesize' || true
  /etc/init.d/firewall reload
  ```
  If OpenClash crashed without clean stop, also delete `127.0.0.1#7874` from `dhcp.@dnsmasq[0].server`, set `noresolv='0'` and `cachesize='1000'`, and restart `dnsmasq`. Remove package: `apk del luci-app-openclash`.
- **Roll back:** run the Shared Disarm procedure above, then `/etc/init.d/openclash enable && /etc/init.d/openclash start`.

### Nikki (`nikki` v1.27.0) & Momo (same mechanism)
- **Detect:** `/etc/init.d/nikki` (or `momo`), `nft list table inet nikki`, `mihomo` on `:1053`/`:1080`/`:7890-7892` (collides with breakfree default `dns_port=1053` and `socks_port=1080`), `ip rule fwmark 0x81/0xff lookup 81`, `firewall.nikki=include`, `/etc/hotplug.d/net/99-nikki`, cron `#nikki`.
- **Carry over:**
  - **Nikki:** `/etc/config/nikki` (`config subscription`) and `/etc/nikki/profiles/*.yaml` follow the exact same Clash YAML mapping table as OpenClash above.
  - **Momo:** `/etc/momo/profiles/*.json` uses sing-box JSON (`outbounds` -> `config node`, `route.rules` -> `config rule`, `route.final` -> `profile.default_action`).
- **Stop:** run detached cutover with `OLD=nikki` (never run Nikki and breakfree cores simultaneously due to `:1053`/`:1080`). `dnsmasq` is untouched because Nikki hijacks `:53` in nftables.
- **Check for leftovers:** `stop` clears `table inet nikki`, `ip rule`, and cron, but leaves `firewall.nikki` and `/etc/hotplug.d/net/99-nikki` until removed:
  ```sh
  uci -q delete firewall.nikki && uci commit firewall
  apk del luci-app-nikki nikki mihomo-meta 2>/dev/null || true
  rm -f /etc/hotplug.d/net/99-nikki
  /etc/init.d/firewall reload
  ```
- **Roll back:** run the Shared Disarm procedure above, then `/etc/init.d/nikki enable && /etc/init.d/nikki start`.

### HomeProxy (ImmortalWrt, not in stock OpenWrt repos)
- **Detect:** `/etc/init.d/homeproxy`, `uci show homeproxy | grep -E '=node$|=routing_rule$|=subscription$|=ruleset$'`, `ip rule` using **table 100** (shared with `breakfree`), and `dnsmasq` `confdir` forwarders (e.g. `/tmp/dnsmasq.d/homeproxy*` — note `dns.uc` only checks UCI, not `confdir` files).
- **Carry over (`/etc/config/homeproxy` -> `/etc/config/breakfree`):**
  - `config node` -> `config node` (map `type`, `address`, `port`, auth, TLS/REALITY, transport without printing secrets).
  - `config subscription` -> `config subscription` (`enabled='1'`, `url`).
  - `config routing_rule` -> `config rule` (`domain`/`domain_suffix`/`ip_cidr`/`rule_set` -> `list entry` / `list remote_list`, `outbound` -> `action` + `node`).
  - `config ruleset` -> `config rule_list` (if plain text) or `geosite:`/`geoip:` equivalents (`.srs` binary files are not plain text).
- **Stop:** `breakfree`'s package postinst flushes routing **table 100** even when `main.enabled='0'`, which immediately interrupts a running HomeProxy. Warn the user (enable local VPN on the agent PC) and stop HomeProxy before installing, or run detached cutover with `OLD=homeproxy`. Never stop HomeProxy *after* starting `breakfree`, because HomeProxy's stop also deletes routes in table 100.
- **Check for leftovers:**
  ```sh
  ls -la /tmp/dnsmasq.d/ /etc/dnsmasq.d/ 2>/dev/null
  nft list table inet fw4 | grep -i homeproxy || true
  ip route show table 100
  ```
  Remove any leftover `homeproxy` files in `/tmp/dnsmasq.d/`, reload `dnsmasq` and `firewall`, then reload `breakfree` so table 100 is cleanly rebuilt.
- **Roll back:** run the Shared Disarm procedure above, then `/etc/init.d/homeproxy enable && /etc/init.d/homeproxy start`.

---

## Group 2: Passwall2 & Passwall (v1)

### Passwall2 (`luci-app-passwall2` 26.12.1-r1) & Passwall v1 (same mechanism)
- **Detect:** `/etc/init.d/passwall2`, `/etc/init.d/passwall2_server` (`S99passwall2_server`), `nft list table inet passwall2`, `ip rule 999: fwmark 0x50005732 lookup 999` (mark `0x50005732` sets bit `0x40000000`, colliding with Zapret2), `firewall.passwall2=include` (`/var/etc/passwall2.include`), `/etc/hotplug.d/iface/98-passwall2`, `chinadns-ng`.
- **Carry over (`/etc/config/passwall2` -> `/etc/config/breakfree`):**
  Inspect `/etc/config/passwall2` directly on the router (never print `uuid`, `password`, `url`, or keys into chat):

  | Passwall2 UCI section / option | `breakfree` UCI target | Notes |
  | --- | --- | --- |
  | `config nodes` (real proxy nodes; **skip** `protocol='_shunt'` / `_balancing` / `_urltest` virtual nodes) | `config node` (`enabled='1'`) | Map `type` (`Xray`/`sing-box` -> `core`, or `'auto'`), `protocol` (`vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `anytls`, `naive` + `naive_quic`, `wireguard`, `socks`, `http`), `address`, `port`, `uuid`/`password`, `tls`/`reality` (`security`, `sni`, `fingerprint`, `reality_pbk`, `reality_sid`), `transport` (`tcp`/`ws`/`grpc`/`xhttp`/`httpupgrade` + path/host/service). Legacy Passwall2 (before `26.8.27`) `type='Hysteria2'` maps to `protocol='hysteria2'`, `security='tls'`. |
  | `config nodes` with `type='Naiveproxy'` (legacy Passwall2 before `26.8.27`: `protocol='https'` or `'quic'`, `address`, `port`, `username`, `password`) | `config node` (`enabled='1'`, `protocol='naive'`, `core='sing-box'`, `security='tls'`) | **Do not** map `protocol='https'` to `http`! Set `protocol='naive'`, `core='sing-box'`, `security='tls'`, `sni=<address>`, `address`, `port`, `username`, `password`; if Passwall2 `protocol='quic'`, also set `naive_quic='1'`. Install `breakfree` with `--core sing-box` (or `--core both` if Xray-only nodes or both cores are wanted and `/overlay` has room); `install.sh` automatically replaces any older/stock `sing-box` with `breakfree`'s `with_naive_outbound` build. |
  | `config nodes` with `protocol='_balancing'` / `'_urltest'` / `'_iface'` | `config balancer` or `iface:<dev>` | Map `balancing_node` members to `balancer` (`failover` / `lowest_latency` / `load_balance`); `_iface` maps to `iface:<dev>`. |
  | `config subscribe_list` (`remark`, `url`, `auto_update`, `filter_keyword_mode`, `filter_discard_list`, `filter_keep_list`) | `config subscription` (`enabled='1'`) | Map `remark`->`name`, `url`->`url`, `auto_update`->`enabled` + `update_interval_hours` (`subscribe.uc` schedules based on `enabled='1'`), keyword filters -> `include` / `exclude`. |
  | `config shunt_rules` (`remarks`, `domain_list`, `ip_list`, `network`, `protocol`) + routing bindings on the active `_shunt` node | `config rule` (ordered by `order`, `enabled='1'`, `fakedns='1'` for proxy targets / `'0'` for `_direct`) | In Passwall2, each `shunt_rules` section's target (`_direct`, `_blackhole`, `_default`, or a node ID) is stored on the active `_shunt` node (`<shunt_id>.<rule_name>`). Set `fakedns='0'` on `_direct` rules so `generate.uc` does not raise false REALITY warnings. Map `domain_list` lines: `geosite:x`->`geosite:x`, `domain:x`->`domain:x`, `full:x`->`full:x`, bare `example.com`->`domain:example.com`, `ip_list` lines -> `geoip:x` or CIDRs. (`regexp:` and `keyword:` prefixes are rejected by `match.uc` — flag them to the user and convert to `domain:` or a bare substring entry where safe.) Map `_shunt.default_node` to `profile.default_action` + `profile.default_node`. |
  | `config acl_rule` (`remarks`, `enabled`, `sources` MAC/IP, `node`, `tcp_no_redir_ports`, `udp_no_redir_ports`) | `config acl` (`enabled='1'`) | One `acl` per source MAC (`match_type='mac'`, lowercase) or IP/CIDR (`match_type='ip'`). Map `node='nil'`/`'_direct'` to `action='direct'`, proxy node to `action='proxy'` + `node`. |
  | `global_forwarding` (`tcp_redir_ports`, `udp_redir_ports`, `tcp_no_redir_ports`, `udp_no_redir_ports`) | `main.capture_tcp_mode`/`capture_tcp_ports`, `bypass_tcp_ports`, `capture_udp_mode`/`capture_udp_ports`, `bypass_udp_ports` | Only override breakfree defaults (`auto`) if the user customized non-standard ports. |

- **Stop:**
  - **Installer block:** `install.sh` refuses to run while `luci-app-passwall2` is installed. For zero-downtime pre-seed install, verify arch & free space manually, then pass `--force` to `install.sh` (keep pre-seed `enabled='0'`).
  - **Flaky Passwall feed (`apk` & `opkg`):** a dead or flaky SourceForge Passwall feed can fail `apk update` / `opkg update` inside `install.sh`. Back up under `/root/` (not `/tmp/`, so it survives a reboot during the cutover window) before running `install.sh`, restore only on rollback, and delete the `.bak` after cutover confirmation:
    - `apk`: `mv /etc/apk/repositories.d/passwall.list /root/passwall.list.bak`
    - `opkg`: `cp -p /etc/opkg/customfeeds.conf /root/customfeeds.conf.bak && sed -i '/passwall/d' /etc/opkg/customfeeds.conf`
  - Run detached cutover with `OLD=passwall2`. Also stop/disable `passwall2_server`:
    ```sh
    /etc/init.d/passwall2_server stop 2>/dev/null || true
    /etc/init.d/passwall2_server disable 2>/dev/null || true
    ```
- **Check for leftovers (CRITICAL — verified in QEMU):** even after `stop`, `disable`, `apk del luci-app-passwall2`, and `/etc/init.d/firewall reload`, **`table inet passwall2` stays loaded in the kernel AND `firewall.passwall2` stays in UCI**. Clean them explicitly:
  ```sh
  uci -q delete firewall.passwall2 && uci commit firewall
  rm -f /var/etc/passwall2.include /etc/hotplug.d/iface/98-passwall2
  nft delete table inet passwall2 2>/dev/null || true
  ip rule del fwmark 0x50005732 lookup 999 2>/dev/null || true
  ip route flush table 999 2>/dev/null || true
  ```
  Remove `luci-app-passwall2`, `chinadns-ng`, and any installed Passwall2-only extras (`luci-i18n-passwall2-*`, `naiveproxy`, `geoview`, `tcping`, `hysteria`), verifying `apk del` / `opkg remove` did not auto-remove `xray-core`/`sing-box` needed by `breakfree`. Remove `/etc/apk/repositories.d/passwall.list` + `/etc/apk/keys/openwrt-passwall-build.pem` / `passwall.pub` (or `passwall` lines from `/etc/opkg/customfeeds.conf`), then run `/etc/init.d/firewall reload && /etc/init.d/breakfree reload`.
- **Roll back:** run the Shared Disarm procedure above, then `/etc/init.d/passwall2 enable && /etc/init.d/passwall2 start`.

---

## Group 3: Policy-Based Routing (`pbr`, `ruantiblock`)

### PBR (`pbr` 1.2.4-r4)
- **Detect:** `/etc/init.d/pbr`, `/usr/share/nftables.d/ruleset-post/30-pbr.nft`, `pbr_*` chains inside `inet fw4`, `ip rule 30000: fwmark 0x10000/0xff0000 lookup pbr_*`, `dhcp.@dnsmasq[0].addnmount='/var/run/pbr.dnsmasq'`.
- **Carry over (`/etc/config/pbr` -> `/etc/config/breakfree`):**
  For each `config policy` with `enabled='1'` (resolve the kernel netdev name for `<dev>`, e.g. `wg0` or `awg0`, since UCI/PBR interface names can differ from the kernel device name):
  - `src_addr` only (LAN device IP/CIDR/MAC, no `dest_addr`) -> `config acl` (`match_type='ip'` or `'mac'`, `action='proxy'` with `node='iface:<dev>'` or proxy node; `interface='wan'` -> `action='direct'`).
  - `dest_addr` (domains, IPs/CIDRs, or `file:///...`) -> `config rule` (`list entry` with `domain:<d>` or `<cidr>`, optional `source_ip` from `src_addr`, optional `ports` from `dest_port`, `node='iface:<dev>'` if keeping a kernel WireGuard/AmneziaWG device, or a `breakfree` proxy/AWG node).
  - `config include` scripts / remote list files -> `config rule_list` (if plain domain/IP URL).
- **Stop:** run detached cutover with `OLD=pbr` (if PBR routes the agent's API traffic) or `/etc/init.d/pbr stop && /etc/init.d/pbr disable`.
- **Check for leftovers (verified in QEMU):** `/etc/init.d/pbr stop` **leaves `pbr_dstnat`, `pbr_forward`, `pbr_output`, `pbr_prerouting`, `pbr_mark_*` chains inside `inet fw4`**. Remove package (`apk del luci-app-pbr pbr` / `opkg remove`) and run `/etc/init.d/firewall restart` (not just `reload`), then verify:
  ```sh
  nft list table inet fw4 | grep pbr || echo "OK: no pbr chains"
  ip rule show | grep pbr || echo "OK: no pbr ip rules"
  ```
- **Roll back:** run the Shared Disarm procedure above, then `/etc/init.d/pbr enable && /etc/init.d/pbr start`.

### ruantiblock (legacy OpenWrt, not in 25.12 official repos)
- **Detect:** `/etc/init.d/ruantiblock`, `/etc/ruantiblock/`, `nft list table inet ruantiblock` (or `ipset`), cron entries in `/etc/crontabs/root`, `dnsmasq` `confdir` files.
- **Carry over:** inspect `/etc/ruantiblock/user_entries` (and custom domain/IP files) on the router and map domains to `domain:<d>` and CIDRs to `list entry` in a `config rule` (or use `geosite:` / `--preset ru` lists for standard Russian blocklists).
- **Stop & Check for leftovers:** `/etc/init.d/ruantiblock stop && /etc/init.d/ruantiblock disable`, remove its cron lines, delete any `ruantiblock` files in `/tmp/dnsmasq.d/` or `/etc/nftables.d/`, restart `dnsmasq` and `firewall`.
- **Roll back:** run the Shared Disarm procedure above, then `/etc/init.d/ruantiblock enable && /etc/init.d/ruantiblock start`.

---

## Group 4: Standalone DPI Bypass (`zapret`, `zapret2`, `youtubeUnblock`)

### Choices to offer (keep wording short and plain per Rule 1)

Built-in Zapret2 automatically excludes proxy server IPs, provides ready presets for HTTPS/QUIC/calls (`tls_multisplit`, `tls_quic_split`, `tls_quic_messengers`) or custom `nfqws2` args, restarts without dropping VPN sessions, and lives in the same LuCI UI.

- **From `zapret` v1 or `youtubeUnblock` (2 choices only):**
  1. Switch to built-in Zapret2 with a ready preset (recommended; flags from `zapret` v1 / `youtubeUnblock` are incompatible with `nfqws2`, so do **not** offer custom strategy carry-over).
  2. Keep the standalone tool untouched (omit `--with-nfqws2`, leave `breakfree.zapret.enabled='0'`, and remind the user to exclude proxy server IPs inside it).
- **From standalone `zapret2` (3 choices):**
  1. Switch to built-in Zapret2 with a ready preset.
  2. Switch to built-in Zapret2 and carry over the working `NFQWS2_OPT` strategy into `strategy_preset='custom'` + `custom_args`.
  3. Keep standalone `zapret2` untouched.

### Exclusion traps when switching to built-in Zapret2

1. **Do not blindly dump stock `zapret-hosts-user-exclude.txt` into UCI:** remittor's `zapret` / `zapret2` packages ship 300+ default domains in `/opt/zapret*/ipset/zapret-hosts-user-exclude.txt` (some lines even contain upstream typos). Copying the whole stock file bloats `/etc/config/breakfree` to 15+ KB. Only copy genuinely user-added domains (or a short list the user cares about) into `breakfree.zapret.exclude_hosts`.
2. **Add RU CIDR exclusions in `restore` mode:** because pre-seeded migration skips `install.sh --preset ru`, enabling built-in Zapret2 with broad presets (`tls_quic_split` or `tls_quic_messengers`) on a Russian router (or replacing a `zapret` config that used `ru-cidr.txt`) will desync Russian sites unless RU CIDRs are excluded. Create the two standard auto-updating `rule_list` sections and attach them to `zapret.exclude_list` before reloading:

```sh
uci batch <<'EOF'
set breakfree.ru_cidr_v4='rule_list'
set breakfree.ru_cidr_v4.name='RU CIDR (IPv4)'
set breakfree.ru_cidr_v4.enabled='1'
set breakfree.ru_cidr_v4.url='https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ru/ipv4-aggregated.txt'
set breakfree.ru_cidr_v4.format='ips'
set breakfree.ru_cidr_v4.auto_update='1'
set breakfree.ru_cidr_v4.update_interval_hours='24'
set breakfree.ru_cidr_v6='rule_list'
set breakfree.ru_cidr_v6.name='RU CIDR (IPv6)'
set breakfree.ru_cidr_v6.enabled='1'
set breakfree.ru_cidr_v6.url='https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ru/ipv6-aggregated.txt'
set breakfree.ru_cidr_v6.format='ips'
set breakfree.ru_cidr_v6.auto_update='1'
set breakfree.ru_cidr_v6.update_interval_hours='24'
add_list breakfree.zapret.exclude_list='ru_cidr_v4'
add_list breakfree.zapret.exclude_list='ru_cidr_v6'
EOF
uci commit breakfree && chmod 600 /etc/config/breakfree
/etc/init.d/breakfree update_list ru_cidr_v4
/etc/init.d/breakfree update_list ru_cidr_v6
```

### Standalone `zapret` v1 (`remittor/zapret-openwrt` v72) & `zapret2` (`v0.9` / `bol-van`)
- **Detect:** `/etc/init.d/zapret` or `/etc/init.d/zapret2`, `ps w | grep nfqws`, `nft list tables | grep zapret`, `/proc/net/netfilter/nfnetlink_queue` (queue `200` for v1, queue `300` for v2), `/etc/hotplug.d/iface/90-zapret*`.
- **Collision (verified in QEMU):** standalone `zapret2` uses the **same NFQUEUE 300 and mark `0x40000000`** as `breakfree`. Always stop and disable standalone `zapret` / `zapret2` before enabling `breakfree.zapret.enabled='1'` (in v1.1.0+, `zapret.sh` and `status.uc` detect when `breakfree-zapret`'s own `nfqws2` fails to bind queue 300, rather than being fooled by a foreign `nfqws2`).
- **Carry over (Option 2, standalone `zapret2` -> `breakfree.zapret`):**
  - Read `NFQWS2_OPT` from `/opt/zapret2/config` (or `/etc/config/zapret2`).
  - Strip daemon/plumbing flags that `breakfree` injects automatically: `--qnum=...`, `--fwmark=...`, `--user=...`, `--pidfile=...`, `--daemon`, `--lua-init=...`, and `--hostlist-exclude=/opt/zapret2/...` paths. Keep `--blob=...`, `--filter-tcp`/`--filter-udp`/`--filter-l7`, `--payload=...`, `--lua-desync=...`, and `--new` profile separators.
  - **Migrate `/opt/zapret2` assets before uninstalling standalone `zapret2`:** rewrite any `--blob=...@/opt/zapret2/files/fake/...` paths to `/usr/share/nfqws2/fake/...` (or copy custom `.bin` blobs and extra custom `.lua` scripts into `/etc/breakfree/` and reference those paths, since `breakfree` only auto-loads `zapret-lib.lua`, `zapret-antidpi.lua`, and `zapret-auto.lua`).
  - Set `breakfree.zapret.strategy_preset='custom'` and `breakfree.zapret.custom_args='<cleaned args>'`.
  - Copy only domains the user added from `/opt/zapret2/ipset/zapret-hosts-user-exclude.txt` (do not dump the 300+ stock entries; see Exclusion trap 1) into `list exclude_hosts`, and custom IPs into `list exclude_ips`.
  - Also align `ports_tcp` and `ports_udp` if the custom strategy uses ports outside `80,443` / `443`.
- **Stop & Check for leftovers:**
  ```sh
  for s in zapret zapret2; do
    [ -x "/etc/init.d/$s" ] && "/etc/init.d/$s" stop && "/etc/init.d/$s" disable
  done
  rm -f /etc/hotplug.d/iface/90-zapret /etc/hotplug.d/iface/90-zapret2
  nft delete table inet zapret 2>/dev/null || true
  nft delete table inet zapret2 2>/dev/null || true
  ```
  Verify `ps w | grep '[n]fqws'` is empty before enabling `breakfree.zapret.enabled='1'`.
- **Roll back:** `uci set breakfree.zapret.enabled='0' && uci commit breakfree && chmod 600 /etc/config/breakfree && /etc/init.d/breakfree reload`, then re-enable standalone `zapret`/`zapret2`.

### `youtubeUnblock` (`v1.3.1`)
- **Detect:** `/etc/init.d/youtubeUnblock`, `ps w | grep youtubeUnblock`, `nft list table inet fw4 | grep youtubeUnblock`.
- **Stop & Check for leftovers (verified in QEMU):** even after `stop`, `disable`, `apk del luci-app-youtubeUnblock youtubeUnblock`, and `/etc/init.d/firewall reload`, **`chain youtubeUnblock` stays inside `table inet fw4`**. Clean with a full `firewall restart`:
  ```sh
  /etc/init.d/youtubeUnblock stop && /etc/init.d/youtubeUnblock disable
  apk del luci-app-youtubeUnblock youtubeUnblock 2>/dev/null || opkg remove luci-app-youtubeUnblock youtubeUnblock
  nft delete chain inet fw4 youtubeUnblock 2>/dev/null || true
  /etc/init.d/firewall restart
  ```
- **Roll back:** `uci set breakfree.zapret.enabled='0' && uci commit breakfree && chmod 600 /etc/config/breakfree && /etc/init.d/breakfree reload`, reinstall/enable `youtubeUnblock`.

---

## Group 5: DNS Servers & Encrypted Forwarders

**Mandatory DoQ & DNS provider decision:** `breakfree`'s built-in Secure DNS (`dnscrypt-proxy2`) supports **DoH and DNSCrypt**, not **DoQ** (`quic://`). Whenever AdGuard Home, SmartDNS, `dnsproxy`, Unbound, or `https-dns-proxy` is active, **ask the user** before touching DNS:
- **Option 1 (migrate to `breakfree` Secure DNS):** full per-service `Block without proxy` leak protection; gives up DoQ / AdGuard web UI.
- **Option 2 (keep existing DNS / DoQ):** omit `--setup-dns` (accept `state: "foreign"`); warn that single-site `Block without proxy` is limited and offer `killswitch.mode='strict'` if leak protection is required.

### Preserve the user's preferred DNS provider (for Option 1)

Before running `bf-dns-switch.sh` / `dns.uc setup --install`, inspect which upstream DNS provider the user already configured (extract only recognized provider names/schemes on the router so private paths, queries, subdomain IDs, and `sdns://` stamps never print into chat):
- **AdGuard Home:** `grep -A 10 'upstream_dns:' /etc/adguardhome/adguardhome.yaml | grep -iEo 'adguard|quad9|cloudflare|1\.1\.1\.1|1\.0\.0\.1|google|8\.8\.8\.8|opendns|cisco|nextdns|controld|sdns://|quic://|tls://|https://' | sort -u` (note if AdGuard's own ad-blocking filters are active — offer `adguard` DoH so they keep network-wide ad-blocking!)
- **`https-dns-proxy`:** `uci show https-dns-proxy | grep resolver_url | grep -iEo 'adguard|quad9|cloudflare|1\.1\.1\.1|1\.0\.0\.1|google|8\.8\.8\.8|opendns|cisco|nextdns|controld|sdns://|quic://|tls://|https://' | sort -u`
- **SmartDNS:** `uci show smartdns | grep -E 'ip=|type=' | grep -iEo 'adguard|quad9|cloudflare|1\.1\.1\.1|1\.0\.0\.1|google|8\.8\.8\.8|opendns|cisco|nextdns|controld|sdns://|quic://|tls://|https://|udp|tcp|tls|https|quic' | sort -u`
- **AdGuard `dnsproxy`:** `uci show dnsproxy | grep upstream | grep -iEo 'adguard|quad9|cloudflare|1\.1\.1\.1|1\.0\.0\.1|google|8\.8\.8\.8|opendns|cisco|nextdns|controld|sdns://|quic://|tls://|https://' | sort -u`

Map recognized upstreams to `breakfree.main.dnscrypt_providers` (confirm with the user first). **Important:** every `*_dnscrypt` provider ID requires `dnscrypt_protocol='dnscrypt'` or `'both'` — under `dnscrypt_protocol='doh'`, `dns.uc` silently ignores DNSCrypt-only IDs and falls back to defaults!

| Existing upstream / preference | `breakfree.main.dnscrypt_providers` ID(s) | Required `dnscrypt_protocol` |
| --- | --- | --- |
| AdGuard DNS / AdGuard Home (with ad-blocking) | `adguard` (DoH) or `adguard_dnscrypt` | `'doh'` (for `adguard`) or `'dnscrypt'`/`'both'` (for `adguard_dnscrypt`) |
| AdGuard DNS (unfiltered) | `adguard_dnscrypt_nofilter` | `'dnscrypt'` or `'both'` |
| Quad9 (malware-blocking) | `quad9` (DoH) or `quad9_dnscrypt` | `'doh'` (for `quad9`) or `'dnscrypt'`/`'both'` (for `quad9_dnscrypt`) |
| Quad9 (unfiltered) | `quad9_nofilter` (DoH) or `quad9_dnscrypt_nofilter` | `'doh'` (for `quad9_nofilter`) or `'dnscrypt'`/`'both'` (for `*_dnscrypt_*`) |
| Cloudflare (`1.1.1.1` / `1.0.0.1`) | `cloudflare` | `'doh'` or `'both'` |
| Google (`8.8.8.8` / `dns.google`) | `google` | `'doh'` or `'both'` |
| OpenDNS / Cisco | `cisco_dnscrypt` | `'dnscrypt'` or `'both'` |
| Custom DoH/DNSCrypt stamp (e.g. NextDNS / Control D) | `list dnscrypt_custom_stamps 'sdns://...'` | Match stamp type (`'doh'` / `'dnscrypt'` / `'both'`) |

Set the chosen provider(s) **before** running `bf-dns-switch.sh` so `dns.uc setup --install` writes them into `dnscrypt-proxy.toml` right away:

```sh
uci -q delete breakfree.main.dnscrypt_providers
uci set breakfree.main.dnscrypt_protocol='doh'
uci add_list breakfree.main.dnscrypt_providers='adguard'
uci add_list breakfree.main.dnscrypt_providers='quad9'
uci commit breakfree && chmod 600 /etc/config/breakfree
```

### Safe Detached DNS Switch Wrapper (for Option 1)

Stopping the old DNS before `dns.uc setup` can drop the agent's own DNS/API connection if `dns.uc setup` fails. Run the DNS switch in one detached script on the router so the pre-switch `dhcp` snapshot and the old DNS service are restored automatically unless `dns.uc detect` reaches `ready`:

```sh
# Usage: start-stop-daemon -S -b -x /root/bf-dns-switch.sh -- <old_dns_init> [extra_dhcp_cleanup_cmd]
# Wait ~15s (do not reboot during the switch), then check /root/bf-dns-switch.log for DNS_SWITCH_OK.
cat > /root/bf-dns-switch.sh <<'EOF'
#!/bin/sh
exec </dev/null >/root/bf-dns-switch.log 2>&1
OLD="$1"
CLEAN_CMD="${2:-:}"
BAK="/etc/breakfree/dhcp.pre-bf-dns"
umask 077
mkdir -p /etc/breakfree || exit 1
cp -p /etc/config/dhcp "$BAK" || { echo "DNS_SWITCH_BACKUP_FAILED"; exit 1; }
"/etc/init.d/$OLD" stop 2>/dev/null || true
"/etc/init.d/$OLD" disable 2>/dev/null || true
eval "$CLEAN_CMD"
if uci commit dhcp && /etc/init.d/dnsmasq restart && sleep 2 && \
   ucode /usr/share/breakfree/dns.uc setup --install && \
   [ "$(ucode /usr/share/breakfree/dns.uc detect | jsonfilter -e '@.state')" = "ready" ]; then
  echo "DNS_SWITCH_OK (original pre-switch dhcp saved at $BAK)"
else
  [ ! -f /etc/breakfree/dns-pre-setup.json ] || ucode /usr/share/breakfree/dns.uc rollback 2>/dev/null || true
  cp -p "$BAK" /etc/config/dhcp && /etc/init.d/dnsmasq restart
  "/etc/init.d/$OLD" enable 2>/dev/null || true
  "/etc/init.d/$OLD" start 2>/dev/null || true
  echo "DNS_SWITCH_ROLLED_BACK"
fi
EOF
chmod +x /root/bf-dns-switch.sh
```

*(Note: `dns.uc setup` saves the already-cleaned stock `dhcp` into `dns-pre-setup.json`, so keeping `/etc/breakfree/dhcp.pre-bf-dns` lets you restore the original foreign DNS wiring cleanly if you ever decide to roll back later. Remove `$BAK` once migration is finalized.)*

### `https-dns-proxy` (`2026.05.06-r1`)
- **Detect:** `/etc/init.d/https-dns-proxy`, `dns.uc detect` reports `https-dns-proxy` or `Custom dnsmasq forwarders (127.0.0.1#5053, 127.0.0.1#5054)`.
- **Stop & Migrate (CRITICAL — verified in QEMU):** even after `stop`, `disable`, and `apk del luci-app-https-dns-proxy https-dns-proxy`, **`127.0.0.1#5053` and `127.0.0.1#5054` remain in `dhcp.@dnsmasq[0].server`**. Pass cleanup to `bf-dns-switch.sh`:
  ```sh
  start-stop-daemon -S -b -x /root/bf-dns-switch.sh -- https-dns-proxy \
    "uci -q del_list dhcp.@dnsmasq[0].server='127.0.0.1#5053'; uci -q del_list dhcp.@dnsmasq[0].server='127.0.0.1#5054'; uci set dhcp.@dnsmasq[0].noresolv='0'"
  ```
  After `DNS_SWITCH_OK`, check `uci show firewall | grep https_dns` for leftover DNS hijack redirects, then remove `luci-app-https-dns-proxy https-dns-proxy`.
- **Roll back:** `ucode /usr/share/breakfree/dns.uc rollback`, enable/start `https-dns-proxy`.

### AdGuard Home (`1.0.3-r1`) & Unbound (`1.26.3-r1`) — Port 53 Takeover
- **Detect:** `AdGuardHome` or `unbound` listening on `:53`, `dhcp.@dnsmasq[0].port='5353'` (or `5335`), `dns.uc detect` reports `state: "foreign"`.
- **Stop & Migrate (Option 1):**
  ```sh
  start-stop-daemon -S -b -x /root/bf-dns-switch.sh -- adguardhome \
    "uci set dhcp.@dnsmasq[0].port='53'; uci set dhcp.@dnsmasq[0].noresolv='0'"
  ```
  *(Replace `adguardhome` with `unbound` for Unbound. On OpenWrt 25.12 AdGuard Home config lives at `/etc/adguardhome/adguardhome.yaml`.)*
- **Roll back:** `ucode /usr/share/breakfree/dns.uc rollback`, restore `dhcp.@dnsmasq[0].port='5353'`, restart `dnsmasq`, enable/start AdGuard Home or Unbound.

### SmartDNS (`48.5-r1`)
- **Detect:** `/etc/init.d/smartdns`, listening on `:6053` (or `:53`), `dhcp.@dnsmasq[0].server='127.0.0.1#6053'`, `noresolv='1'`, `domainneeded='0'`, `rebind_protection='0'`.
- **Stop & Migrate (Option 1):** clean `smartdns stop` restores `dnsmasq` automatically when `auto_set_dnsmasq='1'` was used; passing cleanup handles manual wiring too:
  ```sh
  start-stop-daemon -S -b -x /root/bf-dns-switch.sh -- smartdns \
    "uci -q del_list dhcp.@dnsmasq[0].server='127.0.0.1#6053'; uci set dhcp.@dnsmasq[0].port='53'; uci set dhcp.@dnsmasq[0].noresolv='0'"
  ```
- **Roll back:** `ucode /usr/share/breakfree/dns.uc rollback && /etc/init.d/smartdns enable && /etc/init.d/smartdns start`.

### AdGuard `dnsproxy` (`0.86.0-r2`) & Stubby (same mechanism)
- **Detect:** `/etc/init.d/dnsproxy` (or `stubby`), listening on `127.0.0.1:5353`, `dhcp.@dnsmasq[0].server='127.0.0.1#5353'`, `noresolv='1'`. Detected by `dns.uc` as `AdGuard dnsproxy` (v1.1.0+) or `Custom dnsmasq forwarders (127.0.0.1#5353)`.
- **Stop & Migrate (Option 1):** `dnsproxy stop` does **not** restore `dhcp.@dnsmasq[0]`. Use the wrapper:
  ```sh
  start-stop-daemon -S -b -x /root/bf-dns-switch.sh -- dnsproxy \
    "uci -q del_list dhcp.@dnsmasq[0].server='127.0.0.1#5353'; uci set dhcp.@dnsmasq[0].noresolv='0'"
  ```
- **Roll back:** `ucode /usr/share/breakfree/dns.uc rollback`, re-add `127.0.0.1#5353` + `noresolv='1'`, restart `dnsmasq`, enable/start `dnsproxy`.

### Pre-Existing `dnscrypt-proxy2` (`2.1.15-r2`)
- **Detect:** `/etc/dnscrypt-proxy2/dnscrypt-proxy.toml` exists, `dnscrypt-proxy` running, `dnsmasq` forwards to its `listen_addresses` (e.g. `127.0.0.1:5353`, `127.0.0.53:53`, or custom `127.0.0.1:5355`).
- **Behavior (verified in QEMU):**
  - Fresh `breakfree` install automatically tries `dnscrypt.sh attach` (even without `--setup-dns`) and preserves your custom listen port and upstream resolvers.
  - **Trap 1 (`noresolv`):** if `forwards_dnscrypt == true` but `dnsmasq.noresolv != '1'`, `dns.uc detect` can report `state: "stock"` and `dns.uc setup` would overwrite your TOML with default providers! Set `uci set dhcp.@dnsmasq[0].noresolv='1' && uci commit dhcp && /etc/init.d/dnsmasq restart` first.
  - **Trap 2 (custom blocklist):** if `dnscrypt-proxy.toml` defines a foreign `[blocked_names]` / `blocked_names_file`, `breakfree` refuses to overwrite it (`attached: false`). Ask the user before commenting out the foreign `blocked_names_file`, restart `/etc/init.d/dnscrypt-proxy`, and run `ucode /usr/share/breakfree/dns.uc setup --install`.
- **Roll back:** `/usr/share/breakfree/dnscrypt.sh detach` (restores `/etc/dnscrypt-proxy2/dnscrypt-proxy.toml` without touching your resolvers).
