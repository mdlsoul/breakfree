# breakfree CLI Verification Checklist (SSH)

Run these checks over SSH on the router after installation or migration. Every check is non-destructive and avoids printing proxy server hostnames, IPs, or credentials into chat transcripts.

## 1. Service & Core Health

```sh
# 1. Live JSON status (filtered so custom DNS stamps never print into chat): proxy_up=1, dns_state='ready', ks_active=1
/etc/init.d/breakfree status | jsonfilter \
  -e 'proxy_up=@.proxy.up' \
  -e 'dns_state=@.dns.state' \
  -e 'ks_active=@.killswitch.active' \
  -e 'zapret_running=@.zapret.running'

# 2. Built-in leak & invariant audit: every item in checks[] must have "ok": true
ucode /usr/share/breakfree/diag.uc leak-check

# 3. Verify TProxy nftables table and policy routing table 100
nft list table inet breakfree >/dev/null && echo "OK: inet breakfree loaded"
ip rule show | grep -E 'fwmark 0x1 lookup (100|0x64)'
ip route show table 100
```

If `proxy.up` is `false`, inspect bounded logs:

```sh
ucode /usr/share/breakfree/diag.uc logs all 40
ucode /usr/share/breakfree/diag.uc logs core 40
```

## 2. Secure DNS & Kill-Switch Verification

### 2.1 Detect actual `dnscrypt-proxy2` listen address (never hardcode `:5353`)

On OpenWrt 25.12+, stock `dnscrypt-proxy2` may bind `127.0.0.53:53` instead of `127.0.0.1:5353`, or a user's existing `dnscrypt-proxy2` may bind a custom port (e.g. `127.0.0.1:5355`). Always read the active address from `dns.uc detect`:

```sh
DNS_JSON=$(ucode /usr/share/breakfree/dns.uc detect)
printf '%s\n' "$DNS_JSON" | jsonfilter \
  -e 'state=@.state' \
  -e 'host=@.direct_dns.host' \
  -e 'port=@.direct_dns.port' \
  -e 'attached=@.dnscrypt.attached' \
  -e 'forwards=@.forwards_dnscrypt'
```

Expected for full `per_service` kill-switch protection:
- `state='ready'`
- `attached=1` (`jsonfilter` prints `1` for JSON `true`)
- `forwards=1`
- `uci show dhcp.@dnsmasq[0]` shows `noresolv='1'` and `server='<host>#<port>'` (plus NTP exceptions `/pool.ntp.org/9.9.9.9`, `/openwrt.pool.ntp.org/9.9.9.9`), with NO foreign forwarders left behind.

### 2.2 Verify `inet breakfree_guard`, DNS intercept, and DoT/DoQ blocking

```sh
# Guard table: fake pool drops (198.18.0.0/16, 2001:2::/48), protected CIDRs, DoT/DoQ port 853 reject
nft list table inet breakfree_guard

# Verify LAN plain DNS (:53) intercept in fw4 dstnat
nft list chain inet fw4 dstnat | grep 'breakfree: DNS intercept'

# Verify firewall reload keeps all breakfree tables intact
/etc/init.d/firewall reload
nft list tables | grep -E 'breakfree_guard|breakfree'
```

Check specifically inside `nft list table inet breakfree_guard`:
- `ip daddr 198.18.0.0/16 ... drop comment "breakfree: fake pool v4"`
- `ip6 daddr 2001:2::/48 ... drop comment "breakfree: fake pool v6"`
- `meta l4proto tcp th dport 853 ... reject ... comment "breakfree: DoT tcp"`
- `meta l4proto udp th dport 853 ... reject ... comment "breakfree: DoT udp"` (also blocks DoQ on UDP/853 from LAN clients!)
- In `strict` mode while proxy is up: `inet breakfree` contains crash-proof drop rules; while proxy is down: `chain strict` inside `inet breakfree_guard` contains `drop comment "breakfree: strict killswitch"`.

### 2.3 Verify `blocked-names.txt`, `allowed-names.txt`, and Geodata

```sh
# Non-empty blocklist for rules with kill_switch='1' and allowed proxy host count (do not print proxy hostnames)
wc -l /etc/breakfree/blocked-names.txt /etc/breakfree/allowed-names.txt
grep -E 'chatgpt\.com|openai\.com|anthropic\.com|claude\.ai' /etc/breakfree/blocked-names.txt | head -n 20

# Verify allowed-names.txt is non-empty when domain-based proxy nodes are configured
[ -s /etc/breakfree/allowed-names.txt ] && echo "OK: allowed-names.txt populated" || echo "NOTE: allowed-names.txt empty (literal-IP nodes only)"

# Geodata files present and readable
ucode /usr/share/breakfree/geodata.uc status
ls -lh /usr/share/v2ray/geosite.dat /usr/share/v2ray/geoip.dat
ucode /usr/share/breakfree/geodata.uc lookup geosite:openai
```

### 2.4 Verify AI / Protected Service Fail-Closed Behavior

Run `diag.uc test` and direct `dnscrypt-proxy2` queries for a protected domain (e.g. `chatgpt.com` or `claude.ai`) and an ordinary direct domain (e.g. `openwrt.org`):

```sh
# 1. Full route + kill-switch trace
ucode /usr/share/breakfree/diag.uc test chatgpt.com
ucode /usr/share/breakfree/diag.uc test openwrt.org

# 2. Query dnscrypt-proxy2 directly (simulates proxy core DOWN -> dnsmasq falls back to dnscrypt)
eval "$(ucode /usr/share/breakfree/dns.uc detect | jsonfilter -e 'DNS_H=@.direct_dns.host' -e 'DNS_P=@.direct_dns.port')"
nslookup -port="$DNS_P" chatgpt.com "$DNS_H"
nslookup -port="$DNS_P" openwrt.org "$DNS_H"

# 3. Query core FakeDNS directly (simulates proxy core UP)
nslookup -port="$(uci -q get breakfree.main.dns_port || echo 1053)" chatgpt.com 127.0.0.1
```

Expected results:
- `diag.uc test chatgpt.com`:
  - `effective_route.action == "proxy"` (with a valid `node`)
  - `killswitch.verdict == "blocked"`
  - `dnscrypt.blocked == true` (returns `0.0.0.0` / `::`)
  - `resolver.fake == true` (returns `198.18.x.x` / `2001:2::...`)
- `diag.uc test openwrt.org`:
  - `effective_route.action == "direct"`
  - `killswitch.verdict == "unprotected"`
  - `dnscrypt.blocked == false` (returns real public IP)
- **Browser DoH reminder (cannot be checked on the router):** Chrome/Firefox/Edge with built-in DoH ("Use secure DNS") bypass router `:53` and `:853` entirely over HTTPS `:443`. Remind the user to disable browser-private DoH on devices that require per-service kill-switch protection (or add a rule blocking known DoH endpoints / use `strict` mode).

### 2.5 Verify Node Connectivity (Redacted)

*(Use human-readable node names like `Main` or `NL-1`, not raw hostnames/IPs, because `diag.uc test` and `diag.uc probe` print the node `name` field.)*

```sh
# Probe a configured node ID without printing credentials
ucode /usr/share/breakfree/diag.uc probe <node_id> | jsonfilter -e 'ok=@.ok' -e 'rtt_ms=@.rtt_ms' -e 'err=@.error'
```

## 3. Zapret2 Verification

Run only when `breakfree.zapret.enabled='1'`:

```sh
# 1. Process check: MUST be breakfree's /usr/bin/nfqws2 --qnum=300 (NOT standalone /opt/zapret2/nfq2/nfqws2!)
ps w | grep '[n]fqws2'

# 2. NFQUEUE kernel ownership: queue 300 must belong to the PID above, no competing queue 200/300
cat /proc/net/netfilter/nfnetlink_queue

# 3. nftables table & marks (-t / terse hides excluded_nodes_v4/v6 proxy server IPs!)
nft -t list table inet breakfree_zapret

# 4. Verify no competing standalone zapret / zapret2 / youtubeUnblock tables or hotplug hooks remain
nft list tables | grep -iE 'zapret|youtube'
ls /etc/hotplug.d/iface/ | grep -iE 'zapret' || echo "OK: no foreign zapret hotplug"

# 5. Proxy node IPs are automatically excluded from Zapret2 (check count only; do not print node IPs)
grep -cvE '^[[:space:]]*(#|$)' /etc/breakfree/zapret-nodes-exclude.txt

# 6. No runtime error file
[ ! -f /var/run/breakfree/zapret.err ] && echo "OK: no zapret.err" || cat /var/run/breakfree/zapret.err
```

Expected:
- Exactly one `nfqws2` process running `/usr/bin/nfqws2 --qnum=300 --fwmark=0x40000000 ...`
- `/proc/net/netfilter/nfnetlink_queue` shows queue `300` owned by that PID
- `nft list tables` shows `table inet breakfree_zapret` and NO `table inet zapret` / `table inet zapret2`
- `/etc/breakfree/zapret-nodes-exclude.txt` lists the resolved IP(s) of active proxy nodes (so Zapret2 never corrupts VPN/proxy handshakes)
- `diag.uc leak-check` reports `"id": "zapret_node_exclude", "ok": true`
