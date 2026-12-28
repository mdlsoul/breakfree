---
name: breakfree
description: Safely install, configure, verify, or migrate an OpenWrt router (23.05, 24.10, 25.12+) to breakfree over SSH. Use when setting up breakfree transparent proxy, Zapret2, secure DNS, leak protection, or migrating from Podkop, Forkop, Passwall2, OpenClash, Nikki, PBR, standalone Zapret/Zapret2, youtubeUnblock, AdGuard Home, SmartDNS, dnsproxy, https-dns-proxy, Unbound, or existing dnscrypt-proxy2.
license: MIT
metadata:
  target_breakfree_version: "1.1.2"
  openwrt: "23.05, 24.10, 25.12+"
---

# breakfree OpenWrt Setup & Migration Skill

Run every router operation over SSH as `root`. Read (or `curl` relative to this `SKILL.md` URL) the companion references as needed:
- UCI configuration schema: [references/uci-schema.md](references/uci-schema.md)
- Per-service migration & leftover cleanup: [references/migration.md](references/migration.md)
- CLI verification for kill-switch & Zapret2: [references/verification.md](references/verification.md)

## Rules (Do / Do Not)

**Must do:**
1. **Talk to the user in short, plain language:** unless the user asks for technical details, explain plans and questions in simple everyday words (avoid CLI flags like `--core`/`--force`/`--lang`, UCI option names, `nftables`/mark jargon, or daemon internals like `nfqws2`/`noresolv`). Pick sensible defaults yourself instead of asking side questions: carry over existing nodes, routes, custom ports, and UI language as-is (`--lang ru` automatically if the user speaks Russian or Russian LuCI is installed), keep `killswitch.mode='per_service'`, and do not invent extra choices (failover, individual rule tweaks, per-rule kill-switch pickers). Present **one brief recommended plan** so the user can simply reply "yes", and ask only when a real decision changes behavior.
2. **Back up first:** run `sysupgrade -b /tmp/pre-breakfree-backup.tar.gz` and copy it **off the router** (e.g. `scp`) into a **persistent folder on the user's computer** (e.g. `~/pre-breakfree-backup.tar.gz`, **not** `/tmp`, so a PC reboot does not wipe it before testing finishes). Once verified locally, delete `/tmp/pre-breakfree-backup.tar.gz` from the router. Remind the user the backup contains private keys/passwords.
3. **Protect your own connection:** if you run on a LAN PC behind this router and your model API currently goes through the router proxy being replaced, place a clear, short **temporary local VPN/proxy warning directly before the cutover confirmation** (keeping LAN access to the router IP intact so SSH stays up). Always use the detached `start-stop-daemon` cutover and DNS switch wrappers below as a second safety net so the router rolls back automatically if contact still drops.
4. **Ask for explicit user approval** (grouped cleanly into a single brief confirmation before mutating when possible, without dumping technical internals) before: (a) disabling `flow_offloading`, (b) running the cutover (after showing a short plain-language summary of carried-over nodes, subscriptions, routed services, and device rules), (c) switching away from a foreign DNS stack (especially DoQ: SmartDNS / AdGuard Home / `dnsproxy`, because `breakfree` uses DoH/DNSCrypt via `dnscrypt-proxy2`, not DoQ — also offer to preserve their preferred DNS provider such as AdGuard or Quad9), (d) replacing standalone `zapret`/`zapret2`/`youtubeUnblock`, (e) removing old packages, and (f) enabling `strict` kill-switch mode.
5. **Keep secrets out of chat transcripts:** never print raw proxy keys, UUIDs, passwords, subscription URLs, or proxy server hostnames/IPs from `/etc/config/*` or `/etc/breakfree/*` into chat. Parse and write nodes directly on the router from a `umask 077` file or old UCI config (see [references/uci-schema.md](references/uci-schema.md)).
6. **Verify every change:** after apply, verify with `/etc/init.d/breakfree status` (filtered via `jsonfilter`), `ucode /usr/share/breakfree/diag.uc leak-check`, `diag.uc test <domain>`, and `dns.uc detect` (filtered via `jsonfilter` so private `dnscrypt_custom_stamps` never print into chat).

**Never do:**
- Never run `nohup`, `timeout`, or `setsid` on OpenWrt (BusyBox omits `nohup`/`timeout`, and OpenWrt 23.05 omits `setsid`; use `start-stop-daemon -S -b -x /root/<script> -- ...` with `exec </dev/null >... 2>&1` inside the script, never `-x /bin/sh`).
- Never edit `/var/run/breakfree/*` or run `generate.uc` directly as a "dry check" (`generate.uc` mutates live state without the init lock or matching core restart).
- Never enable `killswitch.mode='strict'` during the initial cutover window.
- Never assume `install.sh --setup-dns` exiting `0` means Secure DNS is active (when foreign DNS is present, `install.sh` keeps it and still exits `0`).
- Never hardcode `127.0.0.1:5353` when testing `dnscrypt-proxy2` (on OpenWrt 25.12+ stock `dnscrypt-proxy2` often binds `127.0.0.53:53`, or a custom port). Always read `direct_dns.host` and `direct_dns.port` from `dns.uc detect`.
- Never commit `/etc/config/breakfree` without `chmod 600 /etc/config/breakfree`.

## Step 1: Preflight Audit (Strictly Read-Only)

Run one batched read-only audit before changing anything:

```sh
grep -E '^(OPENWRT_RELEASE|OPENWRT_ARCH)=' /etc/os-release
command -v apk >/dev/null && echo "PM=apk" || echo "PM=opkg"
awk '/^MemTotal:|^MemAvailable:/{print}' /proc/meminfo
df -h /overlay /tmp
uci -q get firewall.@defaults[0].flow_offloading || echo "flow_offloading=0"
uci -q get firewall.@defaults[0].flow_offloading_hw || echo "flow_offloading_hw=0"
ip -6 route show default 2>/dev/null | grep . || echo "no_ipv6_default"
ls /etc/rc.d/S* | grep -iE 'podkop|forkop|passwall|openclash|homeproxy|nikki|momo|zapret|pbr|ruantiblock|youtube|https-dns|adguard|smartdns|dnsproxy|unbound|stubby|dnscrypt|breakfree' || true
nft list tables
ip rule show
uci show dhcp.@dnsmasq[0] | grep -E 'port=|noresolv=|server=|cachesize=|confdir=|addnmount='
netstat -tulnp 2>/dev/null | grep -E ':(53|5353|5053|6053|7874|1053|1080|12345)\b' || true
```

Check these gates before proposing a plan:
- **OpenWrt version & arch:** 23.05, 24.10 (`opkg`), or 25.12+ (`apk`). Published feed architectures: `aarch64` (LE), `x86_64`, `arm_cortex-a7/a9/a15` (with FPU), `mipsel_24kc`, `riscv64`.
- **RAM:** >= 192 MB `MemTotal` recommended.
- **Free `/overlay`:** >= 31 MB for `xray`, >= 47 MB for `sing-box`, >= 61 MB for `both`. Stop if `/overlay` is below these thresholds unless freeing old packages first.
- **Flow offloading:** if `flow_offloading='1'` or `flow_offloading_hw='1'`, note it in your plan — offloaded flows bypass TProxy and Zapret2. Disable only **after** backup and user approval (Step 2).
- **Existing proxy, DPI, or DNS services:** if any appear above, read [references/migration.md](references/migration.md) before proposing changes.
- **Version check (after install):** compare installed `breakfree` version (`apk info breakfree` / `opkg list-installed breakfree`) with `metadata.target_breakfree_version` (`1.1.2`).

## Step 2: Install or Migrate

Before mutating anything, save the backup to a persistent folder on the user's computer (not `/tmp`) and remove the temporary copy from the router:

```sh
sysupgrade -b /tmp/pre-breakfree-backup.tar.gz
# Copy /tmp/pre-breakfree-backup.tar.gz off the router via scp into a persistent local path (e.g. ~/pre-breakfree-backup.tar.gz),
# verify it is non-empty locally, then remove /tmp/pre-breakfree-backup.tar.gz on the router.
```

If `flow_offloading` or `flow_offloading_hw` was `1` in Step 1, disable it after user approval:

```sh
uci set firewall.@defaults[0].flow_offloading='0'
uci set firewall.@defaults[0].flow_offloading_hw='0'
uci commit firewall && /etc/init.d/firewall reload
```

### Path A: Clean Router (No Existing Proxy, DPI, or Foreign DNS)

1. Pick installer flags:
   - Core (installer default is `none`, so always pass `--core`): `--core xray` (recommended default; VLESS XHTTP/REALITY, Hysteria2, Trojan, VMess, SS, WG), `--core sing-box` (adds NaiveProxy, TUIC, AnyTLS), or `--core both`.
   - Extras: `--setup-dns` (`dnscrypt-proxy2` + `dnsmasq`), `--with-nfqws2` (built-in Zapret2), `--with-awg` (AmneziaWG / WARP), `--preset ru` (RU routing rules + Zapret2 exclusions + QUIC/WebRTC preset), `--lang ru` (Russian LuCI).
2. Run installer:

```sh
curl -fsSL https://mdlsoul.github.io/breakfree/install.sh | sh -s -- --core xray --setup-dns --with-nfqws2
```

*(If `curl` is absent, use `wget -qO-`.)*

3. Add nodes/subscriptions and rules using [references/uci-schema.md](references/uci-schema.md), then run `uci commit breakfree && chmod 600 /etc/config/breakfree && /etc/init.d/breakfree reload`.
4. Run Step 3 verification.

### Path B: Migrating from Another Proxy / DPI / DNS Service

If the router has **no existing proxy/PBR service** (only foreign DNS or standalone DPI), use Path A flags (omitting `--setup-dns` and `--with-nfqws2` until user approval), then handle DNS in Step 6 and DPI in Step 7 directly — skip `bf-cutover.sh`.

When replacing an **existing proxy/PBR service**, installing while the old service still provides internet ensures the router can download packages and geodata even if GitHub is blocked without a proxy. Pre-seeding `/etc/config/breakfree` with `enabled='0'` keeps `breakfree` passive until the detached cutover runs.

1. **Check conflicts in [references/migration.md](references/migration.md):**
   - **Forkop (`sing-box-forkop`) collision:** `sing-box-forkop` breaks `apk add sing-box`. Install `breakfree` with `--core xray` first, or switch to `--core sing-box` only after removing `forkop` and `sing-box-forkop`.
   - **Passwall2 hard block:** `install.sh` aborts if `luci-app-passwall2` is installed unless `--force` is passed. Passing `--force` also skips free-space and arch checks, so verify both in Step 1 first.
   - **HomeProxy (table 100):** `breakfree`'s postinst runs its init script even when `main.enabled='0'`, which flushes routing table `100` and immediately interrupts a running HomeProxy. Warn the user (enable local VPN on the agent PC first) or stop HomeProxy before installing.
   - **Existing `dnscrypt-proxy2`:** package postinst attempts `dnscrypt.sh attach` even when `--no-dnscrypt` is passed (safe on standard configs; leaves custom `blocked_names_file` untouched).
   - **Standalone `zapret` / `zapret2` / `youtubeUnblock`:** keep `breakfree.zapret.enabled='0'` until you discuss options with the user (Step 7) and cleanly stop/remove the old DPI service.
2. **Pre-seed passive `/etc/config/breakfree`:** write the passive config from [references/uci-schema.md](references/uci-schema.md) (`main.enabled='0'`, `killswitch.enabled='0'`, `zapret.enabled='0'`, `ipv6` matching Step 1), `chmod 600 /etc/config/breakfree`.
3. **Install packages while the old service still works** (pass `--no-dnscrypt` so existing DNS stays untouched until step 6):
   - Pick `--core` from the nodes discovered on the router: `--core xray` if all nodes are Xray-compatible (VLESS/HY2/Trojan/VMess/SS/WG); `--core sing-box` if any node needs NaiveProxy, TUIC, or AnyTLS and nothing requires Xray-only features (`XHTTP`); or `--core both` if the router needs both engines (e.g. NaiveProxy + XHTTP) or already used both cores and `/overlay` has >= 61 MB free (if flash is tight, prefer a single core or free old packages first). `install.sh --core sing-box` (or `both`) automatically replaces an older/stock `sing-box` with `breakfree`'s signed build (`with_naive_outbound`).
   - Pass `--lang ru` automatically if the user speaks Russian or Russian LuCI (`luci-i18n-*-ru`) is already installed.
   - Note: because `/etc/config/breakfree` already exists, `install.sh` enters `restore` mode: it preserves your pre-seed, does **not** auto-enable Zapret2, and skips `--preset ru` and IPv6 auto-detection. Set rules, RU CIDR lists (if needed), and `ipv6` explicitly in UCI.

```sh
curl -fsSL https://mdlsoul.github.io/breakfree/install.sh | sh -s -- --core xray --with-nfqws2 --no-dnscrypt
```

*(Replace `--core xray` with `--core sing-box` or `--core both` per the node check above. Add `--force` only when migrating from `luci-app-passwall2` after verifying arch & space. Omit `--with-nfqws2` unless enabling built-in Zapret2.)*

4. **Carry over nodes, subscriptions, rules, lists, and device ACLs into `/etc/config/breakfree`:**
   - Follow the per-service mapping tables in [references/migration.md](references/migration.md) to translate the old config directly on the router without printing credentials, UUIDs, passwords, or subscription URLs into chat (use the non-echoing `ucode` snippet in [references/uci-schema.md](references/uci-schema.md)).
   - Keep `main.enabled='0'` and `killswitch.enabled='0'` while staging. Set `enabled='1'` and `action` explicitly on every `rule` and `acl`, and set `fakedns='1'` on every `action='proxy'` domain `rule` (set `fakedns='0'` on `action='direct'` rules).
   - **Show a short, plain-language migration summary** (what carries over: nodes, subscriptions, proxied services, device rules, DNS, and Zapret plan — no secrets or flags), put the **temporary local VPN warning** right above the prompt if needed, and wait for confirmation before Step 5.
5. **Get user approval, then run the detached cutover watchdog on the router** (replace `<OLD_SERVICE>` with the old proxy/PBR init script name, e.g. `podkop`, `forkop`, `passwall2`, `openclash`, `nikki`, `pbr`):

```sh
cat > /root/bf-cutover.sh <<'EOF'
#!/bin/sh
exec </dev/null >/root/bf-cutover.log 2>&1
OLD="$1"
WAIT="${2:-600}"
OK="/tmp/bf-cutover-ok"
GUARD_BOOT="/etc/uci-defaults/98-bf-cutover"
BF="breakfree-guard breakfree breakfree-zapret"
[ -x "/etc/init.d/$OLD" ] || exit 1
rm -f "$OK"
bf() {
  uci set breakfree.main.enabled="$1" || return 1
  uci set breakfree.killswitch.enabled="$1" || return 1
  if [ "$1" = "0" ]; then
    for a in $(uci show breakfree 2>/dev/null | sed -n 's/^breakfree\.\([^.=]*\)=acl$/\1/p'); do
      uci set "breakfree.$a.enabled=0"
    done
  fi
  uci commit breakfree || return 1
  chmod 600 /etc/config/breakfree
  /etc/init.d/breakfree reload
}
for s in $BF; do /etc/init.d/$s disable 2>/dev/null || true; done
# One-shot boot guard: if the router reboots mid-window, keep breakfree off and clear flash guard/DNS artifacts
cat > "$GUARD_BOOT" <<'BOOT'
#!/bin/sh
uci set breakfree.main.enabled='0'
uci set breakfree.killswitch.enabled='0'
for a in $(uci show breakfree 2>/dev/null | sed -n 's/^breakfree\.\([^.=]*\)=acl$/\1/p'); do
  uci set "breakfree.$a.enabled=0"
done
uci commit breakfree
chmod 600 /etc/config/breakfree
rm -f /usr/share/nftables.d/chain-pre/dstnat/10-breakfree-guard.nft \
  /usr/share/nftables.d/chain-pre/input_wan/20-breakfree-server.nft \
  /etc/breakfree/accepted-guard.json
[ ! -f /etc/breakfree/blocked-names.txt ] || : > /etc/breakfree/blocked-names.txt
exit 0
BOOT
chmod +x "$GUARD_BOOT"
( "/etc/init.d/$OLD" stop && bf 1 ) &
job=$!
i=0
while [ "$i" -lt "$WAIT" ] && [ ! -f "$OK" ]; do sleep 5; i=$((i + 5)); done
if [ -f "$OK" ]; then
  rm -f "$GUARD_BOOT"
  "/etc/init.d/$OLD" disable 2>/dev/null || true
  for s in $BF; do /etc/init.d/$s enable 2>/dev/null || true; done
  echo "CUTOVER_CONFIRMED"
else
  kill "$job" 2>/dev/null || true
  sleep 1
  bf 0 || echo "WARN: bf 0 failed"
  "/etc/init.d/$OLD" start && rm -f "$GUARD_BOOT" && echo "CUTOVER_ROLLED_BACK" || echo "CUTOVER_ROLLBACK_FAILED"
fi
EOF
chmod +x /root/bf-cutover.sh
start-stop-daemon -S -b -x /root/bf-cutover.sh -- <OLD_SERVICE> 600
```

- A reboot during the 600s window runs `/etc/uci-defaults/98-bf-cutover` before `START=17`, keeping `breakfree` disabled even against cron jobs while only `<OLD_SERVICE>` boots.
- If you lose SSH/API access, waiting 600s automatically disables `breakfree` and restarts `<OLD_SERVICE>`.
- Wait 10s, open a **new** SSH session, verify `/etc/init.d/breakfree status` (`proxy.up: true`), check `ucode /usr/share/breakfree/diag.uc logs all 40`, and test a proxied + direct site from a LAN client.
- Only when verified, confirm: `touch /tmp/bf-cutover-ok` (wait 5s and verify `cat /root/bf-cutover.log` prints `CUTOVER_CONFIRMED`).

6. **Clean old leftovers, then configure Secure DNS:**
   - Remove leftover UCI/firewall/nftables/hotplug entries per [references/migration.md](references/migration.md).
   - Inspect DNS state via `ucode /usr/share/breakfree/dns.uc detect | jsonfilter -e 'state=@.state' -e 'forwards=@.forwards_dnscrypt' -e 'attached=@.dnscrypt.attached'` (filter output so private `dnscrypt_custom_stamps` never print into chat).
   - **If `dnscrypt-proxy2` is already running and `forwards_dnscrypt == true`,** check `dnsmasq.noresolv`: if `noresolv != '1'`, set `uci set dhcp.@dnsmasq[0].noresolv='1' && uci commit dhcp && /etc/init.d/dnsmasq restart` **before** calling `dns.uc setup`, so `dns.uc` attaches cleanly instead of seeing `stock` and overwriting your `dnscrypt-proxy.toml`.
   - **If foreign DNS is active (AdGuard Home, SmartDNS, `dnsproxy`, Unbound, `https-dns-proxy`):** inspect which upstream DNS provider the user already uses (see Group 5 in [references/migration.md](references/migration.md)), then stop and ask the user whether to:
     - **Option 1 (full per-service kill-switch, DoH/DNSCrypt):** offer to preserve their preferred upstream provider in `breakfree.main.dnscrypt_providers` (e.g. `adguard` with ad-blocking, `quad9`, `cloudflare`, `google`, or `dnscrypt_custom_stamps`) **before** switching, then migrate with the detached DNS switch wrapper in [references/migration.md](references/migration.md). Warn that `dnscrypt-proxy2` supports DoH and DNSCrypt, **not DoQ**.
     - **Option 2 (keep existing DNS / DoQ):** keep the foreign DNS service untouched; warn that single-site `Block without proxy` (`per_service`) is limited without `dnscrypt-proxy2`, so offer `killswitch.mode='strict'` if leak protection is required.
   - **If `state == "stock"`:** run `ucode /usr/share/breakfree/dns.uc setup --install` and verify `dns.uc detect` reports `state == "ready"`.

7. **Decide on Zapret2 / standalone DPI, then remove old packages (after user approval):**
   - If standalone `zapret`, `zapret2`, or `youtubeUnblock` is installed, ask the user briefly (following Rule 1) with only the choices that apply to their current tool (details in Group 4 of [references/migration.md](references/migration.md)):
     - Coming from **`zapret` v1** or **`youtubeUnblock`**: offer **two** choices only — (1) switch to built-in Zapret2 with a ready preset (recommended; pick `tls_quic_messengers` when calls/Discord/RU traffic is present, else `tls_multisplit` / `tls_quic_split`), or (2) keep the standalone tool untouched. Do **not** offer custom `nfqws2` strategy carry-over for `zapret` v1 or `youtubeUnblock`.
     - Coming from standalone **`zapret2`**: offer **three** choices — (1) built-in Zapret2 with a ready preset, (2) built-in Zapret2 carrying over their existing `zapret2` strategy, or (3) keep standalone `zapret2` untouched.
   - If switching to built-in Zapret2, stop/disable the old DPI service, delete `/etc/hotplug.d/iface/90-zapret*` and leftover `fw4` chains, install `nfqws2` if `--with-nfqws2` was omitted earlier (`command -v nfqws2 >/dev/null || apk add nfqws2 || opkg install nfqws2`), add `ru_cidr_v4`/`ru_cidr_v6` to `zapret.exclude_list` when using broad presets on a Russian router (see Group 4 in [references/migration.md](references/migration.md)), then enable it:

```sh
uci set breakfree.zapret.enabled='1'
uci commit breakfree && chmod 600 /etc/config/breakfree
/etc/init.d/breakfree reload
```

   - Uninstall old packages (`apk del ...` / `opkg remove ...`), remove unused third-party feeds, run `/etc/init.d/firewall reload`, and delete temporary scripts/logs (`/root/bf-cutover.sh`, `/root/bf-cutover.log`, `/root/bf-dns-switch.sh`, `/root/bf-dns-switch.log`).

## Step 3: Post-Install Verification

Run the SSH checklist in [references/verification.md](references/verification.md). Mandatory pass criteria:
1. `/etc/init.d/breakfree status` -> `proxy.up == true`, `zapret.running == true` (if enabled).
2. **With `breakfree` Secure DNS (`dns.state == "ready"`):**
   - `ucode /usr/share/breakfree/diag.uc leak-check` -> every check has `"ok": true`.
   - `ucode /usr/share/breakfree/diag.uc test <protected_domain>` -> `effective_route.action == "proxy"`, `killswitch.verdict == "blocked"`, `dnscrypt.blocked == true`, `resolver.fake == true`.
   - Direct query to `dnscrypt-proxy2` (`nslookup -port=<PORT> <protected_domain> <HOST>`) returns `0.0.0.0` / `::`.
3. **If user chose Option 2 (kept foreign DNS / DoQ, `dns.state == "foreign"`):**
   - Do **not** touch DNS if `leak-check` flags `dnscrypt_running` / `dnscrypt_attached` as `false` in `per_service` mode — that is expected.
   - Verify `fw4_guard`, `dns_intercept`, `zapret_node_exclude`, and (if user enabled `strict` mode) `strict_gate` are all `"ok": true`.
4. `/etc/init.d/firewall reload` succeeds and keeps `inet breakfree_guard`, `inet breakfree`, and (if enabled) `inet breakfree_zapret` loaded with zero foreign proxy/DPI tables.
5. Remind the user to disable browser-private DoH ("Use secure DNS" in Chrome/Firefox/Edge) on devices relying on per-service leak protection.
6. Show the exact path of the saved off-router backup (reminding that it contains private keys/passwords) and ask the user whether to keep it for a few days or delete it once they confirm everything works (never delete the backup without their explicit OK).

## Step 4: Rollback & Uninstall

- **Revert only Secure DNS:** `ucode /usr/share/breakfree/dns.uc rollback`
- **Revert last broken breakfree config:** `ucode /usr/share/breakfree/rollback.uc restore`
- **Switch back to an old proxy/DPI app cleanly** (disarms guard, disables all 3 breakfree services, restores DNS if managed):

```sh
[ ! -f /etc/breakfree/dns-pre-setup.json ] || ucode /usr/share/breakfree/dns.uc rollback
uci set breakfree.main.enabled='0'; uci set breakfree.killswitch.enabled='0'; uci set breakfree.zapret.enabled='0'
for a in $(uci show breakfree 2>/dev/null | sed -n 's/^breakfree\.\([^.=]*\)=acl$/\1/p'); do
  uci set "breakfree.$a.enabled=0"
done
uci commit breakfree && chmod 600 /etc/config/breakfree
/etc/init.d/breakfree reload
for s in breakfree breakfree-guard breakfree-zapret; do /etc/init.d/$s disable 2>/dev/null || true; done
```

- **Full uninstall (restores pre-breakfree DNS first):**

```sh
curl -fsSL https://mdlsoul.github.io/breakfree/install.sh | sh -s -- --uninstall
```

*(Append `--purge` only if the user wants `/etc/config/breakfree` and `/etc/breakfree/` deleted.)*

- **Full router restore to pre-breakfree backup:** first run `--uninstall --purge` (so `breakfree` packages do not stay installed and enabled), copy the off-router backup back to `/tmp/pre-breakfree-backup.tar.gz`, then run:

```sh
sysupgrade -r /tmp/pre-breakfree-backup.tar.gz && reboot
```
