# breakfree Development Guide

> Installing or migrating `breakfree` on an OpenWrt router over SSH? Read [skills/breakfree/SKILL.md](skills/breakfree/SKILL.md) instead. This file is for developing the `breakfree` repository.

`breakfree` is an open-source OpenWrt 23.05 / 24.10 / 25.12+ transparent proxy, Zapret2 packet processing, secure DNS, and fail-closed kill-switch suite (`breakfree` + `luci-app-breakfree` + `breakfree-awg`).

## Architecture Overview

- **Zero Lua, native OpenWrt stack**: `ucode` (`ucode-mod-fs`, `ucode-mod-uci`, `ucode-mod-ubus`), POSIX `sh`, `procd`, `fw4`/nftables, native LuCI JS + `rpcd`.
- **Single source of truth**: `/etc/config/breakfree` (`chmod 600`) defines globals, kill-switch policy, zapret2 policy, profiles, nodes, subscriptions, balancers, rules, rule lists, device ACLs, and inbound servers.
- **Zero-leak transitions**:
  1. Stage all generated configs (`blocked-names.txt`, `allowed-names.txt`, core JSON, nftables, zapret excludes) in temp files.
  2. Validate everything BEFORE mutating live state (`xray run -test` / `sing-box check`, `nft -c -f`, `fw4 -q check`, `dnscrypt-proxy -check`).
  3. Apply guard first (replace `inet breakfree_guard`, SIGHUP `dnscrypt-proxy2`, probe until active, flush `dnsmasq`). A rejected config changes nothing, also after a reboot. Load or remove `inet breakfree` only through `tproxy.sh`.
  4. Restart proxy core ONLY when the core JSON sha256 or launch signature actually changed; `inet breakfree` drops captured traffic whenever no core listens.
- **Non-overlapping nftables marks**:
  - `0x00000001`: TProxy policy routing mark (`ip rule fwmark 0x1 lookup 100`, `ip -6 rule fwmark 0x1 lookup 100`).
  - `0x000000fe` (254): Direct outbound mark (`direct` freedom/outbound mark, bypasses proxy loops while remaining eligible for `zapret2`).
  - `0x000000ff` (255): Proxy core and `breakfree-awg` outbound bypass mark (`so_mark = 255`).
  - Connection mark bit `0x02000000`: UDP captured by TProxy; ICMP errors of such connections are dropped.
  - `0x40000000` / `0x20000000`: Reserved exclusively for `zapret2`: sent by `nfqws2` / queued after source NAT. Packets with both skip conntrack, otherwise fw4 drops them as invalid.
- **Public product rule**: Never commit personal domains, IPs, ISP assumptions, or credentials. All secrets must stay redacted in logs, rpcd responses, and diagnostic bundles.

## Directory Map

- `breakfree/`: Core OpenWrt package (`Makefile`, `/etc/config/breakfree`, `/etc/init.d/breakfree`, `/etc/init.d/breakfree-guard`, `/etc/init.d/breakfree-zapret`, `/etc/hotplug.d/iface/90-breakfree-wan`, `/etc/hotplug.d/dhcp/90-breakfree-acl`, `/usr/share/breakfree/*.uc`, `/usr/share/breakfree/dnscrypt.sh`, `/usr/share/breakfree/tproxy.sh`, `/usr/share/breakfree/zapret.sh`, `/usr/share/breakfree/logwrap.sh`, `/lib/upgrade/keep.d/breakfree`).
  Load modules only through `load.uc` (one copy per process). Waits in `ucode` use `sleep(ms)`: BusyBox `sleep` has no fractions.
- `awg/`: Go program `breakfree-awg` (own feed package): one AmneziaWG tunnel per process, offered to the core as SOCKS5 on 127.0.0.1. No network interface, no routes. `testpeer/` is the server for tests. `awg.uc` in the core package writes its configs.
- `luci-app-breakfree/`: LuCI web UI package (`Makefile`, JS views under `htdocs/luci-static/resources/view/breakfree/`, shared helpers + CSS under `htdocs/luci-static/resources/breakfree/`, `rpcd` ucode backend `root/usr/share/rpcd/ucode/luci.breakfree`, Russian translation `po/ru/breakfree.po`, ACL and menu JSON).
- `scripts/`: Packaging (`build.sh`, `build-ipk.sh`, `sdk-build.sh`), signed APK/opkg feed & site assembly (`build-feed.sh`, `dep-notices.py`), router installer/updater (`install.sh`).
- `skills/`: External AI-agent router setup and migration skill (`skills/breakfree/SKILL.md` and `skills/breakfree/references/`), published at the same path on GitHub Pages.
- `tests/`: Host-side unit tests (`tests/unit/run.sh`) and QEMU OpenWrt integration suite (`tests/integration/`).
- `site/`: Website generator, landing page, and styles (`site/build.py` renders `docs/`, `skills/breakfree/`, and `llms.txt` for GitHub Pages; needs `markdown-it-py`). `site/diagrams.py` draws the route diagrams, `site/screenshots.sh` retakes the numbered UI pictures in `docs/images/`.
- `docs/`: User guides (EN + RU), `ARCHITECTURE.md`, and pictures. Short texts, the picture explains first; no "encrypted DNS" in Russian texts, the feature is «безопасный DNS».

## Build & Test Commands

```sh
# Build noarch .apk and .ipk packages via OpenWrt 25.12 SDK
sh scripts/build.sh

# Build the website; fails on broken links, anchors and images
python3 site/build.py --out /tmp/bf-site
# Find cut off content on a desktop and a phone; with a second argument it also saves pictures of all pages
node site/check-layout.mjs /tmp/bf-site

# Run host-side unit tests (JS entry/validator, syntax, ucode, skills, and site checks)
sh tests/unit/run.sh

# Run full QEMU OpenWrt integration suite (downloads official OpenWrt image automatically)
sh tests/integration/run.sh --standalone --instance 8

# Count real packets that bypass the proxy while settings change (kill-switch, routing or lifecycle changes)
sh tests/integration/leak.sh --instance 20 --core xray --mode per_service

# Real nfqws2 packets through fw4 (IPv4, IPv6, LAN and router), IP lists in its arguments, UDP bursts
sh tests/integration/packets.sh --instance 80

# AmneziaWG nodes, WARP setup with a fake registration, and what happens when a tunnel dies
sh tests/integration/awg.sh --instance 60 --core xray --mode per_service

# DNS setup, rollback, lists, subscriptions, updates, bridge, uninstall and restore
sh tests/integration/lifecycle.sh --instance 40 --core xray
```
