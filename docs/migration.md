# Moving from another app

| You had | In breakfree |
|---|---|
| Server links | Paste them in **Nodes > Import a link or config** |
| A subscription | Add it in **Nodes > Subscriptions** |
| Rules and exceptions | Recreate them when migrating by hand; an [AI agent](agent-setup.md) can carry them over from your old config with your approval |

Make the switch at home. Remote access may drop when you stop the old app. Close apps that must never connect directly before you begin.

If you use Claude Code, Codex, or another AI agent over SSH, see [Install with an AI agent](agent-setup.md) for automated preflight checks, rollback-safe cutover, and leftover cleanup.

## What to keep

Save an OpenWrt backup on your computer. Keep subscription URLs, server links, site lists, device exceptions, and DNS settings private.

A Clash/Mihomo subscription can supply proxy servers, called nodes in breakfree. Take screenshots of the order of your old rules so you can recreate them.

## What to turn off and clean up

| Current app | Before enabling breakfree |
|---|---|
| **Podkop** | Stop it and disable autostart. If it stopped cleanly, `dnsmasq` is restored automatically; if it crashed, remove `127.0.0.42` from `dhcp.@dnsmasq[0].server` and reset `noresolv` to `0`. |
| **Forkop** | Stop and disable both `forkop` and `forkop-state`. Its `sing-box-forkop` package conflicts with `sing-box` from the breakfree feed: remove `forkop` and `sing-box-forkop` before installing `--core sing-box` (or start with `--core xray`). |
| **Passwall2** (and Passwall) | Stop and disable both `passwall2` and `passwall2_server`, then remove `luci-app-passwall2`. Afterwards delete leftover `firewall.passwall2` in `/etc/config/firewall` and `table inet passwall2` in nftables, because stopping or removing the package leaves them behind. |
| **OpenClash** | Stop it and disable autostart, then remove leftover `firewall.openclash` from `/etc/config/firewall` and reload the firewall. If it did not stop cleanly, remove `127.0.0.1#7874` from `dhcp.@dnsmasq[0].server`. |
| **Nikki** (and Momo) | Stop it and disable autostart before starting breakfree (both use ports `1053` and `1080` by default). Remove `firewall.nikki` and `/etc/hotplug.d/net/99-nikki` when uninstalling. |
| **HomeProxy** (ImmortalWrt) | Stop it and disable autostart **before** starting breakfree (both use routing table `100`), and remove any leftover `homeproxy` files in `/tmp/dnsmasq.d/`. |
| **PBR** (and ruantiblock) | Stop, disable, and remove the package, then run `/etc/init.d/firewall restart` so `pbr_*` chains are cleared from `inet fw4`. |
| **Standalone zapret / Zapret2** | Stop and disable the service and delete `/etc/hotplug.d/iface/90-zapret` or `90-zapret2` before enabling Zapret2 in breakfree. Running standalone `zapret2` alongside breakfree causes a queue `300` collision. |
| **youtubeUnblock** | Stop, disable, and remove the package, then run `/etc/init.d/firewall restart` to clear the leftover `youtubeUnblock` chain in `inet fw4`. |

To keep standalone zapret, omit `--with-nfqws2` from the installation command and leave **Settings > Zapret2 > Enable Zapret2** unchecked.

## Existing DNS services (AdGuard Home, SmartDNS, dnsproxy, https-dns-proxy, Unbound)

`breakfree --setup-dns` detects third-party DNS services and leaves them untouched. Decide how you want to handle DNS:

- **Switch to breakfree secure DNS** (required for per-site **Block without proxy**): stop and disable the old DNS service, restore `dnsmasq` to port `53` without foreign `server` forwarders, and run **Settings > DNS > Set up Encrypted DNS** (`ucode /usr/share/breakfree/dns.uc setup --install`).
  - **`https-dns-proxy`:** removing the package still leaves `127.0.0.1#5053` and `127.0.0.1#5054` in `dhcp.@dnsmasq[0].server` — remove them manually and restart `dnsmasq`.
  - **AdGuard Home / Unbound:** restore `dhcp.@dnsmasq[0].port='53'` before running secure DNS setup.
  - **SmartDNS / AdGuard `dnsproxy` (DoQ):** note that `dnscrypt-proxy2` uses DoH and DNSCrypt, not DoQ. With `dnsproxy`, manually delete `127.0.0.1#5353` and `noresolv='1'` from `dhcp.@dnsmasq[0]` after stopping it.
  - **Existing `dnscrypt-proxy2`:** breakfree attaches to your existing port and resolvers automatically unless `dnscrypt-proxy.toml` already defines a custom `blocked_names_file`.
- **Keep your existing DNS / DoQ service:** omit `--setup-dns`. Single-site **Block without proxy** is limited without `dnscrypt-proxy2`; use **All traffic** protection scope if you need leak protection.

## Moving step by step

- Turn off `flow_offloading` in OpenWrt Firewall settings if enabled, as offloaded flows bypass transparent proxy and Zapret2 rules.
- Open an ordinary site first after stopping the old app. If it fails, check whether `dnsmasq` still forwards to a stopped service.
- [Install breakfree](getting-started.md). Test one node and recreate one rule. Check a site inside the rule and another outside it.
- Restore the remaining rules in small groups. [Verify protection](protection.md) before reopening sensitive apps.

To switch back, [uninstall breakfree](update.md#uninstalling), check DNS, and then restore the old app and its automatic startup.
