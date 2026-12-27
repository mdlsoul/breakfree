# Changelog

Notable changes to `breakfree`. Each `## vX.Y.Z` section is published directly as the GitHub Release notes when tagging `vX.Y.Z`.

## v1.1.2

Persistent captured traffic totals, optional subscription availability filtering, improved balancer member display, and dependency updates.

- Kept captured traffic totals across rule, firewall, and config reloads via dedicated nftables named counters (`inet breakfree_stats`), resetting totals when the proxy core restarts (or all firewall rules are cleared) so traffic totals match core uptime
- Added optional per-subscription node availability filtering (`URLTest`, `TCP`, or `ICMP`) during preview, creation, and scheduled or manual updates to hide unreachable nodes automatically while keeping local DNS errors inconclusive, honoring kill-switch DNS exemptions, and protecting active dynamic balancers from becoming empty
- Displayed balancer members as a compact vertical list with expand/collapse on **Nodes > Balancers** matching **Overview**, and highlighted the active node after running **Test** on both views
- Updated Go dependencies (`golang.org/x/crypto`, `golang.org/x/net`, `golang.org/x/sys`) in `breakfree-awg` to patched versions

[Update guide](https://mdlsoul.github.io/breakfree/docs/update.html) | [Обновление](https://mdlsoul.github.io/breakfree/ru/docs/update.html)

## v1.1.1

Compact LuCI counters, readable mobile route diagrams, and improved AI agent setup and migration experience.

- Formatted large traffic totals (`TB`/`PB`), transfer rates (`GB/s`/`TB/s`), connection/packet counters (`K`/`M`/`B`/`T`), and uptime compactly across Overview and Diagnostics, with exact counts on hover and updated Russian translations
- Redesigned all 14 route and architecture diagrams (EN and RU) with a vertical mobile layout so labels and topology stay readable without cropping on narrow screens
- Improved the AI agent setup and migration skill (`SKILL.md` and `migration.md`): plain-language planning with smart defaults, persistent off-router backups with explicit cleanup confirmation, legacy Passwall2 `Naiveproxy` and SourceForge feed handling, updated Forkop 2.0 mapping, and Zapret RU CIDR / exclude-list guidance

[Update guide](https://mdlsoul.github.io/breakfree/docs/update.html) | [Обновление](https://mdlsoul.github.io/breakfree/ru/docs/update.html)

## v1.1.0

AI agent setup and migration skill, client-side AmneziaWG masks on any WireGuard node, and package update fixes.

- Added the AI agent setup and migration skill (`SKILL.md` with UCI, migration, and verification guides) and published it on the website
- Enabled client-side AmneziaWG packet mask presets (`auto`, `quic`, `simple`, `strong`, `none`, `custom`) on ordinary WireGuard nodes and sped up Cloudflare WARP port sweeps
- Restarted `dnscrypt-proxy` cleanly after `dnscrypt-proxy2` updates and always refreshed LuCI caches and `rpcd` on `breakfree` self-updates
- Displayed compact installed package sizes next to versions in Settings > Updates
- Added one-click `ucode-mod-socket` installation in Diagnostics for remote syslog forwarding
- Fixed `/etc/init.d/breakfree status` JSON output, scoped `nfqws2` checks to `breakfree`'s own instance, and added AdGuard `dnsproxy` to foreign DNS conflict detection

[Install with an AI agent](https://mdlsoul.github.io/breakfree/docs/agent-setup.html) | [Установка с AI-агентом](https://mdlsoul.github.io/breakfree/ru/docs/agent-setup.html) · [Update guide](https://mdlsoul.github.io/breakfree/docs/update.html) | [Обновление](https://mdlsoul.github.io/breakfree/ru/docs/update.html)

## v1.0.1

Bug fixes and LuCI performance improvements for OpenWrt 23.05, 24.10 and 25.12+.

- Fixed fw4 dropping `nfqws2` (Zapret2) packets and added support for managed IP lists in Zapret2 arguments
- Much faster LuCI page loads and more responsive status polling, node tests, and cancellation
- Counted all proxied traffic on the Overview page and added active devices and memory usage stats
- Showed matching rule names per destination and the default certificate pin in LuCI
- Added larger Xray UDP receive buffers and fixed automatic syslog forwarding once `ucode-mod-socket` is installed
- Accepted bare `apk` architecture names on ARM64 and RISC-V and stopped manual setup on unsupported CPUs
- Hardened strict-gate, LAN interface retention, and reload paths

[Update guide](https://mdlsoul.github.io/breakfree/docs/update.html) | [Обновление](https://mdlsoul.github.io/breakfree/ru/docs/update.html)

## v1.0.0

The first release of breakfree: traffic routing for OpenWrt 23.05, 24.10 and 25.12+ with a LuCI interface.

- Rules for sites, lists of sites and devices: a proxy or a direct connection
- xray and sing-box, AmneziaWG and Cloudflare WARP
- Balancers with a spare server
- Leak protection and secure DNS on the router
- Zapret2 for direct connections
- Remote access to your home network with a QR code
- English and Russian interface

Packages are available for arm64, armv7, x86_64, mipsle and riscv64.

[Install and set up](https://mdlsoul.github.io/breakfree/docs/getting-started.html) | [Установка и настройка](https://mdlsoul.github.io/breakfree/ru/docs/getting-started.html)
