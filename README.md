<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme-hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/readme-hero-light.svg">
  <img alt="breakfree for OpenWrt" src="docs/images/readme-hero-light.svg">
</picture>

[![Release](https://img.shields.io/github/v/release/mdlsoul/breakfree?color=238636)](https://github.com/mdlsoul/breakfree/releases/latest)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-23.05%20%7C%2024.10%20%7C%2025.12%2B-0969da)](https://openwrt.org/)
[![Stack](https://img.shields.io/badge/stack-ucode%20%2B%20fw4%20%28zero%20Lua%29-6e40c9)](docs/ARCHITECTURE.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-57606a)](LICENSE)

English | [Русский](README.ru.md) | [Documentation](https://mdlsoul.github.io/breakfree/) | [Architecture](docs/ARCHITECTURE.md)

Traffic routing on an OpenWrt router. Every site, list, or device on your network can take its own path: through a proxy, direct, or through built-in Zapret2.

Supports **xray**, **sing-box**, **AmneziaWG**, **Cloudflare WARP**, and **Zapret2**. Runs on `ucode` and `fw4`/nftables with zero Lua and no VPN apps on client devices.

## Install

- **OpenWrt:** 23.05, 24.10, or 25.12+ (`opkg` / `apk`) with LuCI
- **Resources:** 192 MB+ RAM, from 31 MB free for `xray` (47 MB `sing-box`, 61 MB both)
- **Architectures:** `aarch64`, `x86_64`, `armv7`, `mipsel_24kc`, `riscv64`

Run over SSH as `root`:

```sh
wget -qO- https://mdlsoul.github.io/breakfree/install.sh | sh -s -- --core xray --setup-dns --with-nfqws2
```

Then open **Services > breakfree** in LuCI. Traffic stays direct until you add a proxy rule.

Common installer flags ([full list](docs/advanced-install.md)):

| Flag | Effect |
| --- | --- |
| `--core xray \| sing-box \| both` | Proxy core to install |
| `--setup-dns` | Set up `dnscrypt-proxy2` with `dnsmasq` on standard OpenWrt DNS setups |
| `--with-nfqws2` | Install and enable Zapret2 |
| `--with-awg` | Install `breakfree-awg` for AmneziaWG and WARP |
| `--preset ru` | Add RU routing rules, Zapret2 exclusions, and QUIC/WebRTC preset |
| `--lang ru` | Install Russian LuCI translation |

### Install with an AI agent

Paste this prompt into Claude Code, Codex, OpenCode, Antigravity, or Cursor (replace `root@192.168.1.1` with your router's SSH target):

```text
Fetch https://mdlsoul.github.io/breakfree/skills/breakfree/SKILL.md via curl and follow it to install or migrate breakfree on ssh root@192.168.1.1.
```

See [Install with an AI agent](docs/agent-setup.md) for details (or install the reusable skill via `npx skills add mdlsoul/breakfree`).

## Features

- **Per-site and per-device rules:** route by domain, `geosite:` / `geoip:`, remote lists, ports, or LAN device (MAC/IP). Device rules take priority.
- **Leak protection:** if the proxy stops, protected sites fail closed via secure DNS and nftables instead of opening with your real IP. Strict mode blocks all forwarded LAN traffic until the proxy is back.
- **Built-in Zapret2:** processes direct HTTPS, QUIC, and WebRTC connections and automatically excludes proxy server IPs.
- **Engines and protocols:** `xray-core` (VLESS, XHTTP, Hysteria2, Trojan, VMess, Shadowsocks, WireGuard), `sing-box` (adds NaiveProxy, TUIC, AnyTLS), plus AmneziaWG and Cloudflare WARP.
- **Subscriptions and balancers:** scheduled updates with filters; failover, lowest-latency, and round-robin groups.
- **Inbound servers and QR codes:** host Shadowsocks, Hysteria2, VLESS, Trojan, SOCKS5, or HTTP on the router. Proxy protocols other than SOCKS5 and HTTP can be shared via links or QR codes.
- **Checked before apply:** every change is validated in temp files (`xray`, `sing-box`, `nft`, `fw4`, `dnscrypt-proxy`) before touching live rules.

## Documentation

Full guides with screenshots: [mdlsoul.github.io/breakfree](https://mdlsoul.github.io/breakfree/).

- [Getting started](docs/getting-started.md): install, import nodes, add your first rule
- [Install with an AI agent](docs/agent-setup.md): setup & migration skill (`skills/breakfree/SKILL.md`) for SSH coding agents
- [Rules and lists](docs/rules.md): domains, `geosite:` / `geoip:`, remote lists, device rules
- [Leak protection](docs/protection.md): per-service and strict kill-switch, router DNS setup
- [Zapret2](docs/zapret.md): presets, exclusions, and custom `nfqws2` arguments
- [Inbound servers and QR](docs/servers-and-qr.md): connect to the router from phones and laptops
- [Architecture](docs/ARCHITECTURE.md): traffic flow, nftables marks, staged apply pipeline, file layout
- [FAQ and troubleshooting](docs/faq.md) · [Updates and uninstall](docs/update.md) · [Security policy](SECURITY.md)

## License

Released under the [MIT License](LICENSE). Third-party components (`xray-core`, `sing-box`, Zapret2) keep their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
