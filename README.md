# breakfree for OpenWrt

English | [Русский](README.ru.md)

Traffic routing on your router. Every site and device can have its own path: a proxy or a direct connection. It covers every device at home at once.

**[Documentation](https://mdlsoul.github.io/breakfree/)**

![ChatGPT goes through the proxy server, Zapret2 processes direct connections, other sites directly](docs/images/en/routes.svg)

## Install

Connect to the router over SSH and run:

```sh
wget -qO- https://mdlsoul.github.io/breakfree/install.sh | sh -s -- --core xray --setup-dns --with-nfqws2
```

Then open **Services > breakfree** in LuCI. [Install and set up, step by step with pictures](docs/getting-started.md)

Official addresses: this repository and the website [mdlsoul.github.io/breakfree](https://mdlsoul.github.io/breakfree/). There are no other pages or channels.

- OpenWrt 23.05, 24.10 or 25.12+, at least 192 MB of RAM, about 30 MB of storage ([why so much](docs/faq.md#why-does-breakfree-take-about-30-mb)).
- breakfree supports [AmneziaWG](docs/amneziawg.md), [Cloudflare WARP](docs/recipe-warp.md), WireGuard, VLESS, Hysteria2, Trojan, VMess, Shadowsocks, TUIC, NaiveProxy and AnyTLS.

## What it does

- [Rules](docs/rules.md): choose a path for a site, a list of sites or a device.
- [Balancers](docs/recipe-spare-server.md): if the main server fails, a spare one takes over.
- [Leak protection](docs/protection.md): if the proxy stops, the chosen sites do not open, so they never see your usual address. Requires the router's secure DNS.
- [Zapret2](docs/zapret.md): processes the packets of direct connections.
- [Remote access](docs/servers-and-qr.md): connect to your home network from a phone with a QR code.

## Guides

- [Choosing a path](docs/choose.md): single sites, all traffic, devices, games, a spare server
- [How it works](docs/how-it-works.md)
- [Questions and problems](docs/faq.md)
- [Moving from Passwall2 and other programs](docs/migration.md)
- [Advanced install](docs/advanced-install.md): all options, manual feed setup, firmware upgrades, building
- [Architecture](docs/ARCHITECTURE.md) for developers

## Responsibility

breakfree sets up traffic routing on OpenWrt routers. It comes as is, without warranty. Follow the laws of your country.

## Licence

MIT, see [LICENSE](LICENSE). Licences of xray-core, sing-box and Zapret2: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
