# Choosing a path

![ChatGPT uses the proxy, Zapret2 processes direct connections, other sites go direct](images/en/routes.svg)

| Path | Which address the site sees | What you need |
|---|---|---|
| Direct | Your usual one | Nothing. You can turn on [Zapret2](zapret.md) |
| [WARP](recipe-warp.md) | A Cloudflare address from your country | **Nodes > Add WARP** |
| [Proxy server](recipe-single-sites.md) | The address of the server | A subscription, a link or a [config file](amneziawg.md) |

## More options

- [All traffic through the proxy, with exceptions](recipe-all-traffic.md)
- [Separate routes for a TV, a laptop and other devices](recipe-devices.md)
- [Games and calls without extra delay](recipe-games.md)
- [A spare server](recipe-spare-server.md)
- [Access to your home while away](servers-and-qr.md)
- [Protecting a site when the proxy stops](protection.md#protecting-single-sites)
