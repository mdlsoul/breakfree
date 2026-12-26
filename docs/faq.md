# Questions and troubleshooting

## Why won't a site open?

Under **Overview > Where will this connection go?**, enter the domain and click **Check**. If the wrong rule wins, move your rule higher in **Routing** and apply. If the rule is correct, [test the proxy server](nodes.md) and check [browser DNS](dns.md).

![Diagnostics and health checks](images/en/ui-diagnostics.png)

1. Under **Diagnostics**, click **Run checks**. For a failed check read the **Detail** column.

## Why won't WARP connect?

- Just disconnected? Wait about 30 seconds. WARP may ignore the same key for that long.
- No config? [Import a file](amneziawg.md) made on another device. Use it only on the router.
- No answer on any port? Choose other **Packet options** under **Nodes > Add WARP**. If WARP is already listed, click the pencil beside it. If UDP is not available in your network, WARP and AmneziaWG won’t work.

## Nothing works. How do I get my internet back?

Try **Overview > Manage ▾ > Start proxy** first. For direct access, close sensitive apps. Sites will see your usual address.

Disable device blocks in **Routing > Devices** and apply. Under **Settings**, uncheck these options.

- **Protection > Enable IP leak protection**
- **Proxy > Enable proxy**
- **Zapret2 > Enable Zapret2**

Click **Save & Apply**.

If needed, use **Settings > DNS > Restore previous DNS**. Reconnect to Wi-Fi.

## Can I undo my last edit?

Click **Discard** in the **Unsaved changes** bar. After applying, try **Overview > Manage ▾ > Roll back last change** if available. The rollback copy disappears on reboot.

## Why does breakfree take about 30 MB?

With 4 KiB page compression like UBIFS, we measured about 15 MB for xray and 8 MB for site and address lists. DNS, Zapret2 and breakfree account for the rest.

Without compression allow about 85 MB. Sing-box needs more.

## How much memory do I need?

Check storage with `df -h / /tmp` and memory with `free` over SSH. You need at least 192 MB of RAM, a model with 128 MB is not enough. The installer checks the free space itself:

| Engine | Free in `/` | Free in `/tmp` |
|---|---|---|
| xray | 31 MB | 24 MB |
| sing-box | 47 MB | 31 MB |
| Both | 61 MB | 45 MB |

## Why does my syslog server receive nothing?

Forwarding needs the `ucode-mod-socket` package (OpenWrt 24.10 and newer; OpenWrt 23.05 has no such package). Under **Diagnostics > Logging settings**, enable **Forward logs to remote syslog** and click **Install ucode-mod-socket** (or install it over SSH with `apk add ucode-mod-socket`, or `opkg install ucode-mod-socket` on 24.10). Then save settings and click **Send test syslog**.

## Can I run Passwall2 alongside breakfree?

Avoid running both. [Back up your settings](migration.md), stop Passwall2 and remove `luci-app-passwall2` before installing. The installer checks for the package even when the service is stopped.

## How can I report a problem safely?

[Report a bug](https://github.com/mdlsoul/breakfree/issues) with router model, OpenWrt and breakfree versions, steps and results. [Report suspected leaks privately](https://github.com/mdlsoul/breakfree/security/advisories/new).

Remove addresses, device names, subscriptions, QR codes, links, passwords and keys from logs and screenshots. Never upload a whole archive or configuration. Replace exposed credentials.
