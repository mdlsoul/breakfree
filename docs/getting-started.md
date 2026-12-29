# Install and set up

If you use another proxy on this router, [switch safely](migration.md) first. Keep server links and config files private.

## Install with one command

Use OpenWrt 23.05, 24.10 or 25.12+ with LuCI, the router's web interface. Back up your settings and [check free space](faq.md#how-much-memory-do-i-need).

Run this over SSH as root on the router. It installs the xray engine. For NaiveProxy, TUIC and AnyTLS servers, replace `--core xray` with `--core sing-box` or `--core both`.

```sh
wget -qO- https://mdlsoul.github.io/breakfree/install.sh | sh -s -- --core xray --setup-dns --with-nfqws2
```

Refresh LuCI and open **Services > breakfree > Nodes**. A node is your proxy server. Add it by a link, from an [AmneziaWG file](amneziawg.md) or create [WARP](recipe-warp.md). [How they differ](choose.md)

## Adding a server by link

Open **Nodes > Import a link or config**.

![Link field and preview button](images/en/ui-import.png)

1. Paste one link per line, such as a `vless://` link.
2. Click **Preview**.

Confirm the import, then click **Apply**.

## Adding a subscription

Open **Nodes > Subscriptions > Add subscription**.

![Subscription name and URL](images/en/ui-subscription.png)

1. Name the subscription.
2. Paste your provider's HTTPS link.
3. Click **Save**. Other pending changes are applied together with the subscription.

Click **Update** beside the subscription, then **⋯ > View nodes**.

## Testing the server

![Nodes with response times](images/en/ui-nodes.png)

1. With **Check: URLTest** selected, click **Test all**.

Pick a node showing milliseconds or **OK**.

## A rule for a site

Sites open directly until you add a rule. Open **Routing > Add rule**.

![Site rule with a proxy server](images/en/ui-rule.png)

1. Name the rule.
2. For ChatGPT, choose **Popular presets ▾ > OpenAI**.
3. For another site, enter its domain instead, e.g. `example.org`, and click **Add**.
4. Choose **Route via proxy**.
5. Select your tested node under **Destination**. **Profile default** works once you [star a server](nodes.md#default-server) in **Nodes**.
6. **Block without proxy** starts unchecked. If the site must stay closed during outages, check it. [Verify secure DNS on the router and devices](dns.md) before visiting.
7. Click **Save**.

Ready presets need geodata, which the installer downloads. If a rule shows a warning, click **Settings > Geodata > Update now**.

## Applying changes

![Pending rule and Apply button](images/en/ui-apply.png)

1. Click **Apply**. Until then the rule is a draft.

## Checking the result

Open **Overview > Where will this connection go?**

![Route check showing the matching rule](images/en/ui-check.png)

1. Enter the domain.
2. Click **Check**.
3. Look for your rule and node.

Reopen the site on home Wi-Fi. [More options](choose.md#more-options)

## What the Overview page shows

![Connection status and destinations in use](images/en/ui-status.png)

- **Captured traffic** and **Current rate** count everything that passes through the proxy core, including sites it opens directly. ↓ is to your devices, ↑ is from them.
- **Active devices** sent traffic through the core in the last 5 minutes. Devices behind another router count as one. Click **View** beside **Active devices** to see their names, addresses and device rules.
- **Memory** is used by breakfree itself. Below it is the memory the router still has available.
- **Destinations in use** lists the rules of each server in the order they are checked.

Captured traffic starts from zero when the proxy core restarts or all firewall rules are cleared. Zapret2 packets are under **Diagnostics > Firewall counters**.
