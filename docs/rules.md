# Rules and lists

A rule tells the router how to reach a site.

## New rule

Open **Routing > Add rule**.

![The new rule window: name, sites, action, proxy server and protection](images/en/ui-rule.png)

1. Name the rule.
2. Choose a ready set of sites under **Popular presets ▾**.
3. Or enter your own domain and click **Add**.
4. Choose an [action](#actions).
5. For **Route via proxy**, choose the proxy server.
6. Check **[Block without proxy](#block-without-proxy)** if the site must not see your usual address.
7. Click **Save**, then **Apply**.

## Actions

| Action | What happens |
|---|---|
| Route via proxy | The site opens through the proxy server chosen as **Destination** |
| Direct to internet | The site sees your usual address. Zapret2 works if it is on. |
| Direct through Zapret2 | The same, but the list shows that [Zapret2](zapret.md) processes the connection |
| Block | The site does not open |

Sites without a rule follow the line **All other traffic**, usually **Direct to internet**. [You can send everything through the proxy](recipe-all-traffic.md) instead.

## Block without proxy

If the proxy stops, a site with this box checked does not open. Without it, the site may open directly and see your usual address. It starts unchecked in new rules.

Use it only with **Route via proxy**: with a direct action the site does not open at all.

> [!IMPORTANT]
> **Secure DNS is required.** Without it the box may not work. Do both: [turn it on on the router](dns.md#setup-on-the-router) and [turn off separate DNS in the browser](dns.md#setup-on-devices-and-in-browsers).

[How to check the protection](protection.md#protecting-single-sites)

## What to put in a rule

| Add | Covers |
|---|---|
| Domain and subdomains: `example.org` | Also includes `login.example.org` |
| Exact hostname: `login.example.org` | Only that name |
| Geosite list: `openai` | Known domains of one service at once |
| Remote list | Sites from a file on the internet, [see below](#remote-lists) |

Check a name under **Diagnostics > Geodata lookup**. If the lists are not loaded yet, click **Settings > Geodata > Update now**.

In a site rule, leave **Advanced options > Destination ports** empty.

## Order of rules

![A laptop and TV have device rules, a phone follows site rules](images/en/devices.svg)

A profile groups routing settings. Device rules take priority over site rules in all profiles. If the device changed its Wi-Fi address, check **Routing > Devices**.

Site rules run from top to bottom. Drag exceptions above general rules. To limit a rule to one profile, click **Edit** beside the rule and open **Advanced options > Profile scope**.

## Remote lists

It is a file on the internet with addresses of sites. breakfree downloads it on a schedule. Open **Routing > Lists > Add list**.

![Name, link and update interval of a list](images/en/ui-list.png)

1. Name the list.
2. Paste an `https://` link from a source you trust.
3. Choose what is inside: domains or addresses.
4. Click **Save & Fetch**. Other pending changes are applied together with the list.

Then open a rule, select the list under **Remote lists**, save and apply.
