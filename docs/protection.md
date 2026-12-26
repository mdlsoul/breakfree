# Leak protection

If the router’s proxy stops, a site may see your usual address instead of the server address. This is an IP leak.

![With Selected services, Block without proxy keeps the site closed if the proxy stops](images/en/stop.svg)

> **When to use it.** Check **Block without proxy** wherever a site must not see your usual address, even if the proxy stops. For example, for work and AI services.

> [!IMPORTANT]
> **Secure DNS is required.** Without it the box may not work. Do both: [turn it on on the router](dns.md#setup-on-the-router) and [turn off separate DNS in the browser](dns.md#setup-on-devices-and-in-browsers).

## Protecting single sites

In **Settings > Protection**, make sure **Enable IP leak protection** is checked. If **Protection scope** is set to **Selected services**, mark the sites in their rules.

![Block without proxy checked in the site’s rule](images/en/ui-block.png)

1. [Set up secure DNS](dns.md). Devices and browsers must ask the router for site addresses.
2. In **Routing**, click **Edit** next to the site's rule. Choose **Route via proxy** and check **Block without proxy**. New rules leave it unchecked.
3. Click **Save**, then **Apply**.

Under **Overview > Where will this connection go?** enter the domain and click **Check**. Look for **Protected**.

![Green dot and Protected in the result](images/en/ui-protected.png)

This status is about the router. A browser with its own DNS, or a device set to go direct under **Routing > Devices**, gets around the protection.

## Protecting all traffic

![IP leak protection enabled with Protection scope set to All traffic](images/en/ui-protection.png)

Open **Settings > Protection**.

1. Make sure **Enable IP leak protection** is checked.
2. Under **Protection scope**, choose **All traffic**.
3. Click **Save & Apply**.

| Mode | What closes while the proxy is off |
|---|---|
| Selected services | Only sites with **Block without proxy** |
| All traffic | The internet for everyone, including devices set to go direct |

The second mode is stronger: a device that remembers the address of a site cannot get around it. You can usually still open LuCI at home and fix things. When the proxy works again, your normal [rules](rules.md) are back.
