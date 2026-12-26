# Zapret2

![Zapret2 processes direct connections, connections through the proxy go past it](images/en/zapret.svg)

Zapret2 changes the first packets of direct connections as the chosen preset says. Your address stays the same. It does not touch connections through the proxy.

## Turning it on

Open **Settings > Zapret2**.

![Turning Zapret2 on and choosing a preset](images/en/ui-zapret.png)

1. Check **Enable Zapret2**.
2. Choose a preset from the table.
3. Click **Save & Apply**.

If Zapret2 is not installed, open **Settings > Updates**, click **Check for updates**, then **Install** beside **Zapret2 (nfqws2)**.

| Preset | Which connections it processes |
|---|---|
| HTTPS only (TCP) | HTTPS over TCP. The basic preset |
| HTTPS + QUIC (TCP and HTTP/3) | Also QUIC, used by sites with HTTP/3 |
| HTTPS + QUIC + WebRTC | Also WebRTC, used by voice and video calls |
| Custom arguments | [Your own options](zapret-strategy.md) |

## Which traffic is processed

Direct connections on the ports in the preset. Proxy servers are excluded automatically. If a site breaks, add it to **Excluded domains** on the same page. For UDP connections, use **Excluded IPs or networks**.

If everything goes through the proxy by default, create a [rule](rules.md) for the site with the action **Direct through Zapret2**.

The **Overview > Manage ▾ > Stop proxy** command also stops Zapret2.

![Stop proxy in the Manage menu](images/en/ui-stop.png)
