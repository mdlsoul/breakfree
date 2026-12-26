# Secure DNS

## Setup on the router

![Secure DNS status after setup](images/en/ui-dns.png)

Open **Settings > DNS** and find **Router DNS (dnscrypt-proxy2)**.

1. **Secure DNS** means that everything is ready.

If you see **Set up Encrypted DNS** instead, click it and confirm.

If another service such as AdGuard Home handles DNS, the button may be missing and single sites cannot be protected. To keep the service and block internet access during outages, open **Settings > Protection**, choose **All traffic** under **Protection scope** and click **Save & Apply**.

![Protection scope set to All traffic](images/en/ui-scope.png)

## Setup on devices and in browsers

![A browser using its own DNS can bypass domain protection](images/en/dns.svg)

DNS finds the address of a site by its name. Devices must ask the router, which sends the requests securely itself. Usually it is enough to set up the browser on your computer.

### Chrome, Brave and other Chromium browsers

Copy this into the address bar:

```
chrome://settings/security
```

Turn off **Use secure DNS**.

![The Use secure DNS switch is off](images/en/ui-chrome-dns.png)

In Edge, open the settings and search for `DNS`.

### Firefox

Copy this into the address bar:

```
about:preferences#privacy
```

Under **DNS over HTTPS**, open **Advanced settings** and choose **Off**.

![Off is selected in the DNS over HTTPS settings](images/en/ui-firefox-dns.png)

### Android, iPhone, Windows and macOS

There is nothing to change: devices take DNS from the router by themselves. On Android this is the **Automatic** mode, which is on from the start.

Check the settings only if you changed DNS yourself or turned on iCloud Private Relay:

| What is on | What to do for the home network |
|---|---|
| DNS entered by hand | Go back to automatic DNS |
| Your own address in the Android setting **Private DNS** | Go back to **Automatic** |
| A DNS profile on an Apple device, such as AdGuard or NextDNS | Turn it off in the VPN and DNS settings |
| iCloud Private Relay | Turn off **Limit IP Address Tracking** in the settings of the home Wi-Fi |

After that, reconnect to Wi-Fi and restart the browser: the device may remember the old address of a site.

## Checking a domain

Under **Overview > Where will this connection go?** enter the domain and click **Check**. Expand **DNS and matched pattern**.

![Direct DNS without the proxy shows Blocked](images/en/ui-dns-answer.png)

For a [protected site](protection.md#protecting-single-sites), **Direct DNS without the proxy** should show **Blocked**. The site can still open through the proxy.
