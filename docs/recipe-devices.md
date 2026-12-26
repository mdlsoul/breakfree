# Routes for devices

![TV direct, laptop through the proxy, phone following site rules](images/en/devices.svg)

Open **Routing > Devices > Add device**.

![Device and action selection](images/en/ui-device.png)

1. Select the TV in the list. If it is missing, choose **Enter manually** and enter its MAC address, as in the picture.
2. Choose **Direct (bypass proxy)**.
3. Click **Save**.

Click **Add device** again. Select the laptop, the action **Proxy** and a proxy server, then save. At the end click **Apply**.

Open an IP checker on both devices. Expect your usual address on the TV and the server address on the laptop. For outages, see [whole-home protection](protection.md).

If **Block without proxy** is checked in a site rule, the site may not open on the TV. To check the rule, open **Routing > Edit** beside the site.

![Block without proxy in the site rule](images/en/ui-block.png)
