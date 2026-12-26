# All traffic through the proxy

![Exceptions open directly, other sites through the proxy](images/en/everything.svg)

Under **Routing > Profile**, choose **Global Proxy**.

![Global Proxy selected in the profile list](images/en/ui-global.png)

Below the rules, click **Change default**.

![Default route through the proxy server](images/en/ui-default.png)

1. Choose **Send through proxy**.
2. Choose the proxy server and click **Save**.

Add exceptions for sites that must open directly.

1. Click **Add rule**, name it, enter the domain of the site and click **Add**.
2. Choose **Direct to internet** and click **Save**. Drag the rule above the others.
3. Disable exceptions you do not need, for example `RU Direct`. It sends Russian sites direct.
4. Click **Apply**.

A rule for a device in the **Devices** tab takes priority.

To check, open an IP checker on a device at home. It should show the server address.

To keep sites from opening directly when the proxy stops, turn on [protection of all traffic](protection.md).
