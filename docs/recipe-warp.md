# Cloudflare WARP

![Only the sites in the rule go through WARP](images/en/warp.svg)

WARP connects the router to the Cloudflare network through a tunnel. Instead of your address, sites see a Cloudflare address **from the same country.**

## Adding WARP

Open **Nodes > Add WARP**.

![Automatic packet options, Cloudflare terms and the Add button](images/en/ui-warp.png)

1. Leave **Packet options** on **Automatic**.
2. Read and accept the Cloudflare WARP terms.
3. Click **Add**. When WARP appears, click **Apply**.

On first use the router downloads AmneziaWG support (about 3 MB). It creates a key, registers with Cloudflare and tries packet options and ports in turn. It remembers what works after a few minutes of stable connection.

If you see **Add anyway**, the config is ready but WARP does not answer yet. [What can I do?](faq.md#why-wont-warp-connect)

## Choosing the sites

Under **Routing > Profile**, choose **Selective** so sites without rules open directly.

![Selective profile at the top of Routing](images/en/ui-profile.png)

Click **Add rule**.

![Two domains with WARP as their destination](images/en/ui-warp-rule.png)

1. Name the rule.
2. Enter a domain and click **Add**. Repeat for each site.
3. Choose **Route via proxy**.
4. Under **Destination**, select **WARP**.
5. To keep sites closed if the proxy stops, check **Block without proxy** and [verify leak protection](protection.md).
6. Click **Save**, then **Apply**.

Check a domain under **Overview > Where will this connection go?** Look for WARP. [Trouble connecting?](faq.md#why-wont-warp-connect)

## Own settings

If you have a WARP config file, [import it](amneziawg.md) instead of registering again. If you have your own AmneziaWG parameters, select **Own parameters** under **Packet options** right in **Nodes > Add WARP**, or change them later by clicking the pencil beside WARP in **Nodes**.

![Custom packet options for an existing WARP node](images/en/ui-warp-options.png)

1. Under **Packet options**, select **Own parameters**.
2. Paste your AmneziaWG parameters, one per line. Click **Save** (or **Add** when creating WARP), then **Apply**.
