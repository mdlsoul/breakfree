# Servers and subscriptions

![Nodes with their response times](images/en/ui-nodes.png)

1. In **Nodes**, choose **Check: URLTest** and click **Test all**.

A node is your proxy server. Add it by a [link or subscription](getting-started.md), from an [AmneziaWG file](amneziawg.md) or create [WARP](recipe-warp.md). URLTest opens a test page through it. Start with the node that answered fastest and check its speed and stability.

| Result | What to try |
|---|---|
| TCP ping works but URLTest fails | Check whether your subscription expired. A reachable port alone doesn't verify your password. |
| Wrong country | Click **Check** under **Region**. Compare IPv4 and IPv6 if both appear. |
| A node disappeared | Update the subscription and check rules that named the old node. |

## Default server

Click the star beside a node and **Apply**. Rules using **Profile default** now follow that choice. Rules pointing to a specific node stay unchanged.

## If some subscription servers are missing

Open **Nodes > Subscriptions**. Beside the subscription, choose **⋯ > Edit**, then **Filters & preview > Preview**. Check name and protocol filters. Save, then click **Update**.

To download the subscription through a server, choose it under **Download route**. Check whether direct fallback is allowed. Enable **Device identification (HWID)** only if your provider requires it.
