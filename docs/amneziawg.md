# AmneziaWG

Open **Nodes > Import a link or config**.

![Open a config file and check the AmneziaWG server before importing](images/en/ui-awg.png)

1. Click **Open a config file** and choose your `.conf`. Or paste the file contents or a `vpn://` link from the Amnezia app and click **Preview**. Click **Install** if prompted.
2. Check the server address, click **Import 1 valid node(s)**, then **Apply**.

The file or link must be for one server. No version choice is needed. Keep the packet options from the file so they match the server. For an ordinary WireGuard file without AmneziaWG parameters, you can choose **Packet options** (such as **Automatic** or **Like HTTP/3**) during import or later when editing the node. **Automatic** checks traffic to `1.1.1.1` through the tunnel; for private networks without internet access, choose a fixed option or **None (plain WireGuard)**.

## A separate key for every device

**Every device needs its own key.** Using the same config on your phone and router at once disrupts both connections.

## After the import

The server appears in the list of nodes and works like any other: [test it](nodes.md), choose it in a [rule](recipe-single-sites.md) or add it to a [group](recipe-spare-server.md). If the tunnel fails, its traffic does not go out directly.

A WARP file made on another site or device is added the same way. If you have none, the router [creates one itself](recipe-warp.md).
