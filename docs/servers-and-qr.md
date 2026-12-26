# Remote access to the home network

![Your phone connects through the router to the internet or home devices](images/en/home.svg)

Your phone connects to your router and uses the home connection. Sites see your home address. Incoming connections are set up in **Servers**. If you were given a link to a proxy server, use [Nodes](getting-started.md) instead.

## Public address

You need a public address reachable from outside. If your provider shares one address among customers, ask for a public address. Opening a port alone won't help.

If another router sits in front of OpenWrt, forward the chosen port to OpenWrt for both TCP and UDP in this example. Keep LuCI and SSH closed to the internet.

## Creating a server

Open **Servers > Add server**.

![Shadowsocks server, port and internet access](images/en/ui-server.png)

1. Name the server.
2. Choose **Shadowsocks (TCP + UDP)**. Keep the generated password and leave the client list empty.
3. Enter an unused **Listen port**.
4. Check **Open WAN port** to accept connections from outside.
5. Click **Save**.

Click **Apply**. Refresh the page after a few seconds, the status should be **Running**. To reach home devices, open the server with the pencil and enable **Advanced options > Server access > Allow LAN access** only for trusted users. The phone app must also route local addresses through this connection.

## Connecting a phone

![Share dialog with a QR code and connection link](images/en/ui-qr.png)

In **Servers**, click **Share / QR** beside your server. Enter the **Public address** and **External port** your phone can reach. Scan the code in an app supporting Shadowsocks 2022 and connect.

To test it, turn off Wi-Fi on the phone. An IP checker should show your home address.

Treat the code and link like passwords. If exposed, replace the server password, apply and reconnect your devices with the new code. To stop sharing, disable the server, apply and remove any port forwarding on the other router.
