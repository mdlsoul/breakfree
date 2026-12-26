# How it works

![ChatGPT sees the server address, other sites see your usual address](images/en/routes.svg)

The router picks a route for each connection using your [rules](rules.md). A node is your proxy server. If only that server fails, sites assigned to it stop opening without switching to a direct connection.

## Direct connections and Zapret2

![Zapret2 processes direct connections, connections through the proxy go past it](images/en/zapret.svg)

Sites without a rule open directly and see your usual address. If Zapret2 is on, it changes the first packets of these connections. The quick install turns it on. [Zapret2 settings](zapret.md)

## If the proxy stops

![With Selected services, if the proxy stops, ChatGPT stays closed with Block without proxy checked. Otherwise it may see your usual address](images/en/stop.svg)

Under **Settings > Protection**, **Selected services** lets you choose which sites to protect.

Open **Routing > Edit** next to the site’s rule and check **Block without proxy**.

![Block without proxy checked in the rule](images/en/ui-block.png)

New rules leave it unchecked. To block sites by domain, devices must use the [router’s secure DNS](dns.md).

If you stop the proxy yourself with **Overview > Manage ▾ > Stop proxy**, Zapret2 stops too.

![Stop proxy in the Manage menu](images/en/ui-stop.png)

## Protecting all traffic

![All traffic cuts internet access for the whole home](images/en/stop-all.svg)

Open **Settings > Protection > Protection scope** and select **All traffic**.

![Protection scope set to All traffic](images/en/ui-scope.png)

Even devices set to go direct lose internet access until the proxy starts again. Then your usual rules apply. [Set up protection](protection.md)
