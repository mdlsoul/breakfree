# Balancers

![A second server takes over when the first fails](images/en/backup.svg)

A balancer is a group of proxy servers that a rule can use instead of one server. [Test both servers](nodes.md) first, then open **Nodes > Balancers > Add balancer**.

![Backup group and member order](images/en/ui-balancer.png)

1. Name the group.
2. Choose **Failover**.
3. Under **Manual members**, choose the main server and click **Add**. Repeat for the spare. The arrows change the order.
4. Click **Save**.

Open your rule in **Routing** and choose the group under **Destination**. Save and apply.

Return to **Nodes > Balancers**. Beside the group, click **⋯ > Test health**. Look for **2 of 2 healthy**.

## Switching to the spare server

Checks normally run every three minutes, so the switch is not instant. If no node answers, the sites of the rule stay closed: the router does not go to them directly.

## Strategies

| Strategy | What happens |
|---|---|
| Failover | The first working server of the list is used. This is the one for a spare server. |
| Lowest latency | The server that answered the check faster is used |
| Load balance | Connections are shared between the servers. Sites may see different addresses. |

The sing-box engine has no load balance, and after a failure it may stay on the spare server.
