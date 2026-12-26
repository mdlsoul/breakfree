# Own Zapret2 strategy

A strategy is a set of options that tell Zapret2 how to change packets. breakfree takes `nfqws2` options as they are, except for the Windows options `--wf-…`.

## How to add a strategy

Open **Settings > Zapret2**.

![Own strategy in the arguments field](images/en/ui-strategy.png)

1. Check **Enable Zapret2** and choose the preset closest to what you need. Its options appear in **nfqws2 arguments**.
2. Change them or paste your own strategy. The preset switches to **Custom arguments** by itself.
3. Click **Save & Apply**.

Restart the browser and apps. If something stopped opening, go back to a preset.

A simple example:

```
# HTTPS
--filter-tcp=443
--lua-desync=multisplit:pos=2,midsld
```

## Only for some addresses

Add an IP list under **Routing > Lists**, then add `--ipset=list:ID` to a profile of your strategy. The list IDs are shown under the **nfqws2 arguments** field.

```
# TCP 443, only for addresses from the list
--filter-tcp=443
--ipset=list:my_list
--payload=known,unknown
--lua-desync=multisplit:pos=2
```

The profile follows the list when it is updated. While the list is empty or off, it matches nothing.

## If a strategy does not work

| Reason | What to do |
|---|---|
| It is for the old zapret, with `--dpi-desync` options | Zapret2 understands only `--lua-desync` options |
| It needs its own files, for example `--blob=name:@file` | Copy the file to the router and give the full path. The standard files are in `/usr/share/nfqws2/fake` |
| It is for other ports | Add them to **TCP ports** and **UDP ports** under **Ports and packet limits** |
| It has an error and Zapret2 did not start | Look for **Running** under **Overview > Zapret2**. Until it starts, direct connections go unprocessed |
| The site uses the proxy | Check the domain under **Overview > Where will this connection go?** Zapret2 works only on direct connections |

breakfree adds your proxy servers and [exceptions](zapret.md) to your strategy by itself.
