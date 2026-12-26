# Moving from another app

| You had | In breakfree |
|---|---|
| Server links | Paste them in **Nodes > Import a link or config** |
| A subscription | Add it in **Nodes > Subscriptions** |
| Rules and exceptions | Create them again, they are not carried over |

Make the switch at home. Remote access may drop when you stop the old app. Close apps that must never connect directly before you begin.

## What to keep

Save an OpenWrt backup on your computer. Keep subscription URLs, server links, site lists, device exceptions and DNS settings private.

A Clash/Mihomo subscription can supply proxy servers, called nodes in breakfree. Take screenshots of the order of your old rules so you can recreate them.

## What to turn off

| Current app | Before installing breakfree |
|---|---|
| Passwall2 | Stop it, disable automatic startup and remove `luci-app-passwall2` in OpenWrt. The installer checks even if the service is stopped. |
| Podkop or OpenClash | Stop it and disable automatic startup. The installer warns about Podkop but doesn't check OpenClash. |
| Standalone zapret or Zapret2 | Stop it and disable automatic startup before enabling Zapret2 in breakfree. |

To keep standalone zapret, omit `--with-nfqws2` from the installation command and leave **Settings > Zapret2 > Enable Zapret2** unchecked.

## Moving step by step

- Open an ordinary site first. If it fails, check whether DNS still points to the old app.
- [Install breakfree](getting-started.md). Test one node and recreate one rule. Check a site inside the rule and another outside it.
- Restore the remaining rules in small groups. [Verify protection](protection.md) before reopening sensitive apps.

To switch back, [uninstall breakfree](update.md#uninstalling), check DNS and then restore the old app and its automatic startup.
