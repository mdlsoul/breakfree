# Update and uninstall

## Updating

Open **Settings > Updates**.

![Available package updates](images/en/ui-updates.png)

1. Click **Check for updates**.
2. Click **Update** beside the program you want and confirm. If there is no **Update** button, that program is already up to date.

After updating breakfree itself click **Reload page**.

For [WARP](recipe-warp.md) and AmneziaWG, update **AmneziaWG (breakfree-awg)** separately. This briefly restarts the tunnels.

[OpenWrt upgrades and installer options](advanced-install.md)

## Uninstalling

Run over SSH from home. This restores saved DNS settings if available. Optional packages, settings and keys remain.

```sh
wget -qO- https://mdlsoul.github.io/breakfree/install.sh | sh -s -- --uninstall
```
