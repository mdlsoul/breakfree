# Advanced installation

For a standard setup, use [Quick Install](getting-started.md#install-with-one-command). If you already use another proxy, [switch safely](migration.md) first.

## Upgrading OpenWrt

1. Save a backup off the router. Keep it private because it can contain keys.
2. Select **Keep settings** during the firmware upgrade. If the image builder cannot find third-party packages, omit them from the image request.
3. After reboot, repeat your original installation command with the same options. The installer recognizes saved settings.
4. Check **Settings > DNS**, [test a proxy server](nodes.md) and verify [protection](protection.md) before opening sensitive sites.

For package updates alone, use **Settings > Updates** or the matching SSH command.

```sh
# OpenWrt 25.12+
apk update && apk upgrade breakfree luci-app-breakfree

# OpenWrt 23.05 / 24.10
opkg update && opkg upgrade breakfree luci-app-breakfree
```

## Installer options

The installer detects the package architecture. If yours is missing from the commands below, avoid forcing a different build.

| Option | Effect on first installation |
|---|---|
| `--core xray` | Installs xray, the only one with VLESS over XHTTP |
| `--core sing-box` | Installs sing-box. Besides Hysteria2, VLESS and other common protocols it supports NaiveProxy, TUIC and AnyTLS |
| `--core both` | Installs both programs and needs more storage |
| `--core none` or omitted | Skips both |
| `--lang ru` | Adds Russian labels in LuCI |
| `--with-awg` | Installs `breakfree-awg` for [AmneziaWG](amneziawg.md) and [WARP](recipe-warp.md) now. Otherwise you can install it on first use. Works with either core. |
| `--with-nfqws2` | Installs and enables Zapret2, initially for HTTPS only unless you add the Russian preset |
| `--preset ru` | Adds the regional rules below. For Zapret2, turns on the preset HTTPS + QUIC + WebRTC. |
| `--setup-dns` | Requests secure DNS on standard OpenWrt setups |
| `--no-dnscrypt` | Skips the optional DNS package. Also omit `--setup-dns` if you manage DNS yourself. |
| `--no-luci` | Skips the web interface |
| `--feed` | Selects another package repository. Use only a trusted HTTPS source. |
| `--dir` | Uses local breakfree packages |
| `--force` | Skips safety checks, including space and conflicts |

The Russian preset excludes Russian networks from Zapret2. Under **Routing > Profile**, Global Proxy gets a `RU Direct` rule and Selective gets seven disabled starter rules (AI, YouTube, Discord, Telegram, WhatsApp, Social, and Media). Before enabling them, open **Nodes**, click the star beside your preferred server and click **Apply**.

To erase settings, backups and keys in `/etc/breakfree/`, append `--purge` to the [uninstall command](update.md#uninstalling). If DNS restoration fails, fix DNS before retrying.

## Manual repository setup

Skip this if you used the installer. On a fresh router, run the block for your OpenWrt version over SSH as root. It installs breakfree, LuCI support and xray.

**OpenWrt 25.12+**

```sh
(
set -e
ARCH=$(sed -n '/^[a-z0-9]/{p;q;}' /etc/apk/arch 2>/dev/null || true)
[ -n "$ARCH" ] || ARCH=$(apk --print-arch)
ISA=
case "$ARCH" in
  aarch64_be*) ;; aarch64|aarch64_*) ISA=arm64 ;; x86_64) ISA=amd64 ;;
  armv7|arm_cortex-a7_*|arm_cortex-a9_*|arm_cortex-a15_*) ISA=armv7 ;;
  mipsel_24kc) ISA=mipsle ;; riscv64|riscv64_*) ISA=riscv64 ;;
esac
[ -n "${ISA:-}" ] || { echo "unsupported architecture: $ARCH"; exit 1; }
wget -O /etc/apk/keys/breakfree.pem "https://mdlsoul.github.io/breakfree/breakfree.pem"
echo "https://mdlsoul.github.io/breakfree/packages/${ISA}/packages.adb" > /etc/apk/repositories.d/breakfree.list
apk update
apk add breakfree luci-app-breakfree xray-core
)
```

**OpenWrt 23.05 / 24.10**

```sh
(
set -e
ARCH=$(opkg print-architecture | awk '$1=="arch" && $2!="all" && $2!="noarch" {if($3+0>=p){p=$3+0;a=$2}} END{print a}')
ISA=
case "$ARCH" in
  aarch64_be*) ;; aarch64|aarch64_*) ISA=arm64 ;; x86_64) ISA=amd64 ;;
  armv7|arm_cortex-a7_*|arm_cortex-a9_*|arm_cortex-a15_*) ISA=armv7 ;;
  mipsel_24kc) ISA=mipsle ;; riscv64|riscv64_*) ISA=riscv64 ;;
esac
[ -n "${ISA:-}" ] || { echo "unsupported architecture: $ARCH"; exit 1; }
wget -O /tmp/breakfree.pub "https://mdlsoul.github.io/breakfree/breakfree.usign.pub"
mkdir -p /etc/breakfree
usign -F -p /tmp/breakfree.pub > /etc/breakfree/feed-keyid
mv /tmp/breakfree.pub "/etc/opkg/keys/$(usign -F -p /tmp/breakfree.pub)"
echo "src/gz breakfree https://mdlsoul.github.io/breakfree/opkg/${ISA}" >> /etc/opkg/customfeeds.conf
opkg update
opkg install breakfree luci-app-breakfree xray-core
)
```

Set up [router DNS](dns.md) separately. Download the site and address lists under **Settings > Geodata > Update now**.

## Building from source

On Linux, run `sh scripts/build.sh` in the project directory. Copy the packages for your router from `dist/` and `scripts/install.sh` to `/tmp/bf/` on the router.

```sh
sh /tmp/bf/install.sh --dir /tmp/bf
```

Install xray or sing-box separately.
