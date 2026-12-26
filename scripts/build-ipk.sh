#!/bin/sh
# build-ipk.sh - pack OpenWrt 23.05/24.10 opkg .ipk packages from SDK .pkgdir staging trees.
#
# Usage:
#   sh scripts/build-ipk.sh <sdk-dir> <out-dir>
#
# shellcheck shell=sh
# shellcheck disable=SC3043

set -eu

[ "$#" -eq 2 ] || { echo "usage: build-ipk.sh <sdk-dir> <out-dir>" >&2; exit 2; }
SDK_DIR="$1"
OUT_DIR="$2"
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

die() { echo "build-ipk.sh: ERROR: $1" >&2; exit 1; }

PKG_VER=$(sed -n 's/^PKG_VERSION:=//p' "$ROOT/breakfree/Makefile" | head -n 1)
PKG_REL=$(sed -n 's/^PKG_RELEASE:=//p' "$ROOT/breakfree/Makefile" | head -n 1)
[ -n "$PKG_VER" ] && [ -n "$PKG_REL" ] || die "cannot parse PKG_VERSION/PKG_RELEASE from breakfree/Makefile"
FULL_VER="${PKG_VER}-r${PKG_REL}"

LUCI_VER=$(sed -n 's/^PKG_VERSION:=//p' "$ROOT/luci-app-breakfree/Makefile" | head -n 1)
LUCI_REL=$(sed -n 's/^PKG_RELEASE:=//p' "$ROOT/luci-app-breakfree/Makefile" | head -n 1)
[ -n "$LUCI_VER" ] && [ -n "$LUCI_REL" ] || die "cannot parse PKG_VERSION/PKG_RELEASE from luci-app-breakfree/Makefile"
LUCI_FULL_VER="${LUCI_VER}-r${LUCI_REL}"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir -p "$OUT_DIR"

pack_ipk() {
	local stage="$1" out_ipk="$2" name="$3" ver="$4" arch="$5" deps="$6" section="$7" lic="$8" desc="$9"
	shift 9
	local conffiles="${1:-}" postinst="${2:-}" prerm="${3:-}"
	local pwork="$WORK/pkg-$name"
	local ctrl="$pwork/control"
	local size_kb

	rm -rf "$pwork"
	mkdir -p "$ctrl"

	size_kb=$(du -sk "$stage" | awk '{print $1}')
	{
		printf 'Package: %s\n' "$name"
		printf 'Version: %s\n' "$ver"
		printf 'Depends: %s\n' "$deps"
		printf 'Section: %s\n' "$section"
		printf 'Architecture: %s\n' "$arch"
		printf 'Installed-Size: %s\n' "$((size_kb * 1024))"
		printf 'License: %s\n' "$lic"
		printf 'Maintainer: breakfree contributors\n'
		printf 'Description: %s\n' "$desc"
	} > "$ctrl/control"

	if [ -n "$conffiles" ]; then
		printf '%s\n' "$conffiles" > "$ctrl/conffiles"
	fi
	if [ -n "$postinst" ]; then
		cp -f "$postinst" "$ctrl/postinst"
		chmod 755 "$ctrl/postinst"
	fi
	if [ -n "$prerm" ]; then
		cp -f "$prerm" "$ctrl/prerm"
		chmod 755 "$ctrl/prerm"
	fi

	printf '2.0\n' > "$pwork/debian-binary"
	tar --format=gnu --numeric-owner --owner=0 --group=0 -C "$stage" -czf "$pwork/data.tar.gz" .
	tar --format=gnu --numeric-owner --owner=0 --group=0 -C "$ctrl" -czf "$pwork/control.tar.gz" .
	tar --format=gnu --numeric-owner --owner=0 --group=0 -C "$pwork" -czf "$out_ipk" ./debian-binary ./data.tar.gz ./control.tar.gz
	echo "build-ipk.sh: $out_ipk"
}

# With the version: a cached SDK still has the tree of the release before
BF_STAGE=$(find "$SDK_DIR/build_dir" -path "*/breakfree-$PKG_VER/.pkgdir/breakfree" -type d | head -n 1)
[ -d "$BF_STAGE" ] || die "breakfree .pkgdir not found under $SDK_DIR/build_dir"

cat > "$WORK/bf.postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
chmod 600 /etc/config/breakfree 2>/dev/null || true
rm -f /var/run/breakfree-removing
ucode /usr/share/breakfree/migrate.uc >/dev/null 2>&1 || true
if [ "${PKG_UPGRADE:-0}" = "1" ]; then
	_bf_skip_maint=0
	if [ -f /var/run/breakfree/pkg-maintenance ]; then
		_bf_mpid=$(cat /var/run/breakfree/pkg-maintenance 2>/dev/null || true)
		case "$_bf_mpid" in
			''|*[!0-9]*) rm -f /var/run/breakfree/pkg-maintenance ;;
			*)
				if [ -d "/proc/$_bf_mpid" ] && kill -0 "$_bf_mpid" 2>/dev/null; then
					_bf_skip_maint=1
				else
					rm -f /var/run/breakfree/pkg-maintenance
				fi
				;;
		esac
	fi
	if [ "$_bf_skip_maint" -eq 0 ]; then
		/etc/init.d/rpcd reload 2>/dev/null || true
		if /etc/init.d/breakfree enabled 2>/dev/null; then
			/etc/init.d/breakfree reload || true
		elif /etc/init.d/breakfree-guard enabled 2>/dev/null; then
			/etc/init.d/breakfree-guard start || true
		fi
	fi
else
	if [ -f /etc/dnscrypt-proxy2/dnscrypt-proxy.toml ]; then
		/usr/share/breakfree/dnscrypt.sh attach || true
	fi
	/etc/init.d/rpcd reload 2>/dev/null || true
	/etc/init.d/breakfree-guard enable
	/etc/init.d/breakfree enable
	/etc/init.d/breakfree-guard start
	/etc/init.d/breakfree start
fi
exit 0
EOF

cat > "$WORK/bf.prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
[ "${PKG_UPGRADE:-0}" = "1" ] && exit 0
[ "${1:-}" = "upgrade" ] && exit 0
cut -d. -f1 /proc/uptime > /var/run/breakfree-removing
/etc/init.d/breakfree stop 2>/dev/null || true
/etc/init.d/breakfree disable 2>/dev/null || true
/usr/share/breakfree/tproxy.sh uninstall || logger -t breakfree -p daemon.err "transparent proxy rules could not be removed"
/etc/init.d/breakfree-zapret stop 2>/dev/null || true
/etc/init.d/breakfree-zapret disable 2>/dev/null || true
/etc/init.d/breakfree-guard stop 2>/dev/null || true
/etc/init.d/breakfree-guard disable 2>/dev/null || true
if [ -f /etc/dnscrypt-proxy2/dnscrypt-proxy.toml ]; then
	/usr/share/breakfree/dnscrypt.sh detach || true
fi
if [ -f /etc/crontabs/root ]; then
	grep -vE '# breakfree-(ttl|geodata|subs|lists)' /etc/crontabs/root > /etc/crontabs/root.bftmp 2>/dev/null || : > /etc/crontabs/root.bftmp
	mv -f /etc/crontabs/root.bftmp /etc/crontabs/root
	/etc/init.d/cron reload >/dev/null 2>&1 || true
fi
rm -f /etc/breakfree/protected-cidrs.json /etc/breakfree/accepted-guard.json /etc/breakfree/.journal.json
rm -rf /var/run/breakfree /tmp/breakfree
exit 0
EOF

rm -f "$OUT_DIR"/breakfree_*.ipk
pack_ipk "$BF_STAGE" "$OUT_DIR/breakfree_${FULL_VER}_all.ipk" \
	"breakfree" "$FULL_VER" "all" \
	"libc, firewall4, curl, ca-bundle, ucode, ucode-mod-fs, ucode-mod-uci, ucode-mod-ubus, kmod-nft-tproxy, kmod-nft-socket" \
	"net" "MIT" \
	"Traffic routing, secure DNS and leak protection for OpenWrt" \
	"/etc/config/breakfree" "$WORK/bf.postinst" "$WORK/bf.prerm"

LUCI_STAGE=$(find "$SDK_DIR/build_dir" -path '*/luci-app-breakfree/.pkgdir/luci-app-breakfree' -type d | head -n 1)
if [ -d "$LUCI_STAGE" ]; then
	cat > "$WORK/luci.postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true
_bf_skip_rpcd=0
if [ -f /var/run/breakfree/pkg-maintenance ]; then
	_bf_mpid=$(cat /var/run/breakfree/pkg-maintenance 2>/dev/null || true)
	case "$_bf_mpid" in
		''|*[!0-9]*) rm -f /var/run/breakfree/pkg-maintenance ;;
		*)
			if [ -d "/proc/$_bf_mpid" ] && kill -0 "$_bf_mpid" 2>/dev/null; then
				_bf_skip_rpcd=1
			else
				rm -f /var/run/breakfree/pkg-maintenance
			fi
			;;
	esac
fi
[ "$_bf_skip_rpcd" -eq 1 ] || /etc/init.d/rpcd reload 2>/dev/null || true
exit 0
EOF
	rm -f "$OUT_DIR"/luci-app-breakfree_*.ipk
	pack_ipk "$LUCI_STAGE" "$OUT_DIR/luci-app-breakfree_${LUCI_FULL_VER}_all.ipk" \
		"luci-app-breakfree" "$LUCI_FULL_VER" "all" \
		"libc, luci-base, breakfree" \
		"luci" "MIT" \
		"LuCI web interface for breakfree" \
		"" "$WORK/luci.postinst" ""
fi

for i18n_stage in "$SDK_DIR"/build_dir/target-*/luci-app-breakfree/.pkgdir/luci-i18n-breakfree-*; do
	[ -d "$i18n_stage" ] || continue
	pkg_name=$(basename "$i18n_stage")
	lang="${pkg_name#luci-i18n-breakfree-}"
	cat > "$WORK/i18n-${lang}.postinst" <<EOF
#!/bin/sh
[ -n "\${IPKG_INSTROOT}" ] && exit 0
if [ -f "/etc/uci-defaults/${pkg_name}" ]; then
	. "/etc/uci-defaults/${pkg_name}" 2>/dev/null || true
	rm -f "/etc/uci-defaults/${pkg_name}"
fi
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true
exit 0
EOF
	rm -f "$OUT_DIR/${pkg_name}_"*.ipk
	pack_ipk "$i18n_stage" "$OUT_DIR/${pkg_name}_${LUCI_FULL_VER}_all.ipk" \
		"$pkg_name" "$LUCI_FULL_VER" "all" \
		"libc, luci-app-breakfree" \
		"luci" "MIT" \
		"Translation for luci-app-breakfree (${lang})" \
		"" "$WORK/i18n-${lang}.postinst" ""
done
