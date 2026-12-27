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

extract_mk_define() {
	local mk="$1" name="$2" out="$3"
	awk -v target="define ${name}" '
		$0 == target { inside=1; found=1; next }
		inside && $0 == "endef" { inside=0; exit }
		inside { gsub(/\$\$/, "$"); print }
		END { if (!found || inside) exit 1 }
	' "$mk" > "$out" || die "cannot extract define ${name} from ${mk}"
	[ -s "$out" ] || die "empty define ${name} in ${mk}"
}

extract_mk_depends() {
	local mk="$1" var="$2" raw deps tok
	raw=$(sed -n "s/^[[:space:]]*${var}:=//p" "$mk" | head -n 1)
	[ -n "$raw" ] || die "cannot parse ${var} from ${mk}"
	deps="libc"
	for tok in $raw; do
		case "$tok" in
			*:*|@*) die "unsupported dependency expression in ${mk}: ${tok}" ;;
			+*) deps="${deps}, ${tok#+}" ;;
			*) deps="${deps}, ${tok}" ;;
		esac
	done
	printf '%s\n' "$deps"
}

# With the version: a cached SDK still has the tree of the release before
BF_STAGE=$(find "$SDK_DIR/build_dir" -path "*/breakfree-$PKG_VER/.pkgdir/breakfree" -type d | head -n 1)
[ -d "$BF_STAGE" ] || die "breakfree .pkgdir not found under $SDK_DIR/build_dir"

BF_MK="$ROOT/breakfree/Makefile"
LUCI_MK="$ROOT/luci-app-breakfree/Makefile"
BF_DEPS=$(extract_mk_depends "$BF_MK" DEPENDS)
extract_mk_define "$BF_MK" "Package/breakfree/conffiles" "$WORK/bf.conffiles"
BF_CONFFILES=$(cat "$WORK/bf.conffiles")
extract_mk_define "$BF_MK" "Package/breakfree/postinst" "$WORK/bf.postinst"
extract_mk_define "$BF_MK" "Package/breakfree/prerm" "$WORK/bf.prerm"

rm -f "$OUT_DIR"/breakfree_*.ipk
pack_ipk "$BF_STAGE" "$OUT_DIR/breakfree_${FULL_VER}_all.ipk" \
	"breakfree" "$FULL_VER" "all" \
	"$BF_DEPS" \
	"net" "MIT" \
	"Traffic routing, secure DNS and leak protection for OpenWrt" \
	"$BF_CONFFILES" "$WORK/bf.postinst" "$WORK/bf.prerm"

LUCI_STAGE=$(find "$SDK_DIR/build_dir" -path '*/luci-app-breakfree/.pkgdir/luci-app-breakfree' -type d | head -n 1)
if [ -d "$LUCI_STAGE" ]; then
	LUCI_DEPS=$(extract_mk_depends "$LUCI_MK" LUCI_DEPENDS)
	extract_mk_define "$LUCI_MK" "Package/luci-app-breakfree/postinst" "$WORK/luci.postinst"
	rm -f "$OUT_DIR"/luci-app-breakfree_*.ipk
	pack_ipk "$LUCI_STAGE" "$OUT_DIR/luci-app-breakfree_${LUCI_FULL_VER}_all.ipk" \
		"luci-app-breakfree" "$LUCI_FULL_VER" "all" \
		"$LUCI_DEPS" \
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
