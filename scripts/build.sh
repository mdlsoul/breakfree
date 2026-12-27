#!/bin/sh
# build.sh - build breakfree and luci-app-breakfree noarch .apk packages with the OpenWrt 25.12 SDK.
#
#   scripts/build.sh [--clean] [PACKAGE...]
#
# Environment: BREAKFREE_CACHE (SDK cache dir, default ~/.cache/breakfree), OPENWRT_VERSION (default 25.12.5).
#
# shellcheck shell=sh
# shellcheck disable=SC3043

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
DIST="$ROOT/dist"
VERSION="${OPENWRT_VERSION:-25.12.5}"
DOWNLOADS="https://downloads.openwrt.org/releases/$VERSION/targets/x86/64"
CACHE="${BREAKFREE_CACHE:-$HOME/.cache/breakfree}"

CLEAN=false
PACKAGES=""

die() {
	echo "build.sh: $1" >&2
	exit 1
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--clean) CLEAN=true ;;
		-h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		-*) die "unknown option $1" ;;
		*) PACKAGES="$PACKAGES $1" ;;
	esac
	shift
done

if [ -z "$PACKAGES" ]; then
	PACKAGES="breakfree"
	if [ -f "$ROOT/luci-app-breakfree/Makefile" ]; then
		PACKAGES="$PACKAGES luci-app-breakfree"
	fi
fi

for p in $PACKAGES; do
	[ -f "$ROOT/$p/Makefile" ] || die "no package $p (missing $ROOT/$p/Makefile)"
done

mkdir -p "$DIST" || die "cannot create $DIST"

native_sdk() {
	local sums name
	mkdir -p "$CACHE" || die "cannot create $CACHE"
	sums="$CACHE/sha256sums-$VERSION"
	case "$VERSION" in
		25.12.5) SDK_SHA256=0c8df0151a1e88feb7c03d694d61f6a18d51872815b7c811d76e2b77504d5e9c ;;
		*) SDK_SHA256="" ;;
	esac
	[ -s "$sums" ] || curl -fsSL -o "$sums" "$DOWNLOADS/sha256sums" || die "cannot download $DOWNLOADS/sha256sums"
	name=$(sed -n 's/^[0-9a-f]\{64\} \*\(openwrt-sdk-.*\.tar\.zst\)$/\1/p' "$sums" | head -n 1)
	[ -n "$name" ] || die "no SDK listed in $sums"

	SDK_DIR="$CACHE/${name%.tar.zst}"
	if [ "$CLEAN" = true ] && [ -e "$SDK_DIR" ]; then
		echo "build.sh: removing $SDK_DIR"
		rm -rf "$SDK_DIR" || die "cannot remove $SDK_DIR"
	fi
	if [ -x "$SDK_DIR/scripts/feeds" ]; then
		return 0
	fi

	if [ ! -s "$CACHE/$name" ]; then
		echo "build.sh: downloading $name"
		curl -fL --progress-bar -o "$CACHE/$name.part" "$DOWNLOADS/$name" || die "cannot download $name"
		mv -f "$CACHE/$name.part" "$CACHE/$name"
	fi
	(cd "$CACHE" && grep " \*$name\$" "$sums" | sed 's/ \*/  /' | sha256sum -c -) || die "$name checksum mismatch"
	if [ -n "$SDK_SHA256" ]; then
		echo "$SDK_SHA256  $CACHE/$name" | sha256sum -c - >/dev/null || die "$name does not match the pinned checksum"
	fi
	tar --zstd -xf "$CACHE/$name" -C "$CACHE" || die "cannot unpack $name"
}

native_sdk
# shellcheck disable=SC2086
(cd "$SDK_DIR" && sh "$ROOT/scripts/sdk-build.sh" "$ROOT" "$DIST" $PACKAGES) || die "build failed"
sh "$ROOT/scripts/build-ipk.sh" "$SDK_DIR" "$DIST" || die "ipk packaging failed"

# Package metadata must not reveal the local checkout path
APK_BIN=$(find "$SDK_DIR/staging_dir/host/bin" -name apk -type f | head -n 1)
for p in "$DIST"/*.apk; do
	"$APK_BIN" adbdump "$p" > "$DIST/.meta" || die "cannot read metadata of $p"
	if grep -E '^ *origin: */' "$DIST/.meta" || grep -F "$ROOT" "$DIST/.meta"; then
		rm -f "$DIST/.meta"
		die "$(basename "$p") contains a local build path"
	fi
done
rm -f "$DIST/.meta"

ls -l "$DIST"/*.apk "$DIST"/*.ipk
