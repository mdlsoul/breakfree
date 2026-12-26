#!/bin/sh
# sdk-build.sh FEED_DIR OUT_DIR PACKAGE... - runs inside an unpacked OpenWrt SDK.
#
# shellcheck shell=sh

[ "$#" -ge 2 ] || { echo "usage: sdk-build.sh FEED_DIR OUT_DIR PACKAGE..." >&2; exit 2; }
FEED="$1"
OUT="$2"
shift 2
[ "$#" -gt 0 ] || { echo "sdk-build.sh: no package given" >&2; exit 2; }

if [ ! -x ./scripts/feeds ] && [ -x ./setup.sh ]; then
	./setup.sh || exit 1
fi
[ -x ./scripts/feeds ] || { echo "sdk-build.sh: $(pwd) is not an OpenWrt SDK" >&2; exit 1; }

need_luci=false
for p in "$@"; do
	case "$p" in
		luci-*) need_luci=true ;;
	esac
done

{
	[ "$need_luci" = true ] && grep '^src-git luci ' feeds.conf.default
	echo "src-link breakfree $FEED"
} > feeds.conf

./scripts/feeds update -a || exit 1
for p in "$@"; do
	./scripts/feeds install -p breakfree "$p" || exit 1
	grep -qx "CONFIG_PACKAGE_$p=m" .config 2>/dev/null || echo "CONFIG_PACKAGE_$p=m" >> .config
done
if [ "$need_luci" = true ]; then
	for d in package/feeds/luci/*; do
		[ -L "$d" ] || continue
		./scripts/feeds uninstall "${d##*/}" || exit 1
	done
	if [ ! -x staging_dir/hostpkg/bin/po2lmo ] && [ -f feeds/luci/modules/luci-base/src/Makefile ]; then
		make -C feeds/luci/modules/luci-base/src CC="${HOSTCC:-cc}" po2lmo || exit 1
		mkdir -p staging_dir/hostpkg/bin || exit 1
		install -m 0755 feeds/luci/modules/luci-base/src/po2lmo staging_dir/hostpkg/bin/po2lmo || exit 1
	fi
	PATH="$PWD/staging_dir/hostpkg/bin:$PATH"
	export PATH
fi
if [ -f .config ]; then
	sed -i -E '/^CONFIG_LUCI_(JSMIN|CSSTIDY|SRCDIET)=/d' .config || exit 1
	sed -i -E '/^CONFIG_ALL_KMODS=/d' .config || exit 1
	sed -i -E '/^CONFIG_PACKAGE_kmod-/d' .config || exit 1
fi
echo "# CONFIG_ALL_KMODS is not set" >> .config
make defconfig >/dev/null || exit 1

mkdir -p "$OUT" || exit 1
for p in "$@"; do
	rm -f bin/packages/*/breakfree/"$p"-[0-9]*.apk
	if [ "$p" = "luci-app-breakfree" ]; then
		rm -f bin/packages/*/breakfree/luci-i18n-breakfree-*-[0-9]*.apk
	fi
	# Without __pkg_source_makefile the absolute checkout path ends up in the .apk "origin" field.
	make -C "package/feeds/breakfree/$p" clean compile TOPDIR="$PWD" __pkg_source_makefile="feeds/breakfree/$p" V=s || exit 1
	found=false
	for apk in bin/packages/*/breakfree/"$p"-[0-9]*.apk; do
		[ -f "$apk" ] || continue
		cp "$apk" "$OUT/" || exit 1
		echo "sdk-build.sh: $OUT/$(basename "$apk")"
		found=true
	done
	if [ "$p" = "luci-app-breakfree" ]; then
		for i18n in bin/packages/*/breakfree/luci-i18n-breakfree-*-[0-9]*.apk; do
			[ -f "$i18n" ] || continue
			cp "$i18n" "$OUT/" || exit 1
			echo "sdk-build.sh: $OUT/$(basename "$i18n")"
		done
	fi
	[ "$found" = true ] || { echo "sdk-build.sh: no .apk produced for $p" >&2; exit 1; }
done
