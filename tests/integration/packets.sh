#!/bin/sh
# packets.sh - what the router kernel really does with the packets of nfqws2 and with UDP bursts to the core,
# in a disposable VM. Uses the real nfqws2, because a check of the rules alone cannot see that fw4 drops its packets.
#
# Usage: sh tests/integration/packets.sh [--instance N] [--openwrt-version VER] [--xray FILE] [--keep]
#   --xray FILE   test with this xray binary instead of the one from the OpenWrt packages
#
# shellcheck shell=sh

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
INSTANCE=80
OPENWRT_VER="${OPENWRT_VERSION:-25.12.5}"
XRAY=""
KEEP=0
while [ "$#" -gt 0 ]; do
	case "$1" in
		--instance) INSTANCE="$2"; shift ;;
		--openwrt-version) OPENWRT_VER="$2"; shift ;;
		--xray) XRAY="$2"; shift ;;
		--keep) KEEP=1 ;;
		*) echo "usage: $0 [--instance N] [--openwrt-version VER] [--xray FILE] [--keep]" >&2; exit 2 ;;
	esac
	shift
done

Z2_VER=v1.0.9
Z2_SHA=7a4e11eba9ba0927581db591b5055e56bbca8376f43e7bd2b6a9fa696b753be0
CACHE="${BREAKFREE_VM_CACHE:-$HOME/.cache/breakfree-vm}"
Z2_TAR="$CACHE/zapret2-$Z2_VER-openwrt-embedded.tar.gz"

vm() { BREAKFREE_VM_MEMORY=1024 OPENWRT_VERSION="$OPENWRT_VER" sh "$ROOT/tests/integration/qemu-vm.sh" --instance "$INSTANCE" "$@"; }
TMP=$(mktemp -d)
cleanup() {
	rm -rf "$TMP"
	[ "$KEEP" -eq 1 ] || vm stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

mkdir -p "$CACHE"
if ! echo "$Z2_SHA  $Z2_TAR" | sha256sum -c - >/dev/null 2>&1; then
	curl -fsSL --retry 5 --retry-all-errors -o "$TMP/z2.tar.gz" \
		"https://github.com/bol-van/zapret2/releases/download/$Z2_VER/$(basename "$Z2_TAR")"
	echo "$Z2_SHA  $TMP/z2.tar.gz" | sha256sum -c - >/dev/null
	mv -f "$TMP/z2.tar.gz" "$Z2_TAR"
fi
mkdir "$TMP/z2" "$TMP/guest" "$TMP/guest/lua" "$TMP/guest/fake"
tar -xzf "$Z2_TAR" -C "$TMP/z2" --strip-components=1
cp "$TMP/z2/binaries/linux-x86_64/nfqws2" "$TMP/guest/"
cp "$TMP"/z2/lua/*.lua* "$TMP/guest/lua/"
gunzip -f "$TMP"/guest/lua/*.gz 2>/dev/null || true
cp "$TMP"/z2/files/fake/*.bin "$TMP/guest/fake/"

"${CC:-cc}" -O2 -static -Wall -o "$TMP/guest/leakgen" "$ROOT/tests/integration/leakgen.c"
cp "$(find "$ROOT/dist" -maxdepth 1 -name 'breakfree-*.apk' | sort | tail -n 1)" "$TMP/guest/breakfree.apk"
cp "$(find "$ROOT/dist" -maxdepth 1 -name 'breakfree_*.ipk' | sort | tail -n 1)" "$TMP/guest/breakfree.ipk"
cp "$ROOT/tests/integration/leak-guest.sh" "$ROOT/tests/integration/packets-guest.sh" "$TMP/guest/"
[ -z "$XRAY" ] || cp "$XRAY" "$TMP/guest/xray.new"

vm start
tar -C "$TMP/guest" -cf - . | vm ssh 'tar -C /tmp -xf -'
vm ssh "CORE=xray MODE=per_service sh /tmp/packets-guest.sh" | tee "$TMP/guest.txt"
grep -q '^Packet suite summary: .* 0 failed$' "$TMP/guest.txt"
