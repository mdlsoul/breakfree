#!/bin/sh
# awg.sh - AmneziaWG nodes against a real AmneziaWG server, in a disposable VM without external network:
# import, routing, tests of nodes, WARP setup with a fake registration, and packet counters that show whether
# anything bypasses the tunnel while it dies, reconnects or changes.
#
# Usage: sh tests/integration/awg.sh [--instance N] [--openwrt-version VER] [--core xray|sing-box] [--mode per_service|strict] [--keep]
#
# shellcheck shell=sh

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
INSTANCE=60
OPENWRT_VER="${OPENWRT_VERSION:-25.12.5}"
CORE=xray
MODE=per_service
KEEP=0
while [ "$#" -gt 0 ]; do
	case "$1" in
		--instance) INSTANCE="$2"; shift ;;
		--openwrt-version) OPENWRT_VER="$2"; shift ;;
		--core) CORE="$2"; shift ;;
		--mode) MODE="$2"; shift ;;
		--keep) KEEP=1 ;;
		*) echo "usage: $0 [--instance N] [--openwrt-version VER] [--core xray|sing-box] [--mode per_service|strict] [--keep]" >&2; exit 2 ;;
	esac
	shift
done

vm() { BREAKFREE_VM_MEMORY=1024 OPENWRT_VERSION="$OPENWRT_VER" sh "$ROOT/tests/integration/qemu-vm.sh" --instance "$INSTANCE" "$@"; }
TMP=$(mktemp -d)
cleanup() {
	rm -rf "$TMP"
	[ "$KEEP" -eq 1 ] || vm stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

"${CC:-cc}" -O2 -static -Wall -o "$TMP/leakgen" "$ROOT/tests/integration/leakgen.c"
(cd "$ROOT/awg" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$TMP/breakfree-awg" . &&
	CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$TMP/testpeer" ./testpeer)
cp "$(find "$ROOT/dist" -maxdepth 1 -name 'breakfree-*.apk' | sort | tail -n 1)" "$TMP/breakfree.apk"
cp "$(find "$ROOT/dist" -maxdepth 1 -name 'breakfree_*.ipk' | sort | tail -n 1)" "$TMP/breakfree.ipk"
cp "$ROOT/tests/integration/leak-guest.sh" "$ROOT/tests/integration/awg-guest.sh" "$TMP/"

vm start
tar -C "$TMP" -cf - . | vm ssh 'tar -C /tmp -xf -'
vm ssh "CORE=$CORE MODE=$MODE sh /tmp/awg-guest.sh" | tee "$TMP/guest.txt"
grep -q '^AWG suite summary: .* 0 failed$' "$TMP/guest.txt"
