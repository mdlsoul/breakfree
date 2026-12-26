#!/bin/sh
# Retake docs/images/{en,ru}/ui-*.png from a disposable OpenWrt VM with the packages in dist/.
#
# Usage: sh site/screenshots.sh [--instance N] [--lang en|ru] [--only NAME[,NAME...]] [--keep]
# Needs QEMU, Node 22+, Chromium, Go (for tunnel scenes) and scripts/build.sh run before.
#
# shellcheck shell=sh

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
INSTANCE=75
LANGS="en ru"
ONLY=""
KEEP=0
while [ "$#" -gt 0 ]; do
	case "$1" in
		--instance) INSTANCE="$2"; shift ;;
		--lang) LANGS="$2"; shift ;;
		--only) ONLY="$2"; shift ;;
		--keep) KEEP=1 ;;
		*) sed -n '2,6p' "$0" >&2; exit 2 ;;
	esac
	shift
done

Z2=zapret2-v1.0.9
Z2_SHA=7a4e11eba9ba0927581db591b5055e56bbca8376f43e7bd2b6a9fa696b753be0
TMP=$(mktemp -d)
vm() { BREAKFREE_VM_MEMORY=1024 sh "$ROOT/tests/integration/qemu-vm.sh" --instance "$INSTANCE" "$@"; }
# shellcheck disable=SC2329
cleanup() {
	rm -rf "$TMP"
	[ "$KEEP" = 1 ] || vm stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

curl -fsSL -o "$TMP/z2.tgz" "https://github.com/bol-van/zapret2/releases/download/v1.0.9/$Z2-openwrt-embedded.tar.gz"
echo "$Z2_SHA  $TMP/z2.tgz" | sha256sum -c - >/dev/null
mkdir -p "$TMP/x" "$TMP/s/usr/bin" "$TMP/s/usr/share/nfqws2/lua" "$TMP/s/usr/share/nfqws2/fake" "$TMP/s/tmp/pkg"
tar -xzf "$TMP/z2.tgz" -C "$TMP/x"
cp "$TMP/x/$Z2/binaries/linux-x86_64/nfqws2" "$TMP/s/usr/bin/"
cp "$TMP/x/$Z2"/files/fake/*.bin "$TMP/s/usr/share/nfqws2/fake/"
for f in "$TMP/x/$Z2"/lua/*.lua.gz; do gunzip -c "$f" > "$TMP/s/usr/share/nfqws2/lua/$(basename "$f" .gz)"; done
cp "$ROOT"/dist/*.apk "$TMP/s/tmp/pkg/"
cp "$ROOT/site/screenshots-guest.sh" "$TMP/s/tmp/guest.sh"
TUNNELS=0
case ",$ONLY," in
	,,|*,ui-awg,*|*,ui-warp-rule,*|*,ui-warp-options,*) TUNNELS=1 ;;
esac
if [ "$TUNNELS" = 1 ]; then
	(cd "$ROOT/awg" && export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 &&
		go build -trimpath -ldflags='-s -w' -o "$TMP/s/tmp/breakfree-awg" . &&
		go build -trimpath -ldflags='-s -w' -o "$TMP/s/tmp/testpeer" ./testpeer)
fi
tar -czf "$TMP/s.tgz" -C "$TMP/s" .

vm start
vm put "$TMP/s.tgz" /tmp/s.tgz
vm ssh 'tar -xzf /tmp/s.tgz -C / && sh /tmp/guest.sh'
rc=0
capture() {
	for lang in $LANGS; do
		vm ssh "uci set luci.main.lang=$lang; uci commit luci; rm -rf /tmp/luci-*"
		node "$ROOT/site/screenshots.mjs" "http://127.0.0.1:$((18180 + INSTANCE))" "$lang" "$ROOT/docs/images/$lang" "$ONLY" "$1" || rc=1
	done
}
# Keep the three demo nodes and the first-use dialog intact until both languages are done.
capture demo
if [ "$TUNNELS" = 1 ]; then
	vm ssh 'sh /tmp/guest.sh tunnels'
	capture tunnels
fi
exit $rc
