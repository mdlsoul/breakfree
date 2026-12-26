#!/bin/sh
# Disposable OpenWrt lifecycle acceptance tests. Requires the QEMU harness,
# Go, OpenSSL, Python 3, a static C toolchain and the SDK host tools from build.sh.
# Only provisioning uses the OpenWrt network.
set -eu
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH='' cd -- "$HERE/../.." && pwd)
INSTANCE=40
VER=${OPENWRT_VERSION:-25.12.5}
CORE=xray
while [ "$#" -gt 0 ]; do
	case "$1" in
		--instance) INSTANCE=$2 ;;
		--openwrt-version) VER=$2 ;;
		--core) CORE=$2 ;;
		*) echo "usage: $0 [--instance 40..49] [--openwrt-version VER] [--core xray|sing-box]" >&2; exit 2 ;;
	esac
	shift 2
done
case "$INSTANCE" in 4[0-9]) ;; *) exit 2 ;; esac
case "$CORE" in xray|sing-box) ;; *) exit 2 ;; esac
case "$VER" in 24.10.*) EXT=ipk ;; 25.12.*) EXT=apk ;; *) exit 2 ;; esac
vm() { OPENWRT_VERSION="$VER" sh "$HERE/qemu-vm.sh" --instance "$INSTANCE" "$@"; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
trap 'exit 130' INT TERM
mkdir "$TMP/initial"
cp "$ROOT"/dist/*breakfree*."$EXT" "$TMP/initial/"
cp "$ROOT/scripts/install.sh" "$HERE"/leak-guest.sh "$HERE"/lifecycle-guest.sh "$TMP/"
CGO_ENABLED=0 go build -ldflags='-s -w' -o "$TMP/peer" "$HERE/lifecycle-peer.go"
"${CC:-cc}" -Wall -O2 -static -o "$TMP/leakgen" "$HERE/leakgen.c"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-subj /CN=dns.example.org -addext subjectAltName=DNS:dns.example.org \
	-keyout "$TMP/key.pem" -out "$TMP/ca.pem" 2>/dev/null
# DoH stamp with a fixed bootstrap address, no certificate pins.
printf '\002\000\000\000\000\000\000\000\000\01110.77.0.2\000\017dns.example.org\012/dns-query' |
	openssl base64 -A | tr '+/' '-_' | tr -d '=' > "$TMP/stamp"

# Minimal V2Ray protobufs with a second, unused category for the size check.
python3 - "$TMP" <<'PY'
from ipaddress import ip_address
from pathlib import Path
import sys

def varint(n):
    return bytes([n]) if n < 128 else bytes([128 | (n & 127)]) + varint(n >> 7)

def field(i, data):
    return bytes([8*i + 2]) + varint(len(data)) + data

def category(tag, entries):
    return field(1, field(1, tag) + b''.join(field(2, e) for e in entries))

def cidr(ip):
    return field(1, ip_address(ip).packed) + b'\x10\x20'

root = Path(sys.argv[1])
sites = [b'\x08\x02' + field(2, f'site{i}.example.org'.encode()) for i in range(1200)]
(root / 'geosite.dat').write_bytes(category(b'FIXTURE', sites))
pad = category(b'EXTRA', [cidr('192.0.2.1')] * 2200)
for suffix, ip in [('a', '203.0.113.9'), ('b', '198.51.100.77')]:
    (root / f'geoip-{suffix}.dat').write_bytes(category(b'FIXTURE', [cidr(ip)]) + pad)
PY

trap 'vm stop; rm -rf "$TMP"' EXIT
vm start
vm ssh 'set -e; mkdir /tmp/provision; cd /tmp/provision
# downloads.openwrt.org drops connections now and then
retry() { for n in 1 2 3 4 5; do "$@" && return 0; sleep $((n * 5)); done; return 1; }
if command -v apk >/dev/null; then
	retry apk update >/tmp/update.log
	retry apk fetch dnscrypt-proxy2 kmod-nft-socket kmod-nf-socket ucode-mod-socket
	apk add --allow-untrusted ./dnscrypt-proxy2*.apk ./kmod-*.apk
else
	retry opkg update >/tmp/update.log
	retry opkg download dnscrypt-proxy2 ucode-mod-socket
	retry opkg install ./dnscrypt-proxy2*.ipk kmod-nft-socket
fi
# opkg starts the service only after it returns, so an immediate stop would come too early
i=0; while [ $i -lt 10 ] && ! pidof dnscrypt-proxy >/dev/null; do sleep 1; i=$((i+1)); done
/etc/init.d/dnscrypt-proxy stop || :
/etc/init.d/dnscrypt-proxy disable
sleep 2; ! pidof dnscrypt-proxy
command -v dnscrypt-proxy'
vm ssh 'cd /tmp/provision && tar -cf - *' >"$TMP/provision.tar"
send_fixtures() {
	(cd "$TMP" && tar -cf - initial ./*.sh ./*.dat peer leakgen stamp ca.pem key.pem "$@") |
		vm ssh 'tar -C /tmp -xf -'
}
send_fixtures
vm ssh "cat /usr/bin/$CORE" >"$TMP/engine"
vm ssh "cat /tmp/provision/dnscrypt-proxy2*.$EXT" >"$TMP/dnscrypt-proxy2.$EXT"
vm ssh "cat /tmp/provision/ucode-mod-socket*.$EXT" >"$TMP/ucode-mod-socket.$EXT"
sh "$HERE/lifecycle-feed.sh" "$TMP" "$CORE" "$EXT"
tar -C "$TMP" -cf - feed | vm ssh 'mkdir -p /tmp/www && tar -C /tmp/www -xf -'
rc=0
vm ssh "CORE=$CORE sh /tmp/lifecycle-guest.sh" || rc=$?
[ "$rc" -lt 2 ] || exit "$rc"
for file in settings.tar.gz saved managed; do
	vm ssh "cat /tmp/$file" >"$TMP/$file"
done
vm stop

# Restore into a fresh image, retaining the official engines but no resolver.
vm start
vm ssh 'set -e; cd /tmp; tar -xf -
if command -v apk >/dev/null; then apk add --no-network --allow-untrusted ./kmod-*.apk; fi' <"$TMP/provision.tar"
send_fixtures settings.tar.gz saved managed
tar -C "$TMP" -cf - feed | vm ssh 'mkdir -p /tmp/www && tar -C /tmp/www -xf -'
vm ssh "CORE=$CORE RESTORE=1 sh /tmp/lifecycle-guest.sh" || rc=$?
exit "$rc"
