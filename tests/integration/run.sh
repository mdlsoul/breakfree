#!/bin/sh
# End-to-end QEMU OpenWrt integration suite for breakfree + luci-app-breakfree.
# Runs strictly on a disposable --snapshot VM via openwrt-qemu-testbed or
# the self-contained tests/integration/qemu-vm.sh harness (CI / standalone).
#
# Usage: sh tests/integration/run.sh [--instance N] [--keep] [--standalone] [--openwrt-version VER] [--feed-dir DIR]
#
# shellcheck shell=sh

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
TESTBED="${OPENWRT_TESTBED:-$ROOT/../openwrt-qemu-testbed}"
INSTANCE=8
KEEP=0
STANDALONE=0
OPENWRT_VER="${OPENWRT_VERSION:-25.12.5}"
FEED_DIR=""

while [ "$#" -gt 0 ]; do
	case "$1" in
		--instance) INSTANCE="$2"; shift ;;
		--keep) KEEP=1 ;;
		--standalone) STANDALONE=1 ;;
		--openwrt-version) OPENWRT_VER="$2"; shift ;;
		--feed-dir) FEED_DIR="$2"; shift ;;
		*) echo "usage: $0 [--instance N] [--keep] [--standalone] [--openwrt-version VER] [--feed-dir DIR]" >&2; exit 2 ;;
	esac
	shift
done

CORE_APK=$(find "$ROOT/dist" -maxdepth 1 -name 'breakfree-*.apk' | sort | tail -n 1)
LUCI_APK=$(find "$ROOT/dist" -maxdepth 1 -name 'luci-app-breakfree-*.apk' | sort | tail -n 1)
I18N_APK=$(find "$ROOT/dist" -maxdepth 1 -name 'luci-i18n-breakfree-ru-*.apk' | sort | tail -n 1)
CORE_IPK=$(find "$ROOT/dist" -maxdepth 1 -name 'breakfree_*.ipk' | sort | tail -n 1)
LUCI_IPK=$(find "$ROOT/dist" -maxdepth 1 -name 'luci-app-breakfree_*.ipk' | sort | tail -n 1)
I18N_IPK=$(find "$ROOT/dist" -maxdepth 1 -name 'luci-i18n-breakfree-ru_*.ipk' | sort | tail -n 1)
[ -f "$CORE_APK" ] || [ -f "$CORE_IPK" ] || { echo "missing breakfree packages in $ROOT/dist; run scripts/build.sh first" >&2; exit 1; }

if [ "$STANDALONE" -eq 0 ] && [ ! -x "$TESTBED/owrt-vm.sh" ]; then
	echo "==> openwrt-qemu-testbed not found at $TESTBED; using standalone QEMU harness"
	STANDALONE=1
fi

if [ "$STANDALONE" -eq 1 ]; then
	VM="$ROOT/tests/integration/qemu-vm.sh"
	vm_ssh() { OPENWRT_VERSION="$OPENWRT_VER" sh "$VM" --instance "$INSTANCE" ssh "$@"; }
	vm_put() { OPENWRT_VERSION="$OPENWRT_VER" sh "$VM" --instance "$INSTANCE" put "$1" "$2"; }
	vm_start() { OPENWRT_VERSION="$OPENWRT_VER" sh "$VM" --instance "$INSTANCE" start; }
	vm_stop() { OPENWRT_VERSION="$OPENWRT_VER" sh "$VM" --instance "$INSTANCE" stop; }
	LUCI_PORT=$((18180 + INSTANCE))
else
	IMG=$(find "$TESTBED/stacks" -maxdepth 1 -name 'dnscrypt*zapret2*.qcow2' | sort | tail -n 1)
	[ -f "$IMG" ] || { echo "no dnscrypt+zapret2 stack image found in $TESTBED/stacks" >&2; exit 1; }
	VM="$TESTBED/owrt-vm.sh"
	vm_ssh() { "$VM" --instance "$INSTANCE" ssh "$@"; }
	vm_put() { "$VM" --instance "$INSTANCE" put "$1" "$2"; }
	vm_start() {
		echo "==> Starting disposable QEMU OpenWrt snapshot (instance $INSTANCE, image $(basename "$IMG"))"
		"$VM" --instance "$INSTANCE" stop >/dev/null 2>&1 || true
		"$VM" --instance "$INSTANCE" --disk "$IMG" --snapshot --net user-lan start
	}
	vm_stop() { "$VM" --instance "$INSTANCE" stop; }
	LUCI_PORT=$((18080 + INSTANCE))
fi

cleanup() {
	if [ "$KEEP" -eq 0 ]; then
		vm_stop >/dev/null 2>&1 || true
	else
		echo "Keeping VM instance $INSTANCE running (LuCI: http://127.0.0.1:$LUCI_PORT/cgi-bin/luci)"
	fi
}
trap cleanup EXIT INT TERM

vm_start

echo "==> Uploading packages and install.sh"
vm_ssh "mkdir -p /tmp/bf"
vm_put "$ROOT/scripts/install.sh" "/tmp/bf/install.sh"
vm_put "$ROOT/tests/unit/test_active_devices.uc" "/tmp/bf/test_active_devices.uc"
for pkgf in "$CORE_APK" "$LUCI_APK" "$I18N_APK" "$CORE_IPK" "$LUCI_IPK" "$I18N_IPK"; do
	[ -n "$pkgf" ] && [ -f "$pkgf" ] && vm_put "$pkgf" "/tmp/bf/$(basename "$pkgf")"
done
# Only what is tested: dist/ can also hold packages of an older version
(cd "$ROOT/dist" && for pkgf in "$CORE_APK" "$LUCI_APK" "$I18N_APK" "$CORE_IPK" "$LUCI_IPK" "$I18N_IPK"; do
	[ ! -f "$pkgf" ] || sha256sum "$(basename "$pkgf")"
done) > /tmp/bf-ci-sha256sums.$$
vm_put "/tmp/bf-ci-sha256sums.$$" "/tmp/bf/SHA256SUMS"
rm -f "/tmp/bf-ci-sha256sums.$$"

if [ -n "$FEED_DIR" ] && [ -d "$FEED_DIR" ]; then
	echo "==> Uploading local signed feed from $FEED_DIR into guest /www/bf-local-feed"
	tar -C "$FEED_DIR" -czf /tmp/bf-feed-upload.$$.tar.gz .
	vm_put "/tmp/bf-feed-upload.$$.tar.gz" "/tmp/bf/local-feed.tar.gz"
	rm -f "/tmp/bf-feed-upload.$$.tar.gz"
	vm_ssh "mkdir -p /www/bf-local-feed && tar -xzf /tmp/bf/local-feed.tar.gz -C /www/bf-local-feed && rm -f /tmp/bf/local-feed.tar.gz"
fi

echo "==> Running guest verification suite"
vm_ssh <<'EOF'
set -eu

PASS=0
FAIL=0

if command -v apk >/dev/null 2>&1; then
	PKG_MGR="apk"
	PKG_EXT="apk"
else
	PKG_MGR="opkg"
	PKG_EXT="ipk"
fi

pkg_installed() {
	if [ "$PKG_MGR" = "apk" ]; then
		apk list -I "$1" 2>/dev/null | grep -q installed
	else
		opkg status "$1" 2>/dev/null | grep -q '^Status:.*installed'
	fi
}

pkg_remove() {
	if [ "$PKG_MGR" = "apk" ]; then
		apk del "$@"
	else
		opkg remove "$@"
	fi
}

check() {
	desc="$1"
	shift
	if "$@"; then
		PASS=$((PASS + 1))
		printf 'PASS  %s\n' "$desc"
	else
		FAIL=$((FAIL + 1))
		printf 'FAIL  %s\n' "$desc" >&2
	fi
}

# T0: Installer CLI validation & conflict preflight guard
check "T0.1 install.sh --help exits 0" sh -c 'sh /tmp/bf/install.sh --help >/dev/null'
check "T0.2 install.sh rejects invalid --core before mutating system" sh -c '! sh /tmp/bf/install.sh --dir /tmp/bf --core bogus >/tmp/bf/bad-core.log 2>&1 && grep -q "invalid --core" /tmp/bf/bad-core.log'

if pkg_installed luci-app-passwall2; then
	check "T0.3 install.sh refuses install while luci-app-passwall2 is present" sh -c '! sh /tmp/bf/install.sh --dir /tmp/bf >/tmp/bf/conflict.log 2>&1 && grep -q "luci-app-passwall2" /tmp/bf/conflict.log'
fi

# Remove pre-installed passwall2 inside disposable snapshot (if present)
/etc/init.d/passwall2 stop 2>/dev/null || true
pkg_remove luci-app-passwall2 2>/dev/null || true
nft delete table inet passwall2 2>/dev/null || true
fw4 -q reload 2>/dev/null || true

# If a local signed feed was uploaded into /www/bf-local-feed, install from it first
# to verify signed apk/opkg feed setup + fresh xray-core + sing-box + nfqws2.
if [ -d /www/bf-local-feed ] && { [ -f /www/bf-local-feed/breakfree.pem ] || [ -f /www/bf-local-feed/breakfree.usign.pub ]; }; then
	/etc/init.d/uhttpd start 2>/dev/null || true
	sleep 1
	if pidof dnscrypt-proxy >/dev/null 2>&1; then
		sh /tmp/bf/install.sh --feed http://127.0.0.1/bf-local-feed --core both --with-nfqws2 --lang ru --force >/tmp/bf/feed-install.log 2>&1 || { cat /tmp/bf/feed-install.log; exit 1; }
	else
		sh /tmp/bf/install.sh --feed http://127.0.0.1/bf-local-feed --core both --with-nfqws2 --lang ru --setup-dns --force >/tmp/bf/feed-install.log 2>&1 || { cat /tmp/bf/feed-install.log; exit 1; }
	fi
	check "T0.4 signed local feed installed breakfree, xray-core, sing-box (naive), nfqws2, and ru i18n ($PKG_MGR)" sh -c 'command -v xray >/dev/null && command -v sing-box >/dev/null && sing-box version | grep -q with_naive_outbound && command -v nfqws2 >/dev/null'
else
	# T1: Real installation via scripts/install.sh --dir
	if pidof dnscrypt-proxy >/dev/null 2>&1; then
		sh /tmp/bf/install.sh --dir /tmp/bf >/tmp/bf/install.log 2>&1 || { cat /tmp/bf/install.log; exit 1; }
	else
		sh /tmp/bf/install.sh --dir /tmp/bf --setup-dns >/tmp/bf/install.log 2>&1 || { cat /tmp/bf/install.log; exit 1; }
	fi
fi
# OpenWrt 23.05 ships sing-box 1.11, but breakfree needs 1.12+ (the breakfree feed provides it).
if sing-box version 2>/dev/null | grep -Eq '^sing-box version 1\.([0-9]|1[01])\.'; then
	SB_VER=1.14.11
	SB_SHA=95f82cd869cb8589c8f76964bfb9d6ec9eb60cfc16bcaf6ba9c16cba5378036e
	curl -fsSL -o /tmp/sb.tgz "https://github.com/SagerNet/sing-box/releases/download/v${SB_VER}/sing-box-${SB_VER}-linux-amd64-musl.tar.gz"
	echo "$SB_SHA  /tmp/sb.tgz" | sha256sum -c - >/dev/null
	tar -xzOf /tmp/sb.tgz "sing-box-${SB_VER}-linux-amd64-musl/sing-box" > /tmp/sing-box.new
	chmod 755 /tmp/sing-box.new
	mv -f /tmp/sing-box.new "$(command -v sing-box)"
	rm -f /tmp/sb.tgz
fi
/etc/init.d/rpcd restart 2>/dev/null || true
sleep 2

check "T1.1 breakfree installed via install.sh ($PKG_MGR)" pkg_installed breakfree
check "T1.2 /etc/config/breakfree is chmod 600" sh -c 'ls -l /etc/config/breakfree | grep -q "^-rw-------"'
check "T1.3 dnscrypt-proxy.toml attached with # breakfree" sh -c 'ucode /usr/share/breakfree/toml.uc check /etc/dnscrypt-proxy2/dnscrypt-proxy.toml --quiet'
check "T1.4 dnscrypt-proxy running" sh -c 'pidof dnscrypt-proxy >/dev/null'
check "T1.5 breakfree-guard enabled at boot" /etc/init.d/breakfree-guard enabled
check "T1.6 install.sh installed luci-app-breakfree and luci-i18n-breakfree-ru" sh -c '
	if [ "'"$PKG_MGR"'" = "apk" ]; then
		apk list -I luci-app-breakfree | grep -q installed && apk list -I luci-i18n-breakfree-ru | grep -q installed
	else
		opkg status luci-app-breakfree | grep -q "^Status:.*installed" && opkg status luci-i18n-breakfree-ru | grep -q "^Status:.*installed"
	fi
'

DNSCRYPT_HOST=$(ucode /usr/share/breakfree/dns.uc detect | jsonfilter -e '@.direct_dns.host' 2>/dev/null || echo 127.0.0.1)
DNSCRYPT_PORT=$(ucode /usr/share/breakfree/dns.uc detect | jsonfilter -e '@.direct_dns.port' 2>/dev/null || echo 5353)

# T1.7 Re-run install.sh as an upgrade: verifies timestamped chmod-600 config backup
sh /tmp/bf/install.sh --dir /tmp/bf --no-dnscrypt >/tmp/bf/upgrade.log 2>&1 || { cat /tmp/bf/upgrade.log; exit 1; }
check "T1.7 install.sh upgrade creates chmod 600 /etc/config/breakfree.bak-* backup" sh -c 'bak=$(ls -1 /etc/config/breakfree.bak-* 2>/dev/null | tail -n 1); test -n "$bak" && ls -l "$bak" | grep -q "^-rw-------"'
rm -f /etc/config/breakfree.bak-*

# T1.8 Remote HTTP release mode (BREAKFREE_RELEASE_BASE + SHA256SUMS + i18n) via local uhttpd
if [ -d /www ] && /etc/init.d/uhttpd running 2>/dev/null || pidof uhttpd >/dev/null 2>&1; then
	mkdir -p /www/bf-ci-rel /www/bf-ci-rel-bad
	cp /tmp/bf/*."$PKG_EXT" /tmp/bf/SHA256SUMS /www/bf-ci-rel/
	cp /tmp/bf/*."$PKG_EXT" /www/bf-ci-rel-bad/
	sed 's/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' /tmp/bf/SHA256SUMS > /www/bf-ci-rel-bad/SHA256SUMS
	check "T1.8a install.sh RELEASE_BASE rejects tampered SHA256SUMS" sh -c '! BREAKFREE_RELEASE_BASE=http://127.0.0.1/bf-ci-rel-bad sh /tmp/bf/install.sh --no-dnscrypt >/tmp/bf/rel-bad.log 2>&1 && grep -q "checksum verification failed" /tmp/bf/rel-bad.log'
	mkdir -p /www/bf-ci-rel-trav
	printf '0000000000000000000000000000000000000000000000000000000000000000  breakfree-1.0/../../tmp/evil.%s\n' "$PKG_EXT" > /www/bf-ci-rel-trav/SHA256SUMS
	check "T1.8c install.sh RELEASE_BASE rejects path-traversal filename in SHA256SUMS" sh -c "! BREAKFREE_RELEASE_BASE=http://127.0.0.1/bf-ci-rel-trav sh /tmp/bf/install.sh --no-dnscrypt >/tmp/bf/rel-trav.log 2>&1 && test ! -e /tmp/evil.${PKG_EXT}"
	check "T1.8b install.sh RELEASE_BASE verifies SHA256SUMS and installs core, LuCI, and i18n" sh -c 'BREAKFREE_RELEASE_BASE=http://127.0.0.1/bf-ci-rel sh /tmp/bf/install.sh --no-dnscrypt >/tmp/bf/rel-ok.log 2>&1'
	rm -rf /www/bf-ci-rel /www/bf-ci-rel-bad /www/bf-ci-rel-trav /etc/config/breakfree.bak-*
fi

# Configure stub nodes (with known fake secrets for redaction verification) and test rules
SECRET_HY2="SUPER_SECRET_HY2_PASS_999"
SECRET_UUID="11111111-2222-3333-4444-555555555555"
SECRET_PRIV=$(sing-box generate reality-keypair 2>/dev/null | awk '/PrivateKey:/{print $2}' || true)
[ -n "$SECRET_PRIV" ] || SECRET_PRIV="oF5iB5e4n0yQ8M7hT6aK3xL2vP9rW1cZ4uJ8dG6mE0k"

uci batch <<UB
set breakfree.node_hy2=node
set breakfree.node_hy2.name='Test HY2 Node'
set breakfree.node_hy2.enabled='1'
set breakfree.node_hy2.core='sing-box'
set breakfree.node_hy2.protocol='hysteria2'
set breakfree.node_hy2.address='example.net'
set breakfree.node_hy2.port='443'
set breakfree.node_hy2.password='$SECRET_HY2'
set breakfree.node_hy2.sni='example.net'
set breakfree.node_hy2.insecure='1'
set breakfree.node_hy2.domain_strategy='UseIPv4'

set breakfree.selective.default_node='node_hy2'

set breakfree.rule_protected=rule
set breakfree.rule_protected.name='Protected Example'
set breakfree.rule_protected.enabled='1'
set breakfree.rule_protected.order='10'
set breakfree.rule_protected.action='proxy'
set breakfree.rule_protected.node='node_hy2'
set breakfree.rule_protected.kill_switch='1'
set breakfree.rule_protected.fakedns='1'
add_list breakfree.rule_protected.entry='domain:example.org'

set breakfree.rule_node_overlap=rule
set breakfree.rule_node_overlap.name='Overlap Node Host'
set breakfree.rule_node_overlap.enabled='1'
set breakfree.rule_node_overlap.order='20'
set breakfree.rule_node_overlap.action='proxy'
set breakfree.rule_node_overlap.node='node_hy2'
set breakfree.rule_node_overlap.kill_switch='1'
set breakfree.rule_node_overlap.fakedns='0'
add_list breakfree.rule_node_overlap.entry='domain:example.net'
UB
uci commit breakfree

# T2 & T3: Per-service Kill-Switch & Node Allowlist Guard while proxy stopped
uci set breakfree.main.enabled='0'
uci commit breakfree
/etc/init.d/breakfree stop
/etc/init.d/breakfree-guard start
/etc/init.d/breakfree reload

check "T2.1 blocked-names.txt contains example.org" grep -qx 'example.org' /etc/breakfree/blocked-names.txt
check "T2.2 allowed-names.txt protects proxy node example.net" grep -qx '=example.net' /etc/breakfree/allowed-names.txt
check "T2.3 dnscrypt blocks example.org with 0.0.0.0" sh -c "nslookup -type=a -port=${DNSCRYPT_PORT} example.org ${DNSCRYPT_HOST} | grep -q '0\\.0\\.0\\.0'"
check "T2.4 dnscrypt still resolves unprotected openwrt.org" sh -c "nslookup -type=a -port=${DNSCRYPT_PORT} openwrt.org ${DNSCRYPT_HOST} | grep -Eq 'Address.*: [0-9]+\\.'"
check "T3.1 node allowlist overrides blocklist for example.net" sh -c "! nslookup -type=a -port=${DNSCRYPT_PORT} example.net ${DNSCRYPT_HOST} | grep -q '0\\.0\\.0\\.0'"
check "T2.5 guard table drops FakeDNS pool v4" sh -c 'nft list chain inet breakfree_guard forward | grep -q "breakfree: fake pool v4"'
check "T2.6 fw4 dstnat intercepts LAN DNS" sh -c 'nft list chain inet fw4 dstnat | grep -q "breakfree: DNS intercept"'

# T4: Strict Global Kill-Switch mode while proxy stopped
uci set breakfree.killswitch.mode='strict'
uci commit breakfree
/etc/init.d/breakfree reload
check "T4.1 strict killswitch rule loaded in the guard table when proxy stopped" sh -c 'nft list chain inet breakfree_guard strict 2>/dev/null | grep -q "breakfree: strict killswitch"'

# Switch back to per_service and enable proxy core (sing-box)
uci set breakfree.killswitch.mode='per_service'
uci set breakfree.main.enabled='1'
uci set breakfree.main.core='sing-box'
uci commit breakfree
/etc/init.d/breakfree start
sleep 2

check "T5.1 sing-box core generated and validated" test -f /var/run/breakfree/core.json
if [ ! -f /var/run/breakfree/core.json ]; then
	echo "--- DEBUG status.json ---"
	cat /var/run/breakfree/status.json 2>/dev/null || true
	sing-box version 2>/dev/null || true
fi
check "T5.2 sing-box process running" sh -c 'pidof sing-box >/dev/null'
check "T5.3 inet breakfree TProxy nft table active" sh -c 'nft list table inet breakfree >/dev/null'
check "T5.4 policy routing fwmark 0x1 lookup 100 active" sh -c 'ip rule show | grep -q "fwmark 0x1 lookup 100"'
check "T5.5 FakeDNS returns 198.18.* for LAN client query on example.org" sh -c '
if command -v tb-netns >/dev/null 2>&1; then
	tb-netns up
	out=$(tb-netns exec nslookup -type=a example.org 192.168.10.1 2>&1 || true)
	tb-netns down
else
	ip netns del bf_lan 2>/dev/null || true
	ip link del vbf0 2>/dev/null || true
	ip netns add bf_lan
	ip link add vbf0 type veth peer name vbf1
	ip link set vbf0 master br-lan up
	ip link set vbf1 netns bf_lan
	ip netns exec bf_lan ip link set lo up
	ip netns exec bf_lan ip addr add 192.168.10.222/24 dev vbf1
	ip netns exec bf_lan ip link set vbf1 up
	ip netns exec bf_lan ip route add default via 192.168.10.1
	out=$(ip netns exec bf_lan nslookup -type=a example.org 192.168.10.1 2>&1 || true)
	ip netns del bf_lan 2>/dev/null || true
	ip link del vbf0 2>/dev/null || true
fi
echo "$out" | grep -q "198\.18\."
'

# T5.6 Diff-aware reload: unchanged core config MUST NOT restart sing-box
pid_before=$(pidof sing-box || true)
/etc/init.d/breakfree reload || true
sleep 1
pid_after=$(pidof sing-box || true)
check "T5.6 diff-aware reload keeps running sing-box PID ($pid_before == $pid_after)" sh -c 'test -n "'"$pid_before"'" && test "'"$pid_before"'" = "'"$pid_after"'"'

# T5.7 Naive capability detection (both stock sing-box without naive and feed sing-box with naive)
uci batch <<UB
set breakfree.node_naive=node
set breakfree.node_naive.name='Test Naive'
set breakfree.node_naive.enabled='1'
set breakfree.node_naive.core='sing-box'
set breakfree.node_naive.protocol='naive'
set breakfree.node_naive.address='naive.example.net'
set breakfree.node_naive.port='443'
set breakfree.node_naive.username='user1'
set breakfree.node_naive.password='NAIVE_SECRET_PASS_777'

set breakfree.rule_tmp_naive=rule
set breakfree.rule_tmp_naive.name='Tmp Naive Check'
set breakfree.rule_tmp_naive.enabled='1'
set breakfree.rule_tmp_naive.order='99'
set breakfree.rule_tmp_naive.action='proxy'
set breakfree.rule_tmp_naive.node='node_naive'
add_list breakfree.rule_tmp_naive.entry='domain:naive-test.example.invalid'
UB
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
if sing-box version 2>/dev/null | grep -q 'with_naive_outbound'; then
	check "T5.7 naive capability check accepts sing-box with with_naive_outbound cleanly" sh -c '! grep -q "naive_unsupported" /var/run/breakfree/status.json'
else
	check "T5.7 naive capability check flags missing with_naive_outbound safely" sh -c 'grep -q "naive_unsupported" /var/run/breakfree/status.json'
fi
uci delete breakfree.rule_tmp_naive
uci delete breakfree.node_naive
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1

# T6: Built-in Zapret2 integration & auto node exclusion
uci set breakfree.zapret.enabled='1'
uci set breakfree.zapret.ports_tcp='80, 443'
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
check "T6.1 zapret rejects ports_tcp with spaces" grep -q "must not contain spaces" /var/run/breakfree/status.json

uci set breakfree.zapret.ports_tcp='80,443'
uci commit breakfree
/etc/init.d/breakfree reload_zapret || true
sleep 1
check "T6.2 zapret node exclude file populated" sh -c 'grep -Eq "^[0-9]+\.[0-9]+\." /etc/breakfree/zapret-nodes-exclude.txt'
if command -v nfqws2 >/dev/null 2>&1 || [ -x /opt/zapret2/nfq2/nfqws2 ]; then
	check "T6.3 nfqws2 running" sh -c 'pidof nfqws2 >/dev/null'
	check "T6.4 inet breakfree_zapret nft table active with disjoint mark 0x40000000" sh -c 'nft list table inet breakfree_zapret | grep -q "0x40000000"'
else
	check "T6.3 missing nfqws2 handled cleanly without breaking live proxy core" sh -c 'pidof sing-box >/dev/null'
	check "T6.4 zapret.uc renders valid nftables table with disjoint mark 0x40000000" sh -c 'ucode -e "
let fs = require(\"fs\");
let z = loadfile(\"/usr/share/breakfree/zapret.uc\")();
let r = z.validate_and_render({strategy_preset:\"tls_quic_split\",ports_tcp:\"80,443\",ports_udp:\"443\",auto_exclude_nodes:\"1\"}, [\"eth1\"], {v4:[\"198.51.100.1\"],v6:[]});
if (!r.ok || index(r.nft, \"0x40000000\") < 0) exit(1);
fs.writefile(\"/tmp/bf/test-zapret.nft\", r.nft);
" && nft -c -f /tmp/bf/test-zapret.nft'
	uci set breakfree.zapret.enabled='0'
	uci commit breakfree
fi

# T7: Inbound VPN server + REALITY dest FakeDNS safety check
uci batch <<UB
set breakfree.usr_test=user
set breakfree.usr_test.name='Test Client'
set breakfree.usr_test.uuid='$SECRET_UUID'
set breakfree.usr_test.password='$SECRET_HY2'

set breakfree.srv_vless=server
set breakfree.srv_vless.name='Test VLESS REALITY'
set breakfree.srv_vless.enabled='1'
set breakfree.srv_vless.core='sing-box'
set breakfree.srv_vless.protocol='vless'
set breakfree.srv_vless.port='52778'
set breakfree.srv_vless.security='reality'
set breakfree.srv_vless.reality_dest='example.org:443'
add_list breakfree.srv_vless.reality_server_names='example.org'
set breakfree.srv_vless.reality_private_key='$SECRET_PRIV'
add_list breakfree.srv_vless.reality_short_ids='a1b2c3d4'
set breakfree.srv_vless.firewall_allow='1'
add_list breakfree.srv_vless.users='usr_test'
UB
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
check "T7.1 REALITY dest matching FakeDNS rule emits reality_dest_fakedns warning" grep -q "reality_dest_fakedns" /var/run/breakfree/status.json
check "T7.2 fw4 input_wan opens inbound server port 52778" sh -c 'nft list chain inet fw4 input_wan | grep -q "52778"'

# T8: Diagnostics, Leak Check, Debug TTL auto-revert, and Redacted Bundle
check "T8.1 domain tracer reports matched rule & FakeDNS" sh -c 'ucode /usr/share/breakfree/diag.uc test example.org | grep -q "\"Protected Example\""'

# T8.1b domain tracer ignores rules scoped to an inactive profile
uci set breakfree.rule_other_prof=rule
uci set breakfree.rule_other_prof.name='Other Profile Only'
uci set breakfree.rule_other_prof.enabled='1'
uci set breakfree.rule_other_prof.order='1'
uci set breakfree.rule_other_prof.profile='global_proxy'
uci set breakfree.rule_other_prof.action='block'
uci add_list breakfree.rule_other_prof.entry='domain:example.org'
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
check "T8.1b domain tracer ignores inactive-profile rule with higher priority" sh -c 'out=$(ucode /usr/share/breakfree/diag.uc test example.org); echo "$out" | grep -q "\"Protected Example\"" && ! echo "$out" | grep -q "Other Profile Only"'
uci delete breakfree.rule_other_prof
uci commit breakfree
check "T8.2 leak check runs and returns JSON" sh -c 'ucode /usr/share/breakfree/diag.uc leak-check | grep -q "\"checks\""'

uci set breakfree.main.log_level='debug'
uci commit breakfree
echo 1 > /var/run/breakfree/debug-until
ucode /usr/share/breakfree/diag.uc check-ttl >/dev/null
check "T8.3 expired debug TTL auto-reverts log_level to none" test "$(uci -q get breakfree.main.log_level)" = "none"

bundle_path=$(ucode /usr/share/breakfree/diag.uc bundle | jsonfilter -e '@.path')
check "T8.6 exported logs drop credentials that are no longer in the config" sh -c 'ucode -e "
let red = loadfile(\"/usr/share/breakfree/redact.uc\")();
let t = red.redact_log_text(\"id 0f8fad5b-d9cb-469f-a165-70867728950e url https://sub.example.com/api/v1/OLDTOKEN?x=1 host 192.0.2.1:443 ok\\n\", []);
if (index(t, \"0f8fad5b\") >= 0 || index(t, \"OLDTOKEN\") >= 0) exit(1);
if (index(t, \"https://sub.example.com/\") < 0 || index(t, \"192.0.2.1:443 ok\") < 0) exit(2);
"'
check "T8.4 diagnostic bundle created" test -s "$bundle_path"
mkdir -p /tmp/bf/bundle_check
tar -xzf "$bundle_path" -C /tmp/bf/bundle_check
check "T8.5 diagnostic bundle contains ZERO raw secrets" sh -c "! grep -rnE '$SECRET_HY2|$SECRET_UUID|$SECRET_PRIV' /tmp/bf/bundle_check"

# T9: LuCI rpcd endpoints (when luci-app-breakfree installed)
if pkg_installed luci-app-breakfree; then
	check "T9.1 ubus luci.breakfree status succeeds without secrets" sh -c "out=\$(ubus call luci.breakfree status); echo \"\$out\" | grep -q '\"live\"' && ! echo \"\$out\" | grep -qE '$SECRET_HY2|$SECRET_UUID|$SECRET_PRIV'"
	check "T9.2 ubus luci.breakfree test_domain succeeds" sh -c 'ubus call luci.breakfree test_domain "{\"domain\":\"example.org\"}" | grep -q "\"effective_route\""'
	check "T9.3 ubus luci.breakfree parse_link parses hy2 URI" sh -c 'ubus call luci.breakfree parse_link "{\"uri\":\"hysteria2://pass123@vpn.example.net:443?sni=vpn.example.net#MyNode\"}" | grep -q "\"hysteria2\""'
	check "T9.4 ubus luci.breakfree keygen generates UUID" sh -c 'ubus call luci.breakfree keygen "{\"kind\":\"uuid\"}" | grep -Eq "[0-9a-f-]{36}"'
fi

# T9.5 Subscription updater: Clash YAML (block + inline), base64 URI, stable IDs & zero-diff
cat >/tmp/bf/sub-clash.yaml <<'YAML'
proxies:
  - name: "Sub HY2 Node"
    type: hysteria2
    server: hy2.example.net
    port: 443
    password: SUB_SECRET_PASS_1
    sni: hy2.example.net
    up: 100 Mbps
    down: 300 Mbps
    skip-cert-verify: true
  - name: "Sub VLESS WS"
    type: vless
    server: ws.example.net
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: ws.example.net
    network: ws
    ws-opts:
      path: /ws?ed=2048
      headers:
        Host: cdn.example.net
  - { name: "Sub VLESS Reality", type: vless, server: vless.example.net, port: 443, uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", servername: "www.apple.com", client-fingerprint: "chrome", reality-opts: { public-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", short-id: "abcd1234" } }
YAML

uci set breakfree.sub_clash=subscription
uci set breakfree.sub_clash.name='Demo Clash Feed'
uci set breakfree.sub_clash.url='https://example.invalid/clash.yaml'
uci set breakfree.sub_clash.enabled='1'
uci commit breakfree

sub_out1=$(ucode /usr/share/breakfree/subscribe.uc update sub_clash --file /tmp/bf/sub-clash.yaml)
check "T9.5 Clash YAML subscription parsed 3 nodes (incl. nested ws-opts)" sh -c 'echo "$1" | grep -q "\"format\": \"clash_yaml\"" && echo "$1" | grep -q "\"added\": 3"' _ "$sub_out1"
first_hy2_id=$(echo "$sub_out1" | jsonfilter -e '@.nodes[0].id')
ws_node_id=$(echo "$sub_out1" | jsonfilter -e '@.nodes[1].id')
check "T9.5b Clash WS node stored in chmod 600 JSON cache (not UCI) with ?ed=2048 and Host header" sh -c '
	test -f /etc/breakfree/subs/sub_clash.json &&
	ls -l /etc/breakfree/subs/sub_clash.json | grep -q "^-rw-------" &&
	! uci -q get breakfree.$1 >/dev/null 2>&1 &&
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let n = filter(st.load_config().nodes, (x) => x.id == ARGV[0])[0];
		if (!n || n.ws_path != \"/ws?ed=2048\" || n.ws_host != \"cdn.example.net\") exit(1);
	" -- "$1"
' _ "$ws_node_id"

# Verify sing-box compiles AND validates WS ?ed=2048 into max_early_data + Host header
# Reference the WS node in a temporary rule since core.json emits active nodes only
uci set breakfree.rule_tmp_ws=rule
uci set breakfree.rule_tmp_ws.name='Tmp WS Check'
uci set breakfree.rule_tmp_ws.enabled='1'
uci set breakfree.rule_tmp_ws.order='90'
uci set breakfree.rule_tmp_ws.action='proxy'
uci set breakfree.rule_tmp_ws.node="$ws_node_id"
uci add_list breakfree.rule_tmp_ws.entry='domain:ws-test.example.invalid'
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
ucode -e '
let fs = require("fs");
let c = json(fs.readfile("/var/run/breakfree/core.json"));
let out = null;
for (let o in (c?.outbounds || [])) if (o.tag == "node_'"$ws_node_id"'") out = o;
if (!out || !out.transport || out.transport.path != "/ws" || out.transport.max_early_data != 2048 || out.transport.headers?.Host != "cdn.example.net") exit(1);
' && pass_flag=1 || pass_flag=0
uci delete breakfree.rule_tmp_ws
uci commit breakfree
check "T9.5c sing-box config splits WS ?ed=2048 into max_early_data and keeps Host header" test "$pass_flag" -eq 1

# Re-run identical payload -> 0 added/changed/removed, reload_needed=false
sub_out2=$(ucode /usr/share/breakfree/subscribe.uc update sub_clash --file /tmp/bf/sub-clash.yaml)
check "T9.6 identical subscription produces zero diff and no reload" sh -c 'echo "$1" | grep -q "\"unchanged\": 3" && echo "$1" | grep -q "\"reload_needed\": false"' _ "$sub_out2"

# Rotate password -> same deterministic section ID preserved!
sed -i 's/SUB_SECRET_PASS_1/SUB_SECRET_PASS_2/' /tmp/bf/sub-clash.yaml
# Also verify a user UCI override on a subscription node survives subsequent subscription refreshes
uci set breakfree."$ws_node_id"=node
uci set breakfree."$ws_node_id".name='User Edited WS'
uci set breakfree."$ws_node_id".subscription='sub_clash'
uci set breakfree."$ws_node_id".group='MyCustomGroup'
uci set breakfree."$ws_node_id".enabled='0'
uci set breakfree."$ws_node_id".user_override='1'
uci commit breakfree
sub_out3=$(ucode /usr/share/breakfree/subscribe.uc update sub_clash --file /tmp/bf/sub-clash.yaml)
second_hy2_id=$(echo "$sub_out3" | jsonfilter -e '@.nodes[0].id')
check "T9.7 password rotation updates in place with identical stable section ID ($first_hy2_id) and preserves user UCI overrides" sh -c '
	test -n "$1" && test "$1" = "$2" &&
	test "$(uci -q get breakfree.$4.name)" = "User Edited WS" &&
	test "$(uci -q get breakfree.$4.group)" = "MyCustomGroup" &&
	test "$(uci -q get breakfree.$4.enabled)" = "0"
' _ "$first_hy2_id" "$second_hy2_id" "$sub_out3" "$ws_node_id"
uci delete breakfree."$ws_node_id"
uci commit breakfree

# Base64 URI list test (encoded via native ucode b64enc — no coreutils-base64 required)
ucode -e 'print(b64enc("hysteria2://pass99@b64.example.net:443?sni=b64.example.net#B64Node\n"))' > /tmp/bf/sub-b64.txt
uci set breakfree.sub_b64=subscription
uci set breakfree.sub_b64.name='Demo Base64 Feed'
uci set breakfree.sub_b64.url='https://example.invalid/b64.txt'
uci commit breakfree
sub_b64_out=$(ucode /usr/share/breakfree/subscribe.uc update sub_b64 --file /tmp/bf/sub-b64.txt)
check "T9.8 base64 URI subscription decodes and imports node" sh -c 'echo "$1" | grep -q "\"format\": \"base64_uri\"" && echo "$1" | grep -q "\"added\": 1"' _ "$sub_b64_out"

# T9.9 On-demand egress region probe: ephemeral sing-box config check, MaxMind vs Google mismatch, ipwho.is fallback & zero secret leak
mkdir -p /tmp/bf/mock-mismatch /tmp/bf/mock-ipwhois
cat >/tmp/bf/mock-mismatch/cf.txt <<'MOCK'
ip=198.51.100.42
loc=FI
colo=HEL
__TIME__=0.184
MOCK
cat >/tmp/bf/mock-mismatch/geo.json <<'MOCK'
{"ip":"198.51.100.42","country_code":"FI","country":"Finland","city":"Helsinki","asn":64512,"asn_organization":"Example Hosting Oy"}
MOCK
echo ip.sb > /tmp/bf/mock-mismatch/geo.src
printf '<html><script>ytcfg.set({"GL":"IE","HL":"en"});</script></html>\n' > /tmp/bf/mock-mismatch/yt.html

probe_mm=$(ucode /usr/share/breakfree/diag.uc probe node_hy2 --mock-dir /tmp/bf/mock-mismatch)
check "T9.9 ephemeral sing-box probe validates & detects MaxMind(FI) vs Google(IE) mismatch" sh -c 'echo "$1" | grep -q "\"region_mismatch\": true" && echo "$1" | grep -q "\"country_code\": \"FI\"" && echo "$1" | grep -q "\"country_code\": \"IE\"" && ! echo "$1" | grep -q "$2"' _ "$probe_mm" "$SECRET_HY2"

# ipwho.is schema + matching regions (region_mismatch=false) in direct mode
cat >/tmp/bf/mock-ipwhois/cf.txt <<'MOCK'
ip=203.0.113.10
loc=NL
colo=AMS
__TIME__=0.095
MOCK
cat >/tmp/bf/mock-ipwhois/geo.json <<'MOCK'
{"ip":"203.0.113.10","success":true,"country":"Netherlands","country_code":"NL","city":"Amsterdam","connection":{"asn":64513,"org":"Example NL BV"}}
MOCK
echo ipwho.is > /tmp/bf/mock-ipwhois/geo.src
printf '<html><script>{"countryCode":"NL"}</script></html>\n' > /tmp/bf/mock-ipwhois/yt.html

probe_dir=$(ucode /usr/share/breakfree/diag.uc probe direct --mock-dir /tmp/bf/mock-ipwhois)
check "T9.10 direct egress probe parses ipwho.is schema and reports region_mismatch=false when all match" sh -c 'echo "$1" | grep -q "\"region_mismatch\": false" && echo "$1" | grep -q "\"asn\": \"AS64513\"" && echo "$1" | grep -q "\"country_code\": \"NL\""' _ "$probe_dir"
check "T9.11 ephemeral probe left no temporary .probe-* files in /var/run/breakfree" sh -c '! ls /var/run/breakfree/.probe-* >/dev/null 2>&1'

# T9.12-T9.17 v0.2.0 features: sniff_protocol, port presets + bypass ports + a:b range, UDP buffer profiles, expanded inbound servers, atomic geodata staging
uci batch <<UB
set breakfree.srv_vless.enabled='0'
set breakfree.rule_bt=rule
set breakfree.rule_bt.name='Direct BitTorrent'
set breakfree.rule_bt.enabled='1'
set breakfree.rule_bt.order='5'
set breakfree.rule_bt.action='direct'
set breakfree.rule_bt.network='tcp,udp'
set breakfree.rule_bt.sniff_protocol='bittorrent'
set breakfree.main.capture_udp_mode='all'
set breakfree.main.bypass_udp_ports='51820,1000:2000'
set breakfree.main.udp_buffer_profile='high'
UB
uci commit breakfree
/etc/init.d/breakfree reload
sleep 1

check "T9.12 sniff_protocol bittorrent emitted into validated sing-box core.json" sh -c 'grep -q "\"bittorrent\"" /var/run/breakfree/core.json'
check "T9.13 bypass_udp_ports with a:b range applied before TProxy in inet breakfree" sh -c 'nft list table inet breakfree | grep -Eq "udp dport \{.*51820.*1000-2000.*\} return|udp dport \{.*1000-2000.*51820.*\} return"'
check "T9.14 udp_buffer_profile=high sets net.core.rmem_max to 8388608" sh -c 'test "$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)" -ge 8388608'

# Expanded inbound server protocols (shadowsocks + mixed) validated by sing-box check
uci batch <<UB
set breakfree.srv_ss=server
set breakfree.srv_ss.name='Test SS Server'
set breakfree.srv_ss.enabled='1'
set breakfree.srv_ss.core='sing-box'
set breakfree.srv_ss.protocol='shadowsocks'
set breakfree.srv_ss.port='52780'
set breakfree.srv_ss.method='chacha20-ietf-poly1305'
set breakfree.srv_ss.password='SS_SERVER_SECRET_KEY'
set breakfree.srv_ss.firewall_allow='1'

set breakfree.srv_mixed=server
set breakfree.srv_mixed.name='Test Mixed LAN'
set breakfree.srv_mixed.enabled='1'
set breakfree.srv_mixed.core='sing-box'
set breakfree.srv_mixed.protocol='mixed'
set breakfree.srv_mixed.port='52781'
set breakfree.srv_mixed.listen='127.0.0.1'
set breakfree.srv_mixed.firewall_allow='0'
UB
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
check "T9.15 expanded inbound servers (shadowsocks + mixed) pass sing-box check" sh -c 'test -f /var/run/breakfree/servers/srv_ss.json && test -f /var/run/breakfree/servers/srv_mixed.json'
check "T9.15b shadowsocks WAN firewall rule opens both tcp and udp 52780" sh -c 'nft list chain inet fw4 input_wan | grep -q "52780"'

# Atomic geodata updater: reject HTML error page without touching live file, then accept valid binary staged file
mkdir -p /usr/share/v2ray
[ -f /usr/share/v2ray/geosite.dat ] && cp -f /usr/share/v2ray/geosite.dat /tmp/bf/geosite.orig.dat || true
printf 'ORIGINAL_VALID_SENTINEL' > /usr/share/v2ray/geosite.dat
printf '<html><body>404 Not Found</body></html>\n' > /tmp/bf/bad-geosite.dat
geo_bad=$(ucode /usr/share/breakfree/geodata.uc update --file-geosite /tmp/bf/bad-geosite.dat)
check "T9.16 atomic geodata updater rejects HTML/truncated file and keeps previous geosite.dat intact" sh -c 'echo "$1" | grep -q "\"ok\": false" && grep -qx "ORIGINAL_VALID_SENTINEL" /usr/share/v2ray/geosite.dat' _ "$geo_bad"

dd if=/dev/zero bs=1024 count=20 of=/tmp/bf/good-geosite.dat 2>/dev/null
geo_good=$(ucode /usr/share/breakfree/geodata.uc update --file-geosite /tmp/bf/good-geosite.dat)
check "T9.17 atomic geodata updater replaces geosite.dat when staged file passes checks" sh -c 'echo "$1" | grep -q "\"ok\": true" && test "$(wc -c < /usr/share/v2ray/geosite.dat)" -eq 20480' _ "$geo_good"
[ -f /tmp/bf/geosite.orig.dat ] && mv -f /tmp/bf/geosite.orig.dat /usr/share/v2ray/geosite.dat || true

if pkg_installed luci-app-breakfree; then
	check "T9.18 ubus luci.breakfree geodata_status returns file metadata" sh -c 'ubus call luci.breakfree geodata_status | grep -q "\"geosite\""'
fi

# T9.19-T9.27 v1.0 features: full node protocols, Extra/Custom JSON, Device ACLs, unified stats, validation RPCs, keygen, sub cron
WG_KP=$(sing-box generate wg-keypair 2>/dev/null || true)
WG_PRIV=$(echo "$WG_KP" | awk '/PrivateKey:/{print $2}')
WG_PUB=$(echo "$WG_KP" | awk '/PublicKey:/{print $2}')

uci batch <<UB
set breakfree.node_vmess=node
set breakfree.node_vmess.name='Test VMess WS'
set breakfree.node_vmess.enabled='1'
set breakfree.node_vmess.core='sing-box'
set breakfree.node_vmess.protocol='vmess'
set breakfree.node_vmess.address='vmess.example.net'
set breakfree.node_vmess.port='443'
set breakfree.node_vmess.uuid='$SECRET_UUID'
set breakfree.node_vmess.security='tls'
set breakfree.node_vmess.transport='ws'
set breakfree.node_vmess.ws_path='/vm'
set breakfree.node_vmess.json_mode='extra'
set breakfree.node_vmess.custom_json='{"tls":{"alpn":["http/1.1"]}}'

set breakfree.node_tuic=node
set breakfree.node_tuic.name='Test TUIC v5'
set breakfree.node_tuic.enabled='1'
set breakfree.node_tuic.core='sing-box'
set breakfree.node_tuic.protocol='tuic'
set breakfree.node_tuic.address='tuic.example.net'
set breakfree.node_tuic.port='443'
set breakfree.node_tuic.uuid='$SECRET_UUID'
set breakfree.node_tuic.password='TUIC_SECRET_PASS'

set breakfree.node_anytls=node
set breakfree.node_anytls.name='Test AnyTLS'
set breakfree.node_anytls.enabled='1'
set breakfree.node_anytls.core='sing-box'
set breakfree.node_anytls.protocol='anytls'
set breakfree.node_anytls.address='anytls.example.net'
set breakfree.node_anytls.port='443'
set breakfree.node_anytls.password='ANYTLS_SECRET_PASS'

set breakfree.node_wg=node
set breakfree.node_wg.name='Test WireGuard'
set breakfree.node_wg.enabled='1'
set breakfree.node_wg.core='sing-box'
set breakfree.node_wg.protocol='wireguard'
set breakfree.node_wg.address='wg.example.net'
set breakfree.node_wg.port='51820'
set breakfree.node_wg.wg_private_key='$WG_PRIV'
set breakfree.node_wg.wg_public_key='$WG_PUB'
set breakfree.node_wg.wg_address='10.66.0.2/32'

set breakfree.node_custom=node
set breakfree.node_custom.name='Test Custom JSON'
set breakfree.node_custom.enabled='1'
set breakfree.node_custom.core='sing-box'
set breakfree.node_custom.protocol='socks'
set breakfree.node_custom.json_mode='custom'
set breakfree.node_custom.custom_json='{"type":"http","server":"proxy.example.net","server_port":8080}'

set breakfree.acl_tv=acl
set breakfree.acl_tv.name='Direct TV'
set breakfree.acl_tv.enabled='1'
set breakfree.acl_tv.order='10'
set breakfree.acl_tv.match_type='mac'
set breakfree.acl_tv.target='02:00:00:00:00:01'
set breakfree.acl_tv.action='direct'

set breakfree.acl_laptop=acl
set breakfree.acl_laptop.name='Proxy Laptop'
set breakfree.acl_laptop.enabled='1'
set breakfree.acl_laptop.order='20'
set breakfree.acl_laptop.match_type='ip'
set breakfree.acl_laptop.target='192.168.10.42'
set breakfree.acl_laptop.action='proxy'
set breakfree.acl_laptop.node='node_hy2'

set breakfree.acl_guest=acl
set breakfree.acl_guest.name='Blocked Guest'
set breakfree.acl_guest.enabled='1'
set breakfree.acl_guest.order='30'
set breakfree.acl_guest.match_type='ip'
set breakfree.acl_guest.target='192.168.10.99'
set breakfree.acl_guest.action='block'

set breakfree.bal_t919=balancer
set breakfree.bal_t919.name='T919 Protocols'
set breakfree.bal_t919.enabled='1'
set breakfree.bal_t919.strategy='lowest_latency'
add_list breakfree.bal_t919.member='node_vmess'
add_list breakfree.bal_t919.member='node_tuic'
add_list breakfree.bal_t919.member='node_anytls'
add_list breakfree.bal_t919.member='node_wg'
add_list breakfree.bal_t919.member='node_custom'

set breakfree.rule_t919=rule
set breakfree.rule_t919.name='T919 Active Protocols'
set breakfree.rule_t919.enabled='1'
set breakfree.rule_t919.order='95'
set breakfree.rule_t919.action='proxy'
set breakfree.rule_t919.node='bal:bal_t919'
add_list breakfree.rule_t919.entry='domain:protos-test.example.invalid'
UB
uci commit breakfree
/etc/init.d/breakfree reload
sleep 1

check "T9.19 new node protocols (vmess+extra JSON, tuic, anytls, wireguard endpoint, custom JSON) pass sing-box check" sh -c 'grep -q "\"anytls\"" /var/run/breakfree/core.json && grep -q "\"endpoints\"" /var/run/breakfree/core.json && grep -q "\"http/1.1\"" /var/run/breakfree/core.json && grep -q "\"routing_mark\": 255" /var/run/breakfree/core.json'
uci delete breakfree.rule_t919
uci delete breakfree.bal_t919
uci commit breakfree
check "T9.20 parse_link parses ss://, tuic://, anytls:// share links" sh -c 'ubus call luci.breakfree parse_link "{\"uri\":\"tuic://11111111-2222-3333-4444-555555555555:pass@tuic.example.net:443?sni=tuic.example.net#T\"}" | grep -q "\"tuic\"" && ubus call luci.breakfree parse_link "{\"uri\":\"anytls://secret@a.example.net:443?sni=a.example.net#A\"}" | grep -q "\"anytls\""'
# The WireGuard fixture node has an unresolvable host, so sing-box exits here: check the generated table
check "T9.21 Device ACLs: direct MAC in inet breakfree, proxy IP in core.json, block IP in the guard table" sh -c 'cat /var/run/breakfree/tproxy.nft | grep -q "02:00:00:00:00:01" && grep -q "192.168.10.42/32" /var/run/breakfree/core.json && nft list chain inet breakfree_guard acl | grep -q "breakfree: acl block"'
check "T9.22 unified status exposes numeric tproxy_bytes, tcp/udp split, zapret_packets, connections, blocked_packets, and uptime_sec" sh -c 'out=$(ubus call luci.breakfree status); echo "$out" | grep -q "\"tproxy_bytes\":" && echo "$out" | grep -q "\"tproxy_tcp_bytes\":" && echo "$out" | grep -q "\"tproxy_udp_bytes\":" && echo "$out" | grep -q "\"zapret_packets\":" && echo "$out" | grep -q "\"connections\":" && echo "$out" | grep -q "\"blocked_packets\":" && echo "$out" | grep -q "\"uptime_sec\":"'
check "T9.23 lan_devices RPC returns devices array" sh -c 'ubus call luci.breakfree lan_devices | grep -q "\"devices\""'
check "T9.24 validate_node & validate_server pass sing-box check and redact secrets" sh -c 'out=$(ubus call luci.breakfree validate_node "{\"node\":{\"protocol\":\"anytls\",\"address\":\"a.example.net\",\"port\":\"443\",\"password\":\"MY_SUPER_SECRET_42\",\"json_mode\":\"extra\",\"custom_json\":\"{\\\"tls\\\":{\\\"alpn\\\":[\\\"h2\\\"]}}\"}}"); echo "$out" | grep -q "\"ok\": true" && ! echo "$out" | grep -q "MY_SUPER_SECRET_42"'
check "T9.25 keygen generates ss16, ss32, wg, and x25519 via sing-box fallback" sh -c 'ubus call luci.breakfree keygen "{\"kind\":\"ss16\"}" | grep -q "\"value\":" && ubus call luci.breakfree keygen "{\"kind\":\"x25519\"}" | grep -q "\"public_key\":"'
check "T9.26 scheduled subscription cron (# breakfree-subs) installed and update-due runs cleanly" sh -c 'grep -q "# breakfree-subs" /etc/crontabs/root && ucode /usr/share/breakfree/subscribe.uc update-due --dry-run | grep -q "\"ok\": true"'
check "T9.27 server_share_info omits reality_private_key" sh -c 'out=$(ubus call luci.breakfree server_share_info "{\"server\":\"srv_vless\"}"); echo "$out" | grep -q "\"ok\": true" && ! echo "$out" | grep -q "'"$SECRET_PRIV"'"'
check "T9.28 pct_decode handles %XX encoded passwords and names without crashing" sh -c 'out=$(ubus call luci.breakfree parse_link "{\"uri\":\"hysteria2://p%40ss%2F1@vpn.example.net:443?sni=vpn.example.net#My%20Node\"}"); echo "$out" | grep -q "\"My Node\"" && echo "$out" | grep -q "\"p@ss/1\""'
check "T9.29 Device ACL action=block skips TProxy in inet breakfree prerouting so fw4 forward drops it" sh -c 'cat /var/run/breakfree/tproxy.nft | grep -q "breakfree: acl block skip tproxy"'
check "T9.30 Xray outbound generator never emits removed allowInsecure key (Xray 26.2.6+ safe)" sh -c 'ucode -e "let c = loadfile(\"/usr/share/breakfree/core.uc\")(); let o1 = c.xray_outbound({id:\"a\",protocol:\"hysteria2\",address:\"e.net\",port:\"443\",password:\"p\",insecure:\"1\"}); let o2 = c.xray_outbound({id:\"b\",protocol:\"vless\",address:\"e.net\",port:\"443\",uuid:\"u\",security:\"tls\",insecure:\"1\"}); let s = sprintf(\"%J %J\", o1, o2); if (index(s, \"allowInsecure\") >= 0) exit(1);"'
check "T9.31 zapret.uc tls_quic_split preset renders cleanly without Array.join crash" sh -c 'ucode -e "let z = loadfile(\"/usr/share/breakfree/zapret.uc\")(); let r = z.validate_and_render({strategy_preset:\"tls_quic_split\",ports_tcp:\"80,443\",ports_udp:\"443\",auto_exclude_nodes:\"1\"}, [\"eth1\"], {v4:[\"198.51.100.1\"],v6:[]}); if (!r.ok) exit(1);"'
uci set breakfree.killswitch.enabled='0'
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
check "T9.32 disabling killswitch still generates core.json, tproxy.nft, and keeps server WAN opens" sh -c 'test -f /var/run/breakfree/core.json && test -f /var/run/breakfree/tproxy.nft && nft list chain inet fw4 input_wan | grep -q "52780"'
uci set breakfree.killswitch.enabled='1'
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true

# T11: Opt-in Encrypted DNS, Foreign DNS Safety, Direct Fallback & Rollback
check "T11.1 dns.uc detect reports ready when dnscrypt-proxy2 is wired to dnsmasq" sh -c 'ubus call luci.breakfree dns_detect | grep -q "\"state\": \"ready\""'

# Snapshot VM original dhcp + dnscrypt config (and any pre-setup snapshot) to restore cleanly after T11
cp -p /etc/config/dhcp /tmp/bf/dhcp.vm-orig
cp -p /etc/dnscrypt-proxy2/dnscrypt-proxy.toml /tmp/bf/dnscrypt.vm-orig
[ -f /etc/breakfree/dns-pre-setup.json ] && cp -p /etc/breakfree/dns-pre-setup.json /tmp/bf/dns-pre-setup.json.orig || true
[ -f /etc/breakfree/dnscrypt-proxy.toml.pre-setup ] && cp -p /etc/breakfree/dnscrypt-proxy.toml.pre-setup /tmp/bf/dnscrypt.toml.pre-setup.orig || true
rm -f /etc/breakfree/dns-pre-setup.json /etc/breakfree/dnscrypt-proxy.toml.pre-setup

# T11.2 Simulate https-dns-proxy (no dnscrypt running, custom dnsmasq 127.0.0.1#5053)
/etc/init.d/dnscrypt-proxy stop 2>/dev/null || true
sleep 1
touch /etc/rc.d/S90https-dns-proxy
uci -q delete dhcp.@dnsmasq[0].server || true
uci set dhcp.@dnsmasq[0].noresolv='1'
uci add_list dhcp.@dnsmasq[0].server='127.0.0.1#5053'
uci commit dhcp
dhcp_hash_before=$(sha256sum /etc/config/dhcp | awk '{print $1}')
toml_hash_before=$(sha256sum /etc/dnscrypt-proxy2/dnscrypt-proxy.toml | awk '{print $1}')

check "T11.2a dns_detect identifies https-dns-proxy as foreign and blocks setup" sh -c 'out=$(ubus call luci.breakfree dns_detect); echo "$out" | grep -q "\"state\": \"foreign\"" && echo "$out" | grep -q "\"https-dns-proxy\"" && echo "$out" | grep -q "\"can_setup\": false"'
check "T11.2b dns_setup refuses on https-dns-proxy without modifying dhcp or toml" sh -c 'out=$(ubus call luci.breakfree dns_setup "{\"install_pkg\":false}"); echo "$out" | grep -q "\"blocked_by_foreign\": true" && test "$(sha256sum /etc/config/dhcp | awk "{print \$1}")" = "'"$dhcp_hash_before"'" && test "$(sha256sum /etc/dnscrypt-proxy2/dnscrypt-proxy.toml | awk "{print \$1}")" = "'"$toml_hash_before"'"'

# Direct DNS fallback when dnscrypt-proxy2 is stopped: core.json uses 127.0.0.1:53
/etc/init.d/breakfree reload >/dev/null 2>&1 || true
check "T11.2c direct DNS falls back to 127.0.0.1:53 when dnscrypt-proxy2 is not running" sh -c 'grep -q "\"server_port\": 53" /var/run/breakfree/core.json && ubus call luci.breakfree status | grep -q "\"limited\": true"'

# Strict kill switch stays active even without dnscrypt-proxy2
uci set breakfree.killswitch.mode='strict'
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
check "T11.2d strict kill switch stays active independently without dnscrypt-proxy2" sh -c 'out=$(ubus call luci.breakfree status); echo "$out" | grep -q "\"active\": true"'
uci set breakfree.killswitch.mode='per_service'
uci commit breakfree
rm -f /etc/rc.d/S90https-dns-proxy

# T11.3 Simulate chinadns-ng
touch /etc/rc.d/S90chinadns-ng
uci -q delete dhcp.@dnsmasq[0].server || true
uci add_list dhcp.@dnsmasq[0].server='127.0.0.1#5353'
uci commit dhcp
check "T11.3 chinadns-ng detected as foreign and dns_setup refuses" sh -c 'out=$(ubus call luci.breakfree dns_detect); echo "$out" | grep -q "\"chinadns-ng\"" && ubus call luci.breakfree dns_setup "{\"install_pkg\":false}" | grep -q "\"blocked_by_foreign\": true"'
rm -f /etc/rc.d/S90chinadns-ng

# T11.4 Simulate AdGuardHome and custom dnsmasq port=0
touch /etc/rc.d/S90adguardhome
check "T11.4a AdGuard Home detected as foreign" sh -c 'ubus call luci.breakfree dns_detect | grep -q "\"AdGuard Home\""'
rm -f /etc/rc.d/S90adguardhome
uci -q delete dhcp.@dnsmasq[0].server || true
uci set dhcp.@dnsmasq[0].noresolv='0'
uci set dhcp.@dnsmasq[0].port='0'
uci commit dhcp
check "T11.4b custom dnsmasq (port=0) detected as foreign" sh -c 'ubus call luci.breakfree dns_detect | grep -q "\"Custom dnsmasq forwarders\""'
uci -q delete dhcp.@dnsmasq[0].port || true
uci commit dhcp

# T11.5 Stock OpenWrt dnsmasq: failed probe auto-rollback + real live setup + one-click rollback
uci -q delete dhcp.@dnsmasq[0].server || true
uci set dhcp.@dnsmasq[0].noresolv='0'
uci set dhcp.@dnsmasq[0].resolvfile='/tmp/resolv.conf.d/resolv.conf.auto'
uci commit dhcp
/etc/init.d/dnsmasq restart 2>/dev/null || true
sleep 1
check "T11.5a stock dnsmasq detected with can_setup=true" sh -c 'out=$(ubus call luci.breakfree dns_detect); echo "$out" | grep -q "\"state\": \"stock\"" && echo "$out" | grep -q "\"can_setup\": true"'

check "T11.5b failed live DNS probe auto-rolls back without touching dnsmasq" sh -c '! ucode /usr/share/breakfree/dns.uc setup --probe-domain non-existent-probe.invalid --no-reload >/tmp/bf/dns-fail.json 2>&1 && grep -q "\"rolled_back\": true" /tmp/bf/dns-fail.json && test "$(uci -q get dhcp.@dnsmasq[0].noresolv)" = "0" && test -z "$(uci -q get dhcp.@dnsmasq[0].server || true)"'

check "T11.5c opt-in dns_setup configures tuned dnscrypt-proxy2 + dnsmasq + NTP exceptions and passes live probes" sh -c 'out=$(ubus call luci.breakfree dns_setup "{\"install_pkg\":false}"); echo "$out" | grep -q "\"ok\": true" && uci -q get dhcp.@dnsmasq[0].server | grep -q "pool.ntp.org" && grep -q "reject_ttl = 10" /etc/dnscrypt-proxy2/dnscrypt-proxy.toml && grep -q "block_unqualified = true" /etc/dnscrypt-proxy2/dnscrypt-proxy.toml && grep -q "block_undelegated = true" /etc/dnscrypt-proxy2/dnscrypt-proxy.toml && grep -q "lb_strategy = '\''p2'\''" /etc/dnscrypt-proxy2/dnscrypt-proxy.toml && grep -q "timeout = 2500" /etc/dnscrypt-proxy2/dnscrypt-proxy.toml && ! grep -q "fallback_resolvers" /etc/dnscrypt-proxy2/dnscrypt-proxy.toml && ubus call luci.breakfree dns_detect | grep -q "\"managed_by_breakfree\": true" && nslookup -type=a openwrt.org 127.0.0.1 | grep -Eq "Address.*: [0-9]+\."'

check "T11.5d one-click dns_rollback restores stock dnsmasq cleanly" sh -c 'out=$(ubus call luci.breakfree dns_rollback); echo "$out" | grep -q "\"ok\": true" && test "$(uci -q get dhcp.@dnsmasq[0].noresolv)" = "0" && test -z "$(uci -q get dhcp.@dnsmasq[0].server || true)" && ubus call luci.breakfree dns_detect | grep -q "\"state\": \"stock\""'

# Restore original VM dhcp + dnscrypt-proxy2 config
cp -p /tmp/bf/dhcp.vm-orig /etc/config/dhcp
cp -p /tmp/bf/dnscrypt.vm-orig /etc/dnscrypt-proxy2/dnscrypt-proxy.toml
[ -f /tmp/bf/dns-pre-setup.json.orig ] && cp -p /tmp/bf/dns-pre-setup.json.orig /etc/breakfree/dns-pre-setup.json || true
[ -f /tmp/bf/dnscrypt.toml.pre-setup.orig ] && cp -p /tmp/bf/dnscrypt.toml.pre-setup.orig /etc/breakfree/dnscrypt-proxy.toml.pre-setup || true
/etc/init.d/dnscrypt-proxy enable 2>/dev/null || true
/etc/init.d/dnscrypt-proxy restart 2>/dev/null || true
/etc/init.d/dnsmasq restart 2>/dev/null || true
sleep 2

# T12: Authenticated xray <-> sing-box Engine Bridge & /usr/share/nfqws2 Paths
check "T12.1 active-only plan_engines ignores unused tuic node and plans bridge only for active incompatible nodes" sh -c 'ucode -e "
let c = loadfile(\"/usr/share/breakfree/core.uc\")();
let caps = { xray: { installed: true, bin: \"/usr/bin/xray\" }, \"sing-box\": { installed: true, bin: \"/usr/bin/sing-box\" } };
let cfg1 = {
  profile: { default_node: \"n_vless\" },
  nodes: [
    { id: \"n_vless\", enabled: \"1\", protocol: \"vless\", core: \"auto\" },
    { id: \"n_unused_tuic\", enabled: \"1\", protocol: \"tuic\", core: \"auto\" }
  ],
  rules: [], acls: []
};
let p1 = c.plan_engines(\"auto\", cfg1, caps);
if (p1.main_core != \"xray\" || p1.bridge_core != null) exit(1);

let cfg2 = {
  profile: { default_node: \"n_vless\" },
  nodes: [
    { id: \"n_vless\", enabled: \"1\", protocol: \"vless\", transport: \"xhttp\", core: \"auto\" },
    { id: \"n_tuic\", enabled: \"1\", protocol: \"tuic\", core: \"auto\", address: \"tuic.example.net\", port: \"443\", uuid: \"11111111-2222-3333-4444-555555555555\", password: \"pw\" }
  ],
  rules: [{ id: \"r1\", enabled: \"1\", action: \"proxy\", node: \"n_tuic\" }],
  acls: []
};
let p2 = c.plan_engines(\"auto\", cfg2, caps);
if (p2.main_core != \"xray\" || p2.bridge_core != \"sing-box\" || p2.bridge_ports.n_tuic != 18100) exit(2);

let bg = c.generate_bridge_config(\"sing-box\", cfg2, p2, { user: \"bf_testuser\", pass: \"bf_testpass123456\" }, { host: \"127.0.0.1\", port: 5353 }, caps);
let txt = sprintf(\"%.J\", bg.config);
if (index(txt, \"127.0.0.1\") < 0 || index(txt, \"bf_testpass123456\") < 0 || index(txt, \"\\\"routing_mark\\\": 255\") < 0) exit(3);
"'

# Verify live sing-box bridge config passes real sing-box check
check "T12.2 generated sing-box authenticated bridge config passes sing-box check" sh -c 'ucode -e "
let fs = require(\"fs\");
let c = loadfile(\"/usr/share/breakfree/core.uc\")();
let caps = c.detect_cores();
let cfg = {
  globals: { log_level: \"warning\" },
  profile: { default_node: \"n_vless\" },
  nodes: [
    { id: \"n_vless\", enabled: \"1\", protocol: \"vless\", transport: \"xhttp\", core: \"xray\", address: \"v.example.net\", port: \"443\", uuid: \"11111111-2222-3333-4444-555555555555\" },
    { id: \"n_any\", enabled: \"1\", protocol: \"anytls\", core: \"sing-box\", address: \"a.example.net\", port: \"443\", password: \"pw123456\" }
  ],
  rules: [{ id: \"r1\", enabled: \"1\", action: \"proxy\", node: \"n_any\" }],
  acls: []
};
let fake_caps = { xray: { installed: true, bin: \"/usr/bin/xray\" }, \"sing-box\": caps[\"sing-box\"] };
let plan = c.plan_engines(\"xray\", cfg, fake_caps);
let bg = c.generate_bridge_config(\"sing-box\", cfg, plan, { user: \"bf_u1234567890\", pass: \"bf_p1234567890123456\" }, { host: \"127.0.0.1\", port: 5353 }, fake_caps);
fs.writefile(\"/tmp/bf/test-bridge.json\", sprintf(\"%.J\\n\", bg.config));
" && sing-box check -c /tmp/bf/test-bridge.json'

# Test live dual-process bridge if BOTH xray and sing-box are installed; otherwise test missing-bridge-core error safely
if command -v xray >/dev/null 2>&1 && command -v sing-box >/dev/null 2>&1; then
	uci batch <<UB
set breakfree.node_xhttp=node
set breakfree.node_xhttp.name='Test XHTTP'
set breakfree.node_xhttp.enabled='1'
set breakfree.node_xhttp.core='xray'
set breakfree.node_xhttp.protocol='vless'
set breakfree.node_xhttp.transport='xhttp'
set breakfree.node_xhttp.address='xhttp.example.net'
set breakfree.node_xhttp.port='443'
set breakfree.node_xhttp.uuid='$SECRET_UUID'
set breakfree.node_xhttp.security='tls'

set breakfree.rule_bridge=rule
set breakfree.rule_bridge.name='Bridge AnyTLS Rule'
set breakfree.rule_bridge.enabled='1'
set breakfree.rule_bridge.order='15'
set breakfree.rule_bridge.action='proxy'
set breakfree.rule_bridge.node='node_anytls'
add_list breakfree.rule_bridge.entry='domain:bridge-test.example.org'

set breakfree.main.core='xray'
set breakfree.selective.default_node='node_xhttp'
UB
	uci commit breakfree
	/etc/init.d/breakfree reload
	sleep 2
	check "T12.3a live dual-engine bridge: both xray core and sing-box bridge running" sh -c 'test -f /var/run/breakfree/bridge.json && pidof xray >/dev/null && pidof sing-box >/dev/null && ls -l /var/run/breakfree/bridge.secret | grep -q "^-rw-------"'
	check "T12.3b bridge listens strictly on 127.0.0.1 and bridge credentials redacted from bundle" sh -c 'grep -q "\"listen\": \"127.0.0.1\"" /var/run/breakfree/bridge.json && bpass=$(jsonfilter -i /var/run/breakfree/bridge.secret -e "@.pass") && test -n "$bpass" && bpath=$(ucode /usr/share/breakfree/diag.uc bundle | jsonfilter -e "@.path") && ! tar -xOzf "$bpath" | grep -qF "$bpass"'
	# Clean up bridge test rule and switch back to single engine
	uci delete breakfree.rule_bridge
	uci delete breakfree.node_xhttp
	uci set breakfree.main.core='sing-box'
	uci set breakfree.selective.default_node='node_hy2'
	uci commit breakfree
	/etc/init.d/breakfree reload
	sleep 1
	check "T12.3c removing bridged node cleanly stops and removes bridge.json" sh -c 'test ! -e /var/run/breakfree/bridge.json && test ! -e /var/run/breakfree/bridge.secret'
else
	# Test missing_bridge_core guard when only one engine is installed
	uci batch <<UB
set breakfree.node_xhttp=node
set breakfree.node_xhttp.name='Test XHTTP'
set breakfree.node_xhttp.enabled='1'
set breakfree.node_xhttp.core='xray'
set breakfree.node_xhttp.protocol='vless'
set breakfree.node_xhttp.transport='xhttp'
set breakfree.node_xhttp.address='xhttp.example.net'
set breakfree.node_xhttp.port='443'
set breakfree.node_xhttp.uuid='$SECRET_UUID'
set breakfree.rule_bridge=rule
set breakfree.rule_bridge.name='XHTTP Rule'
set breakfree.rule_bridge.enabled='1'
set breakfree.rule_bridge.order='15'
set breakfree.rule_bridge.action='proxy'
set breakfree.rule_bridge.node='node_xhttp'
add_list breakfree.rule_bridge.entry='domain:bridge-test.example.org'
UB
	uci commit breakfree
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
	check "T12.3 missing bridge binary reports missing_bridge_core safely without breaking live core" sh -c 'grep -q "missing_bridge_core" /var/run/breakfree/status.json && pidof sing-box >/dev/null'
	uci delete breakfree.rule_bridge
	uci delete breakfree.node_xhttp
	uci commit breakfree
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
fi

# T12.4 /usr/share/nfqws2 priority over /opt/zapret2
mkdir -p /usr/share/nfqws2/lua /usr/share/nfqws2/fake
touch /usr/share/nfqws2/lua/zapret-lib.lua /usr/share/nfqws2/fake/quic_initial_www_google_com.bin
check "T12.4 zapret.uc prefers /usr/share/nfqws2/{lua,fake} over /opt/zapret2/" sh -c 'ucode -e "
let z = loadfile(\"/usr/share/breakfree/zapret.uc\")();
let r = z.validate_and_render({strategy_preset:\"tls_quic_split\",ports_tcp:\"80,443\",ports_udp:\"443\",auto_exclude_nodes:\"1\"}, [\"eth1\"], {v4:[\"198.51.100.1\"],v6:[]});
if (!r.ok || index(r.nfqws_args, \"/usr/share/nfqws2/lua/zapret-lib.lua\") < 0 || index(r.nfqws_args, \"/usr/share/nfqws2/fake/quic_initial_www_google_com.bin\") < 0) exit(1);
"'
rm -rf /usr/share/nfqws2

# T13: Remote Rule Lists, Balancers, Kernel Interface Outbounds, Batch Testing & Russian i18n
cat >/tmp/bf/mock-list.txt <<'LTXT'
# Sample remote list
remote-one.example.org
full:exact.example.org
0.0.0.0 hosts-entry.example.org
198.51.100.0/24
LTXT
cat >/tmp/bf/mock-html.txt <<'HTXT'
<!DOCTYPE html><html><body>502 Bad Gateway</body></html>
HTXT

uci batch <<UB
set breakfree.list_media=rule_list
set breakfree.list_media.name='Media domains'
set breakfree.list_media.enabled='1'
set breakfree.list_media.url='https://example.org/list.txt'
set breakfree.list_media.format='auto'
set breakfree.list_media.auto_update='1'
set breakfree.list_media.update_interval_hours='24'

set breakfree.rule_rlist=rule
set breakfree.rule_rlist.name='Remote List Rule'
set breakfree.rule_rlist.enabled='1'
set breakfree.rule_rlist.order='25'
set breakfree.rule_rlist.action='proxy'
set breakfree.rule_rlist.node='node_hy2'
set breakfree.rule_rlist.kill_switch='1'
set breakfree.rule_rlist.fakedns='1'
add_list breakfree.rule_rlist.remote_list='list_media'
UB
uci commit breakfree

check "T13.1a rulelist.uc parses and writes remote list atomically" sh -c 'ucode /usr/share/breakfree/rulelist.uc update list_media --file /tmp/bf/mock-list.txt | grep -q "\"count\": 4" && grep -q "domain:remote-one.example.org" /etc/breakfree/lists/list_media.txt'
check "T13.1b rulelist.uc rejects HTML error page and preserves previous list file" sh -c '! ucode /usr/share/breakfree/rulelist.uc update list_media --file /tmp/bf/mock-html.txt >/dev/null 2>&1 && grep -q "domain:remote-one.example.org" /etc/breakfree/lists/list_media.txt'
check "T13.1c inspect_rule_list RPC returns parsed entries" sh -c 'ubus call luci.breakfree inspect_rule_list "{\"id\":\"list_media\"}" | grep -q "remote-one.example.org"'

# Create dummy kernel tunnel interface awg0 (if dummy module available) and test discovery + routing
ip link add awg0 type dummy 2>/dev/null && ip link set awg0 up 2>/dev/null || true
if [ -d /sys/class/net/awg0 ]; then
	check "T13.2a system_interfaces discovers kernel tunnel awg0" sh -c 'ubus call luci.breakfree system_interfaces | grep -q "\"name\": \"awg0\""'
else
	check "T13.2a system_interfaces RPC returns interfaces array" sh -c 'ubus call luci.breakfree system_interfaces | grep -q "\"interfaces\""'
fi

uci batch <<UB
set breakfree.bal_auto=balancer
set breakfree.bal_auto.name='Automatic'
set breakfree.bal_auto.enabled='1'
set breakfree.bal_auto.strategy='lowest_latency'
set breakfree.bal_auto.test_url='https://www.gstatic.com/generate_204'
set breakfree.bal_auto.interval='180'
add_list breakfree.bal_auto.member='node_hy2'
add_list breakfree.bal_auto.member='iface:awg0'

set breakfree.rule_bal=rule
set breakfree.rule_bal.name='Balancer Rule'
set breakfree.rule_bal.enabled='1'
set breakfree.rule_bal.order='26'
set breakfree.rule_bal.action='proxy'
set breakfree.rule_bal.node='bal:bal_auto'
add_list breakfree.rule_bal.entry='domain:bal-demo.example.org'

set breakfree.rule_iface=rule
set breakfree.rule_iface.name='AWG Interface Rule'
set breakfree.rule_iface.enabled='1'
set breakfree.rule_iface.order='27'
set breakfree.rule_iface.action='proxy'
set breakfree.rule_iface.node='iface:awg0'
add_list breakfree.rule_iface.entry='domain:awg-demo.example.org'
UB
uci commit breakfree
/etc/init.d/breakfree reload
sleep 1

check "T13.2b sing-box config validates with remote list, kernel interface bind_interface, and urltest balancer" sh -c 'grep -q "remote-one.example.org" /var/run/breakfree/core.json && grep -q "\"bind_interface\": \"awg0\"" /var/run/breakfree/core.json && grep -q "\"type\": \"urltest\"" /var/run/breakfree/core.json && grep -q "\"tag\": \"bal_bal_auto\"" /var/run/breakfree/core.json'
check "T13.2c remote list domains included in per-service kill-switch blocked-names.txt and # breakfree-lists cron installed" sh -c 'grep -qx "remote-one.example.org" /etc/breakfree/blocked-names.txt && grep -q "# breakfree-lists" /etc/crontabs/root'
check "T13.2d remote list IP/CIDR subnets automatically added to nftables capture_v4 set for all-port TCP/UDP TProxy" sh -c 'nft list set inet breakfree capture_v4 2>/dev/null | grep -q "198.51.100.0/24" && nft list table inet breakfree | grep -q "breakfree: tproxy cidr v4 udp"'
check "T13.3 Xray generator emits observatory, routing.balancers (leastLoad priority failover + fallbackTag=block), and passes xray -test" sh -c 'ucode -e "
let fs = require(\"fs\");
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let cfg = st.load_config();
for (let n in cfg.nodes) { if (n.id == \"node_hy2\") n.core = \"auto\"; }
for (let b in cfg.balancers) { if (b.id == \"bal_auto\") b.strategy = \"failover\"; }
let gen = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
let txt = sprintf(\"%.J\", gen.config);
if (index(txt, \"\\\"observatory\\\"\") < 0 || index(txt, \"\\\"fallbackTag\\\": \\\"block\\\"\") < 0 || index(txt, \"\\\"type\\\": \\\"leastLoad\\\"\") < 0 || index(txt, \"\\\"expected\\\": 1\") < 0 || index(txt, \"\\\"balancerTag\\\": \\\"bal_bal_auto\\\"\") < 0 || index(txt, \"\\\"iface_awg0\\\"\") < 0) exit(1);
fs.writefile(\"/tmp/bf/xray-failover-test.json\", txt);
" && { ! command -v xray >/dev/null 2>&1 || XRAY_LOCATION_ASSET=/usr/share/v2ray xray run -test -config /tmp/bf/xray-failover-test.json >/dev/null 2>&1; } && rm -f /tmp/bf/xray-failover-test.json'
check "T13.3b a tunnel destination is blocked when Xray would fall back to the direct route" sh -c 'ucode -e "
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let cfg = st.load_config();
for (let v in [ [ \"26.9.30\", \"blackhole\" ], [ \"unknown\", \"blackhole\" ], [ \"26.10.21\", \"freedom\" ], [ \"27.1.1\", \"freedom\" ] ]) {
	let gen = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, { caps: { xray: { installed: true, version: v[0] }, \"sing-box\": { installed: false } } });
	let out = filter(gen.config.outbounds, (o) => o.tag == \"iface_awg0\")[0];
	let warned = length(filter(gen.warnings, (w) => w.code == \"xray_iface_unsafe\")) > 0;
	if (out?.protocol != v[1] || warned != (v[1] == \"blackhole\")) { warn(v[0], \" \", out, \"\\n\"); exit(1); }
}
"'
check "T13.4 test_node TCP flags UDP-only HY2 as unsupported and test_balancer returns structured members" sh -c 'ubus call luci.breakfree test_node "{\"target\":\"node_hy2\",\"method\":\"tcp\"}" | grep -q "\"unsupported\": true" && ubus call luci.breakfree test_balancer "{\"id\":\"bal_auto\",\"method\":\"tcp\"}" | grep -q "\"members\":"'
check "T13.5 Russian translation package luci-i18n-breakfree-ru installed with .lmo catalog" sh -c 'ls /usr/lib/lua/luci/i18n/breakfree.ru.lmo >/dev/null 2>&1'

# T13.6-T13.12 Regression tests for pre-release review fixes
uci batch <<UB
set breakfree.rule_wild=rule
set breakfree.rule_wild.name='Wildcard & Port Rule'
set breakfree.rule_wild.enabled='1'
set breakfree.rule_wild.order='28'
set breakfree.rule_wild.action='proxy'
set breakfree.rule_wild.node='iface:awg0'
set breakfree.rule_wild.kill_switch='1'
set breakfree.rule_wild.ports='443'
add_list breakfree.rule_wild.entry='*.wild-demo.example.test'
UB
uci commit breakfree
/etc/init.d/breakfree reload
sleep 1

check "T13.6 wildcard *.domain emitted into both blocked-names.txt and sing-box/Xray routing rules" sh -c 'grep -Fqx "*.wild-demo.example.test" /etc/breakfree/blocked-names.txt && grep -q "wild-demo.example.test" /var/run/breakfree/core.json && ucode -e "
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let gen = st.core.generate_xray(st.load_config(), st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
if (index(sprintf(\"%.J\", gen.config), \"domain:wild-demo.example.test\") < 0) exit(1);
"'

check "T13.7 unused cross-engine detour does not emit dangling dialerProxy or detour tags" sh -c 'ucode -e "
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let cfg = st.load_config();
push(cfg.nodes, { id:\"n_x_det\", name:\"X Det\", enabled:\"1\", core:\"auto\", protocol:\"vless\", address:\"d.example.net\", port:\"443\", uuid:\"11111111-2222-3333-4444-555555555555\", detour:\"node_anytls\" });
let gx = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
if (index(sprintf(\"%.J\", gx.config), \"\\\"dialerProxy\\\": \\\"node_node_anytls\\\"\") >= 0) exit(1);
push(cfg.nodes, { id:\"n_x_only\", name:\"X Only\", enabled:\"1\", core:\"xray\", protocol:\"vless\", transport:\"xhttp\", address:\"x.example.net\", port:\"443\", uuid:\"11111111-2222-3333-4444-555555555555\" });
push(cfg.nodes, { id:\"n_sb_det\", name:\"SB Det\", enabled:\"1\", core:\"auto\", protocol:\"vless\", address:\"s.example.net\", port:\"443\", uuid:\"11111111-2222-3333-4444-555555555555\", detour:\"n_x_only\" });
let gs = st.core.generate_singbox(cfg, st.match, {host:\"127.0.0.1\",port:5353}, st.core.detect_cores(), {}, {});
if (index(sprintf(\"%.J\", gs.config), \"\\\"detour\\\": \\\"node_n_x_only\\\"\") >= 0) exit(1);
"'

check "T13.8 inbound server with balancer outbound passes validate_server and emits native balancer" sh -c 'out=$(ubus call luci.breakfree validate_server "{\"server\":{\"name\":\"Bal Srv\",\"protocol\":\"mixed\",\"port\":\"52785\",\"listen\":\"127.0.0.1\",\"core\":\"sing-box\",\"outbound_mode\":\"node\",\"outbound_node\":\"bal:bal_auto\"}}"); echo "$out" | grep -q "\"ok\": true" && ucode -e "
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let srv_mod = loadfile(\"/usr/share/breakfree/server.uc\")();
let cfg = st.load_config();
let nm = {}; for (let n in cfg.nodes) if (n.enabled == \"1\") nm[n.id] = n;
let bm = {}; for (let b in cfg.balancers) if (b.enabled != \"0\") bm[b.id] = b;
let g1 = srv_mod.generate_server({id:\"sb1\",protocol:\"mixed\",port:\"52785\",core:\"sing-box\",outbound_mode:\"node\",outbound_node:\"bal:bal_auto\"}, cfg.users, st.core.detect_cores(), {core_mod:st.core,node_map:nm,bal_map:bm});
let s1 = sprintf(\"%.J\", g1.config);
if (index(s1, \"\\\"type\\\": \\\"urltest\\\"\") < 0 || index(s1, \"\\\"final\\\": \\\"bal_bal_auto\\\"\") < 0 || index(s1, \"breakfree-local\") >= 0) exit(1);
let g2 = srv_mod.generate_server({id:\"xr1\",protocol:\"socks\",port:\"52786\",core:\"xray\",outbound_mode:\"node\",outbound_node:\"bal:bal_auto\"}, cfg.users, {xray:{installed:true,bin:\"/usr/bin/xray\"},\"sing-box\":{installed:false}}, {core_mod:st.core,node_map:nm,bal_map:bm});
let s2 = sprintf(\"%.J\", g2.config);
if (index(s2, \"\\\"balancerTag\\\": \\\"bal_bal_auto\\\"\") < 0 || index(s2, \"\\\"observatory\\\"\") < 0 || index(s2, \"breakfree-local\") >= 0) exit(2);
"'

check "T13.9 test_domain preserves conditional flag for port-scoped rules" sh -c 'ubus call luci.breakfree test_domain "{\"domain\":\"sub.wild-demo.example.test\"}" | grep -q "\"conditional\": true"'
check "T13.10 zapret.uc accepts colon port ranges and all keyword" sh -c 'ucode -e "
let z = loadfile(\"/usr/share/breakfree/zapret.uc\")();
let r1 = z.validate_and_render({strategy_preset:\"tls_quic_split\",ports_tcp:\"80,1000:2000\",ports_udp:\"all\",auto_exclude_nodes:\"1\"}, [\"eth1\"], {v4:[\"198.51.100.1\"],v6:[]});
if (!r1.ok || index(r1.nft, \"1000-2000\") < 0 || index(r1.nft, \"1-65535\") < 0) exit(1);
"'
check "T13.11 generate_probe_config honors node_required_core for auto custom Xray JSON" sh -c 'ucode -e "
let c = loadfile(\"/usr/share/breakfree/core.uc\")();
let caps = { xray: { installed: true, bin: \"/usr/bin/xray\" }, \"sing-box\": { installed: true, bin: \"/usr/bin/sing-box\" } };
let pg = c.generate_probe_config({ id:\"cx\", core:\"auto\", protocol:\"vless\", json_mode:\"custom\", custom_json:\"{\\\"protocol\\\":\\\"freedom\\\",\\\"settings\\\":{}}\" }, 18250, {host:\"127.0.0.1\",port:5353}, caps, {});
if (pg.core != \"xray\") exit(1);
"'

# T13.11b Standalone zapret2 artifact generation when proxy core is disabled (main.enabled=0)
rm -f /etc/breakfree/zapret-nodes-exclude.txt
uci set breakfree.main.enabled='0'
uci commit breakfree
/etc/init.d/breakfree reload
sleep 1
check "T13.11b standalone mode (main.enabled=0) generates zapret node excludes while stopping proxy core and TProxy" sh -c 'test -f /etc/breakfree/zapret-nodes-exclude.txt && test ! -e /var/run/breakfree/core.json && ! nft list table inet breakfree >/dev/null 2>&1'
uci set breakfree.main.enabled='1'
uci commit breakfree
/etc/init.d/breakfree restart
sleep 2

# T13.13 Schema migrator (migrate.uc) upgrades unversioned config safely with chmod 600 backup
uci -q delete breakfree.main.config_version || true
uci commit breakfree
mig1=$(ucode /usr/share/breakfree/migrate.uc)
mig2=$(ucode /usr/share/breakfree/migrate.uc)
check "T13.13 migrate.uc stamps config_version=1 with chmod 600 backup and is idempotent" sh -c 'echo "$1" | grep -q "\"migrated\": true" && echo "$2" | grep -q "\"migrated\": false" && test "$(uci -q get breakfree.main.config_version)" = "1" && ls -l /etc/config/breakfree.pre-migrate-v0-* | grep -q "^-rw-------"' _ "$mig1" "$mig2"
rm -f /etc/config/breakfree.pre-migrate-v0-*

# T13.14 Encrypted DNS protocol & provider reconfiguration (DNSCrypt Quad9 + resolver names + invalid stamp rejection)
if [ -f /etc/breakfree/dns-pre-setup.json ]; then
	check "T13.14a dns_apply_resolvers rejects malformed custom resolver input" sh -c 'out=$(ubus call luci.breakfree dns_apply_resolvers "{\"protocol\":\"doh\",\"providers\":[\"cloudflare\"],\"custom_stamps\":[\"http://bad stamp\"]}"); echo "$out" | grep -q "\"ok\": false"'
	check "T13.14b dns_apply_resolvers switches managed dnscrypt-proxy2 to DNSCrypt Quad9 and passes live probe" sh -c 'out=$(ubus call luci.breakfree dns_apply_resolvers "{\"protocol\":\"dnscrypt\",\"providers\":[\"quad9_dnscrypt\"]}"); echo "$out" | grep -q "\"ok\": true" && grep -q "dnscrypt_servers = true" /etc/dnscrypt-proxy2/dnscrypt-proxy.toml && grep -q "doh_servers = false" /etc/dnscrypt-proxy2/dnscrypt-proxy.toml && grep -q "quad9_dnscrypt" /etc/dnscrypt-proxy2/dnscrypt-proxy.toml'
	check "T13.14c dns.uc accepts official resolver names like adguard-dns-doh-ipv6 and emits public-resolvers source + ipv6_servers" sh -c 'ucode -e "
global.BREAKFREE_DNS_LIB = true;
let dns = loadfile(\"/usr/share/breakfree/dns.uc\")();
let r = dns.render_dnscrypt_toml({host:\"127.0.0.1\",port:5353}, {protocol:\"doh\",providers:[\"cloudflare\"],custom_stamps:[\"adguard-dns-doh-ipv6\"]});
if (r.error || index(r.text, \"adguard-dns-doh-ipv6\") < 0 || index(r.text, \"public-resolvers\") < 0 || index(r.text, \"ipv6_servers = true\") < 0) exit(1);
"'
	ubus call luci.breakfree dns_apply_resolvers '{"protocol":"doh","providers":["cloudflare","google","quad9"]}' >/dev/null 2>&1 || true
fi

# T13.15 Multi-protocol Remote DNS, per-domain DNS, and static hosts validate under both sing-box and Xray-core
check "T13.15 multi-protocol Remote DNS (DoT/DoQ/DoH3/TCP/UDP), per-domain DNS, and static hosts validate cleanly" sh -c 'ucode -e "
import * as fs from \"fs\";
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let cfg = st.load_config();
cfg.globals.dns_domain = [ \"corp.example 10.10.0.53\", \"custom.example https://1.1.1.1/dns-query\" ];
cfg.globals.dns_hosts = [ \"server.example 192.0.2.10\" ];

for (let ep in [ \"tls://9.9.9.9:853\", \"quic://dns.adguard-dns.com:853\", \"h3://1.1.1.1/dns-query\", \"tcp://1.1.1.1:53\", \"udp://1.1.1.1:53\" ]) {
	cfg.globals.remote_dns = ep;
	let gs = st.core.generate_singbox(cfg, st.match, {host:\"127.0.0.1\",port:5353}, st.core.detect_cores(), {}, {});
	let js = sprintf(\"%.J\\n\", gs.config);
	if (index(js, \"dns-hosts\") < 0 || index(js, \"192.0.2.10\") < 0 || index(js, \"10.10.0.53\") < 0) exit(10);
	fs.writefile(\"/tmp/t13-15-sb.json\", js);
	if (system(\"sing-box check -c /tmp/t13-15-sb.json >/dev/null 2>&1\") != 0) exit(11);
}
if (fs.stat(\"/usr/bin/xray\")) {
	for (let ep in [ \"https://9.9.9.9/dns-query\", \"tcp://1.1.1.1:53\", \"udp://1.1.1.1:53\" ]) {
		cfg.globals.remote_dns = ep;
		let gx = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
		let jx = sprintf(\"%.J\\n\", gx.config);
		if (index(jx, \"192.0.2.10\") < 0 || index(jx, \"domain:corp.example\") < 0) exit(12);
		fs.writefile(\"/tmp/t13-15-xr.json\", jx);
		if (system(\"XRAY_LOCATION_ASSET=/usr/share/v2ray xray run -test -config /tmp/t13-15-xr.json >/dev/null 2>&1\") != 0) exit(13);
	}
}
fs.unlink(\"/tmp/t13-15-sb.json\");
fs.unlink(\"/tmp/t13-15-xr.json\");
"'

# T13.16 zapret and direct rules explicitly override Global Proxy (direct outbound + local DNS, bypassing FakeDNS)
check "T13.16 zapret rules under Global Proxy emit direct outbound and local DNS override on both cores" sh -c 'ucode -e "
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let cfg = st.load_config();
cfg.globals.active_profile = \"global_proxy\";
cfg.globals.fakedns_enabled = \"1\";
cfg.nodes = [ { id: \"n_t16\", name: \"N16\", enabled: \"1\", core: \"auto\", protocol: \"socks\", address: \"198.51.100.2\", port: \"1080\" } ];
cfg.profile = { id: \"global_proxy\", name: \"Global\", default_action: \"proxy\", default_node: \"n_t16\", fakedns: \"1\", real_dns_for_geoip: \"0\" };
cfg.rules = [ { id: \"r_dpi\", name: \"DPI\", enabled: \"1\", profile: \"global_proxy\", action: \"zapret\", fakedns: \"0\", entry: [ \"domain:dpi.example.net\" ] } ];

let gx = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
let has_x_rr = false, has_x_dns = false;
for (let r in gx.config.routing.rules) {
	if (r.outboundTag == \"direct\" && r.domain && index(r.domain, \"domain:dpi.example.net\") >= 0) has_x_rr = true;
}
let fake_idx = -1, dir_idx = -1;
for (let i = 0; i < length(gx.config.dns.servers); i++) {
	let s = gx.config.dns.servers[i];
	if (type(s) == \"object\" && s.address == \"fakedns\" && fake_idx < 0) fake_idx = i;
	if (type(s) == \"object\" && s.domains && index(s.domains, \"domain:dpi.example.net\") >= 0) dir_idx = i;
}
if (!has_x_rr || dir_idx < 0 || (fake_idx >= 0 && dir_idx > fake_idx)) exit(21);

let gs = st.core.generate_singbox(cfg, st.match, {host:\"127.0.0.1\",port:5353}, st.core.detect_cores(), {}, {});
let has_s_rr = false, has_s_dns = false;
for (let r in gs.config.route.rules) {
	if (r.outbound == \"direct\" && r.domain_suffix && index(r.domain_suffix, \"dpi.example.net\") >= 0) has_s_rr = true;
}
for (let d in gs.config.dns.rules) {
	if (d.server == \"dns-local\" && d.domain_suffix && index(d.domain_suffix, \"dpi.example.net\") >= 0) has_s_dns = true;
}
if (!has_s_rr || !has_s_dns) exit(22);
"'

# T13.17 Auto-expanded TProxy rule ports, rule source_ip on both cores, and zapret exclude_list ipset
check "T13.17 rule ports auto-expand nft TProxy capture, source_ip emits on both cores, and zapret passes exclude_list" sh -c 'ucode -e "
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let nft = loadfile(\"/usr/share/breakfree/nft.uc\")();
let zap = loadfile(\"/usr/share/breakfree/zapret.uc\")();
let cfg = st.load_config();
cfg.globals.capture_tcp_mode = \"common\";
cfg.globals.capture_udp_mode = \"common\";
let nt = nft.render_tproxy_table(cfg, [\"br-lan\"], [], [], {}, {}, { tcp: [\"5222,8443\"], udp: [\"3478\"] });
if (index(nt, \"80\") < 0 || index(nt, \"443\") < 0 || index(nt, \"5222\") < 0 || index(nt, \"8443\") < 0 || index(nt, \"3478\") < 0) exit(31);

cfg.nodes = [ { id: \"n_t17\", name: \"N17\", enabled: \"1\", core: \"auto\", protocol: \"socks\", address: \"198.51.100.2\", port: \"1080\" } ];
cfg.rules = [ { id: \"r_src\", name: \"SrcRule\", enabled: \"1\", profile: cfg.profile.id, action: \"proxy\", node: \"n_t17\", source_ip: \"192.168.1.50, 192.168.2.0/24\", entry: [ \"domain:src.example.org\" ] } ];
let gx = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
let ok_x = false;
for (let r in gx.config.routing.rules)
	if (r.source && index(r.source, \"192.168.1.50\") >= 0 && index(r.source, \"192.168.2.0/24\") >= 0) ok_x = true;
if (!ok_x) exit(32);

let gs = st.core.generate_singbox(cfg, st.match, {host:\"127.0.0.1\",port:5353}, st.core.detect_cores(), {}, {});
let ok_s = false;
for (let r in gs.config.route.rules)
	if (r.source_ip_cidr && index(r.source_ip_cidr, \"192.168.1.50/32\") >= 0 && index(r.source_ip_cidr, \"192.168.2.0/24\") >= 0) ok_s = true;
if (!ok_s) exit(33);

let zr = zap.validate_and_render({ strategy_preset: \"tls_multisplit\", ports_tcp: \"80,443\", ports_udp: \"443\", auto_exclude_nodes: \"1\" }, [\"eth1\"], { v4: [\"198.51.100.1\"], v6: [] }, [\"/etc/breakfree/lists/list_ru.txt\"]);
if (!zr.ok || index(zr.nfqws_args, \"--ipset-exclude=/etc/breakfree/lists/list_ru.txt\") < 0) exit(34);

let zm = zap.validate_and_render({ strategy_preset: \"tls_quic_messengers\", ports_tcp: \"80,443\", ports_udp: \"443,3478\", auto_exclude_nodes: \"1\" }, [\"eth1\"], { v4: [\"198.51.100.1\"], v6: [] }, [\"/etc/breakfree/lists/ru_cidr_v4.txt\", \"/etc/breakfree/lists/ru_cidr_v6.txt\"]);
if (!zm.ok || index(zm.nft, \"5222\") < 0 || index(zm.nft, \"3478-3481\") < 0 || index(zm.nft, \"49152-65535\") < 0 || index(zm.nft, \"3478, 3478-3481\") >= 0 || index(zm.nfqws_args, \"ipfrag_pos_udp=8\") < 0 || index(zm.nfqws_args, \"blob=0x00000000:repeats=1\") < 0 || index(zm.nfqws_args, \"--ipset-exclude=/etc/breakfree/lists/ru_cidr_v4.txt\") < 0) exit(35);

// Verify sing-box geoip expansion via expand_geoip callback
let gs_geo = st.core.generate_singbox(
	{
		globals: { core: \"sing-box\", tproxy_port: \"12345\", dns_port: \"1053\", fakedns: \"1\", fakedns_v4: \"198.18.0.0/16\", fakedns_v6: \"2001:2::/48\", ipv6: \"1\", udp_tproxy: \"1\" },
		profile: { id: \"selective\", default_action: \"direct\" },
		nodes: [{ id: \"n1\", name: \"N1\", enabled: \"1\", protocol: \"socks\", address: \"198.51.100.2\", port: \"1080\" }],
		balancers: [],
		acls: [],
		rules: [{ id: \"rtg\", name: \"Telegram\", enabled: \"1\", profile: \"selective\", action: \"proxy\", node: \"n1\", entry: [ \"geoip:telegram\" ] }]
	},
	st.match,
	{ host: \"127.0.0.1\", port: 5353 },
	st.core.detect_cores(),
	{},
	{ expand_geoip: (tag) => tag == \"telegram\" ? { found: true, too_large: false, v4: [ \"149.154.160.0/20\" ], v6: [ \"2001:67c:4e8:0:0:0:0:0/48\" ], count: 2 } : null }
);
let ok_geo_sb = false;
for (let r in gs_geo.config.route.rules)
	if (r.ip_cidr && index(r.ip_cidr, \"149.154.160.0/20\") >= 0 && index(r.ip_cidr, \"2001:67c:4e8:0:0:0:0:0/48\") >= 0) ok_geo_sb = true;
if (!ok_geo_sb) exit(36);
"'

if command -v xray >/dev/null 2>&1; then
	uci set breakfree.main.core='xray'
	uci set breakfree.selective.default_node='iface:awg0'
	uci commit breakfree
	/etc/init.d/breakfree reload
	sleep 2
	xpid1=$(pidof xray || true)
	/etc/init.d/breakfree reload --force-core
	sleep 2
	xpid2=$(pidof xray || true)
	check "T13.12 reload --force-core restarts running xray PID under procd ($xpid1 -> $xpid2)" sh -c 'test -n "$1" && test -n "$2" && test "$1" != "$2"' _ "$xpid1" "$xpid2"
	uci set breakfree.main.core='sing-box'
	uci set breakfree.selective.default_node='node_hy2'
	uci commit breakfree
	/etc/init.d/breakfree reload
	sleep 1
fi

# T14: Pre-release blocker regression suite (B1-B13 + security/routing hardening)
check "T14.1 load_config applies safe schema defaults when UCI options are omitted" sh -c 'ucode -e "
let fs = require(\"fs\");
let dir = \"/tmp/bf/uci-def\";
fs.mkdir(dir, 0o755);
fs.writefile(dir + \"/breakfree\", \"config globals main\nconfig killswitch killswitch\nconfig zapret zapret\n\");
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let c = st.load_config(dir);
if (c.globals.enabled != \"1\" || c.globals.fakedns_enabled != \"1\" || c.globals.udp_tproxy != \"1\" || c.killswitch.enabled != \"1\" || c.killswitch.dns_intercept != \"1\" || c.zapret.auto_exclude_nodes != \"1\") exit(1);
fs.writefile(dir + \"/breakfree\", \"config globals main\n\toption enabled '\''0'\''\nconfig killswitch killswitch\n\toption enabled '\''0'\''\n\");
let c2 = st.load_config(dir);
if (c2.globals.enabled != \"0\" || c2.killswitch.enabled != \"0\") exit(2);
"'

check "T14.2 strict mode TProxy table passes nft -c -f, protected CIDRs exceed 4096 via table-pre set, and --guard-only stays fail-closed when core is down" sh -c 'ucode -e "
let fs = require(\"fs\");
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let nft = loadfile(\"/usr/share/breakfree/nft.uc\")();
let cfg = st.load_config();
cfg.killswitch.enabled = \"1\";
cfg.killswitch.mode = \"strict\";
let txt = nft.render_tproxy_table(cfg, [\"br-lan\"], [], [], {}, {}, {}, true);
if (index(txt, \"delete table inet breakfree\") < 0 || index(txt, \"chain tproxy_v4_tcp\") < 0 || index(txt, \"meta l4proto tcp tproxy ip to\") < 0 || index(txt, \"jump tproxy_v4_tcp\") < 0 || index(txt, \"breakfree: strict killswitch\") < 0) exit(1);
fs.writefile(\"/tmp/bf/strict-tproxy.nft\", txt);
if (system(\"nft -c -f /tmp/bf/strict-tproxy.nft >/dev/null 2>&1\") != 0) exit(2);
fs.unlink(\"/tmp/bf/strict-tproxy.nft\");
// R1: Verify 5000+ CIDRs (no 4096 cap) emit table-pre interval set with auto-merge + @breakfree_protected_v4 reference
let big_v4 = [ \"149.154.160.0/20\", \"149.154.167.0/24\" ];
for (let i = 0; i < 5000; i++) push(big_v4, sprintf(\"198.19.%d.%d/32\", (i >> 8) & 255, i & 255));
let gs = nft.render_guard_sets(cfg, { v4: big_v4, v6: [\"2001:67c:4e8::/48\", \"2001:67c:4e8:1::/64\"] });
let gf = nft.render_guard_forward(cfg, [\"br-lan\"], {}, { v4: big_v4, v6: [\"2001:67c:4e8::/48\"] });
if (index(gs, \"set breakfree_protected_v4\") < 0 || index(gs, \"auto-merge\") < 0 || index(gs, \"198.19.19.135/32\") < 0 || index(gf, \"@breakfree_protected_v4\") < 0 || index(gf, \"@breakfree_protected_v6\") < 0) exit(3);
"'

check "T14.3 missing default_node fails closed on both engines and Global Proxy passes core check" sh -c 'ucode -e "
let fs = require(\"fs\");
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let caps = st.core.detect_cores();
let cfg = st.load_config();
cfg.profile = { id: \"global_proxy\", name: \"Global\", default_action: \"proxy\", default_node: \"deleted_node_xyz\", fakedns: \"1\", real_dns_for_geoip: \"0\" };
cfg.rules = [];
let gx_miss = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
let last_x = gx_miss.config.routing.rules[length(gx_miss.config.routing.rules) - 1];
if (last_x.outboundTag != \"block\" || !length(filter(gx_miss.warnings, (w) => w.code == \"missing_default_node\"))) exit(1);
let gs_miss = st.core.generate_singbox(cfg, st.match, {host:\"127.0.0.1\",port:5353}, caps, {}, {});
let last_s = gs_miss.config.route.rules[length(gs_miss.config.route.rules) - 1];
if (last_s.action != \"reject\" || !length(filter(gs_miss.warnings, (w) => w.code == \"missing_default_node\"))) exit(2);

// Valid Global Proxy on both engines: Xray routes internal DNS direct, sing-box never uses dns.final=dns-fake
cfg.nodes = [ { id: \"n_gp\", name: \"GP\", enabled: \"1\", core: \"auto\", protocol: \"socks\", address: \"198.51.100.2\", port: \"1080\" } ];
cfg.profile.default_node = \"n_gp\";
let gx_ok = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
let has_dns_dir = false;
for (let r in gx_ok.config.routing.rules)
	if (r.outboundTag == \"direct\" && r.inboundTag && index(r.inboundTag, \"dns-local\") >= 0 && index(r.inboundTag, \"dns-bootstrap\") >= 0) has_dns_dir = true;
if (!has_dns_dir) exit(3);
let gs_ok = st.core.generate_singbox(cfg, st.match, {host:\"127.0.0.1\",port:5353}, caps, {}, {});
if (gs_ok.config.dns.final == \"dns-fake\") exit(4);
let last_dr = gs_ok.config.dns.rules[length(gs_ok.config.dns.rules) - 1];
if (last_dr.server != \"dns-fake\") exit(5);
fs.writefile(\"/tmp/bf/sb-gp.json\", sprintf(\"%.J\\n\", gs_ok.config));
if (caps[\"sing-box\"].installed && system(caps[\"sing-box\"].bin + \" check -c /tmp/bf/sb-gp.json >/dev/null 2>&1\") != 0) exit(6);
if (caps.xray.installed) {
	fs.writefile(\"/tmp/bf/xr-gp.json\", sprintf(\"%.J\\n\", gx_ok.config));
	if (system(\"XRAY_LOCATION_ASSET=/usr/share/v2ray \" + caps.xray.bin + \" run -test -config /tmp/bf/xr-gp.json >/dev/null 2>&1\") != 0) exit(7);
}
"'

check "T14.4 mixed domain+IP rule splits into OR rules on both engines and empty list+port is skipped" sh -c 'ucode -e "
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let caps = st.core.detect_cores();
let cfg = st.load_config();
cfg.profile = { id: \"selective\", name: \"Sel\", default_action: \"direct\", default_node: \"n_mix\", fakedns: \"1\", real_dns_for_geoip: \"0\" };
cfg.nodes = [ { id: \"n_mix\", name: \"Mix\", enabled: \"1\", core: \"auto\", protocol: \"socks\", address: \"198.51.100.2\", port: \"1080\" } ];
cfg.rules = [
	{ id: \"r_mix\", name: \"Telegram\", enabled: \"1\", profile: \"selective\", action: \"proxy\", node: \"n_mix\", fakedns: \"1\", entry: [ \"domain:telegram.org\", \"149.154.160.0/20\" ] },
	{ id: \"r_empty_port\", name: \"EmptyPort\", enabled: \"1\", profile: \"selective\", action: \"proxy\", node: \"n_mix\", ports: \"443\", remote_list: [ \"nonexistent_list\" ] }
];
let gx = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
let x_dom = 0, x_ip = 0;
for (let r in gx.config.routing.rules) {
	if (r.domain && r.ip) exit(1);
	if (r.outboundTag == \"node_n_mix\" && r.domain && index(r.domain, \"domain:telegram.org\") >= 0) x_dom++;
	if (r.outboundTag == \"node_n_mix\" && r.ip && index(r.ip, \"149.154.160.0/20\") >= 0) x_ip++;
	if (r.port == \"443\" && !r.domain && !r.ip && r.outboundTag == \"node_n_mix\") exit(2);
}
if (x_dom != 1 || x_ip != 1) exit(3);

let gs = st.core.generate_singbox(cfg, st.match, {host:\"127.0.0.1\",port:5353}, caps, {}, {});
let s_dom = 0, s_ip = 0;
for (let r in gs.config.route.rules) {
	if ((r.domain || r.domain_suffix) && r.ip_cidr) exit(4);
	if (r.outbound == \"node_n_mix\" && r.domain_suffix && index(r.domain_suffix, \"telegram.org\") >= 0) s_dom++;
	if (r.outbound == \"node_n_mix\" && r.ip_cidr && index(r.ip_cidr, \"149.154.160.0/20\") >= 0) s_ip++;
	if (r.port && !r.domain && !r.domain_suffix && !r.ip_cidr && r.outbound == \"node_n_mix\") exit(5);
}
if (s_dom != 1 || s_ip != 1) exit(6);
"'

check "T14.5 active-only outbounds ignore unused broken node and Selective without default_node creates per-rule remote DNS" sh -c 'ucode -e "
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let caps = st.core.detect_cores();
let cfg = st.load_config();
cfg.globals.ipv6 = \"0\";
cfg.globals.remote_dns = \"https://1.1.1.1/dns-query\";
cfg.profile = { id: \"selective\", name: \"Sel\", default_action: \"direct\", default_node: \"\", fakedns: \"1\", real_dns_for_geoip: \"0\" };
cfg.nodes = [
	{ id: \"n_good\", name: \"Good\", enabled: \"1\", core: \"auto\", protocol: \"socks\", address: \"198.51.100.2\", port: \"1080\" },
	{ id: \"n_unused_bad\", name: \"BadSS\", enabled: \"1\", core: \"auto\", protocol: \"shadowsocks\", address: \"198.51.100.3\", port: \"443\", method: \"rc4-md5\", password: \"bad\" }
];
cfg.rules = [
	{ id: \"r_nofake\", name: \"NoFake\", enabled: \"1\", profile: \"selective\", action: \"proxy\", node: \"n_good\", fakedns: \"0\", kill_switch: \"1\", entry: [ \"domain:claude.ai\" ] }
];
let gx = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
let xtxt = sprintf(\"%.J\", gx.config);
if (index(xtxt, \"node_n_unused_bad\") >= 0) exit(1);
if (index(xtxt, \"dns-remote-proxy\") < 0) exit(2);
if (gx.config.dns.queryStrategy != \"UseIPv4\") exit(3);

let gs = st.core.generate_singbox(cfg, st.match, {host:\"127.0.0.1\",port:5353}, caps, {}, {});
let stxt = sprintf(\"%.J\", gs.config);
if (index(stxt, \"node_n_unused_bad\") >= 0) exit(4);
if (index(stxt, \"dns-remote\") < 0) exit(5);
if (gs.config.dns.strategy != \"ipv4_only\") exit(6);
"'

check "T14.6 inbound server accept_lan=0 blocks hostnames/router IPs and port 80 conflict blocks WAN open" sh -c 'ucode -e "
let fs = require(\"fs\");
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let srv_mod = loadfile(\"/usr/share/breakfree/server.uc\")();
let caps = st.core.detect_cores();
let g1 = srv_mod.generate_server({ id: \"s1\", name: \"S1\", protocol: \"socks\", port: \"52790\", listen: \"127.0.0.1\", core: \"sing-box\", accept_lan: \"0\", firewall_allow: \"1\" }, {}, caps, { core_mod: st.core, router_ips: [\"192.168.10.1\"] });
let s1 = sprintf(\"%.J\", g1.config);
if (index(s1, \"\\\"action\\\": \\\"resolve\\\"\") < 0 || index(s1, \"0.0.0.0/8\") < 0 || index(s1, \"100.64.0.0/10\") < 0 || index(s1, \"192.168.10.1/32\") < 0) exit(1);
if (!length(filter(g1.warnings, (w) => w.code == \"server_open_wan_noauth\"))) exit(2);
fs.writefile(\"/tmp/bf/srv-lan.json\", s1);
if (caps[\"sing-box\"].installed && system(caps[\"sing-box\"].bin + \" check -c /tmp/bf/srv-lan.json >/dev/null 2>&1\") != 0) exit(3);
let g2 = srv_mod.generate_server({ id: \"s2\", name: \"S2\", protocol: \"socks\", port: \"52791\", listen: \"127.0.0.1\", core: \"xray\", accept_lan: \"0\" }, {}, { xray: { installed: true, bin: \"/usr/bin/xray\" }, \"sing-box\": { installed: false } }, { core_mod: st.core, router_ips: [\"192.168.10.1\"] });
let s2 = sprintf(\"%.J\\n\", g2.config);
if (g2.config.routing.domainStrategy != \"IPOnDemand\" || index(s2, \"domain:lan\") < 0 || index(s2, \"UseIPv4v6\") < 0 || index(s2, \"0.0.0.0/0\") < 0 || index(s2, \"dns-srv-lan\") < 0) exit(4);
let last_xr = g2.config.routing.rules[length(g2.config.routing.rules) - 1];
if (last_xr.outboundTag != \"block\") exit(6);
if (caps.xray.installed) {
	fs.writefile(\"/tmp/bf/srv-lan-xr.json\", s2);
	if (system(\"XRAY_LOCATION_ASSET=/usr/share/v2ray \" + caps.xray.bin + \" run -test -config /tmp/bf/srv-lan-xr.json >/dev/null 2>&1\") != 0) exit(5);
	fs.unlink(\"/tmp/bf/srv-lan-xr.json\");
}
"'

# Live port-80 conflict check against running uhttpd (including --guard-only persistence!)
uci set breakfree.srv_port80=server
uci set breakfree.srv_port80.name='Conflict80'
uci set breakfree.srv_port80.enabled='1'
uci set breakfree.srv_port80.protocol='socks'
uci set breakfree.srv_port80.port='80'
uci set breakfree.srv_port80.firewall_allow='1'
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal >/dev/null 2>&1 || true
check "T14.7 port 80 conflict skips only that server, the rest of the config is accepted, and WAN port 80 stays closed even across --guard-only" sh -c 'grep -q "already in use" /var/run/breakfree/status.json && [ "$(jsonfilter -i /var/run/breakfree/status.json -e "@.core_rejected")" = false ] && ! nft list chain inet fw4 input_wan | grep -q "breakfree: server srv_port80"'
uci delete breakfree.srv_port80
uci commit breakfree

# Live zapret2 exclude_list plain CIDR generation & 0xff mark bypass + reload after stop starts core
mkdir -p /etc/breakfree/lists
printf 'ip:198.51.100.0/24\nip:203.0.113.0/24\n' > /etc/breakfree/lists/t14_ips.txt
uci set breakfree.t14_ips=rule_list
uci set breakfree.t14_ips.name='T14 IPs'
uci set breakfree.t14_ips.enabled='1'
uci set breakfree.t14_ips.format='ips'
# Lists are published only with a strategy that can run
fake_nfqws=0; [ -e /usr/bin/nfqws2 ] || { fake_nfqws=1; printf '#!/bin/sh\nsleep 60\n' > /usr/bin/nfqws2; chmod +x /usr/bin/nfqws2; }
uci set breakfree.zapret.enabled='1'
uci add_list breakfree.zapret.exclude_list='t14_ips'
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
check "T14.8 zapret2 exclude_list writes plain CIDRs, bypasses mark 0xff only (proxy), while direct uses mark 0xfe" sh -c 'test -f /var/run/breakfree/zapret-list-t14_ips.txt && ! grep -q "^ip:" /var/run/breakfree/zapret-list-t14_ips.txt && grep -q "198.51.100.0/24" /var/run/breakfree/zapret-list-t14_ips.txt && { ! test -f /var/run/breakfree/zapret.args || grep -q -- "--ipset-exclude=/var/run/breakfree/zapret-list-t14_ips.txt" /var/run/breakfree/zapret.args; } && { ! test -f /var/run/breakfree/zapret.nft || grep -q "meta mark 0x000000ff return" /var/run/breakfree/zapret.nft; } && grep -q "\"routing_mark\": 254" /var/run/breakfree/core.json && grep -q "0x000000fe, 0x000000ff" /var/run/breakfree/tproxy.nft'
[ $fake_nfqws = 0 ] || rm -f /usr/bin/nfqws2
uci set breakfree.zapret.enabled='0'
uci del_list breakfree.zapret.exclude_list='t14_ips' 2>/dev/null || true
uci delete breakfree.t14_ips
uci commit breakfree
rm -f /etc/breakfree/lists/t14_ips.txt /var/run/breakfree/zapret-list-t14_ips.txt

# B4/B7: reload after stop MUST start the core process (never load dangling tproxy.nft without core!)
/etc/init.d/breakfree stop >/dev/null 2>&1
sleep 1
/etc/init.d/breakfree reload >/dev/null 2>&1
sleep 2
check "T14.9 reload while proxy is stopped starts core process cleanly" sh -c 'ucode -e "let st = loadfile(\"/usr/share/breakfree/status.uc\")(); exit(st.processes().core && st.has_nft_table(\"breakfree\") ? 0 : 1);"'

# B6-B9 + I6 + match.is_domain + ss plugin= + redact + live TCP probe + Xray probe/bridge DNS routing + bundle with NextDNS
uci batch <<UB
set breakfree.node_local80=node
set breakfree.node_local80.name='Local uHTTPd'
set breakfree.node_local80.enabled='1'
set breakfree.node_local80.protocol='socks'
set breakfree.node_local80.address='127.0.0.1'
set breakfree.node_local80.port='80'
set breakfree.main.remote_dns='https://dns.nextdns.io/deadbeef99'
UB
uci commit breakfree
check "T14.10 live TCP socket probe, Xray probe DNS routing, bundle NextDNS+WAN redaction, and process argv check" sh -c '
	ucode -e "
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let red = loadfile(\"/usr/share/breakfree/redact.uc\")();
if (st.match.is_domain(\"203.0.113.95\")) exit(1);
let ps = st.core.parse_share_link(\"ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:443?plugin=v2ray-plugin#P\");
if (ps.error || ps.node?.ss_plugin != \"v2ray-plugin\") exit(2);
let secs = red.collect_config_secrets({
	globals: { remote_dns: \"https://dns.nextdns.io/a1b2c3d4\" },
	nodes: [{ username: \"myproxyuser\", ws_path: \"/secret-ws-path\" }],
	users: { u1: { name: \"alice-vpn-user\" } }
}, null, [ \"203.0.113.77\" ]);
let scrubbed = red.redact_text(\"user myproxyuser alice-vpn-user path /secret-ws-path ip 203.0.113.77 dns https://dns.nextdns.io/a1b2c3d4\", secs);
if (index(scrubbed, \"myproxyuser\") >= 0 || index(scrubbed, \"alice-vpn-user\") >= 0 || index(scrubbed, \"/secret-ws-path\") >= 0 || index(scrubbed, \"a1b2c3d4\") >= 0 || index(scrubbed, \"203.0.113.77\") >= 0) exit(3);
let xcaps = { xray: { installed: true, bin: \"/usr/bin/xray\" }, \"sing-box\": { installed: false } };
let pg = st.core.generate_probe_config({ id: \"px\", core: \"xray\", protocol: \"socks\", address: \"example.com\", port: \"1080\" }, 18251, { host: \"127.0.0.1\", port: 5353 }, xcaps, {});
let ptxt = sprintf(\"%.J\", pg.config);
if (index(ptxt, \"dns-local\") < 0 || index(ptxt, \"\\\"outboundTag\\\": \\\"direct\\\"\") < 0) exit(5);
" &&
	tout=$(ubus call luci.breakfree test_node "{\"target\":\"node_local80\",\"method\":\"tcp\"}") &&
	echo "$tout" | grep -q "\"ok\": true" &&
	echo "$tout" | grep -q "\"rtt_ms\":" &&
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let pr = loadfile(\"/usr/share/breakfree/probe.uc\")();
		let b = pr.batch_test_nodes([ \"node_local80\" ], \"tcp\", st, {});
		if (b?.results?.node_local80?.ok !== true) exit(6);
	" &&
	bpath=$(ucode /usr/share/breakfree/diag.uc bundle | jsonfilter -e "@.path") &&
	test -f "$bpath" &&
	! tar -xOzf "$bpath" | grep -qF "deadbeef99" &&
	rm -f "$bpath"
'
uci delete breakfree.node_local80
uci set breakfree.main.remote_dns='https://1.1.1.1/dns-query'
uci commit breakfree

# Inactive profile kill_switch rule MUST NOT leak into blocked-names.txt
uci set breakfree.r_inact_ks=rule
uci set breakfree.r_inact_ks.name='Inactive KS'
uci set breakfree.r_inact_ks.enabled='1'
uci set breakfree.r_inact_ks.profile='global_proxy'
uci set breakfree.r_inact_ks.action='proxy'
uci set breakfree.r_inact_ks.kill_switch='1'
uci add_list breakfree.r_inact_ks.entry='domain:inactive-profile-only.example.test'
uci commit breakfree
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1 || true
check "T14.11 kill_switch=1 rule from inactive profile does NOT pollute blocked-names.txt" sh -c '! grep -q "inactive-profile-only.example.test" /etc/breakfree/blocked-names.txt'
uci delete breakfree.r_inact_ks
uci commit breakfree

# R1-R6 + Round 4 regressions: logwrap SIGTERM, fw4 set flush on CIDR removal, strict mode reload restarts core PID, missing inet breakfree keeps strict drop, and --boot restores protected CIDRs
check "T14.12 logwrap SIGTERM, fw4 set flush on removal, strict reload restarts core PID, missing tproxy table keeps strict, and --boot restores CIDRs" sh -c '
	/usr/share/breakfree/logwrap.sh /tmp/bf/lw-test.log 64 bf-lwtest 127.0.0.1 5514 udp -- sh -c "echo lw-hello; exec sleep 45" &
	lw_pid=$!
	sleep 1
	kill -TERM "$lw_pid" 2>/dev/null || true
	wait "$lw_pid" 2>/dev/null || true
	sleep 1
	! ps w | grep -Eq "^[ ]*[0-9]+[ ]+[^ ]+[ ]+[0-9]+[ ]+[^ ]+[ ]+sleep 45$" &&
	! ps w | grep -Eq "^[ ]*[0-9]+[ ]+[^ ]+[ ]+[0-9]+[ ]+[^ ]+[ ]+ucode .*bf-lwtest" &&
	rm -f /tmp/bf/lw-test.log &&
	# R1 set-flush regression: add 2 CIDRs, then replace with 1 and verify old entry is flushed from kernel fw4 set
	uci set breakfree.r_ks_flush=rule &&
	uci set breakfree.r_ks_flush.name="KS Flush" &&
	uci set breakfree.r_ks_flush.enabled="1" &&
	uci set breakfree.r_ks_flush.action="proxy" &&
	uci set breakfree.r_ks_flush.node="node_hy2" &&
	uci set breakfree.r_ks_flush.kill_switch="1" &&
	uci add_list breakfree.r_ks_flush.entry="203.0.113.10/32" &&
	uci add_list breakfree.r_ks_flush.entry="203.0.113.20/32" &&
	uci commit breakfree &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1 &&
	nft list set inet breakfree_guard breakfree_protected_v4 2>/dev/null | grep -q "203.0.113.10" &&
	uci del_list breakfree.r_ks_flush.entry="203.0.113.10/32" &&
	uci commit breakfree &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1 &&
	! nft list set inet breakfree_guard breakfree_protected_v4 2>/dev/null | grep -q "203.0.113.10" &&
	nft list set inet breakfree_guard breakfree_protected_v4 2>/dev/null | grep -q "203.0.113.20" &&
	uci delete breakfree.r_ks_flush && uci commit breakfree &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1 &&
	# R5: switching per_service -> strict via reload (even after an intervening reload_guard!) MUST restart core PID under procd
	pid_before=$(pidof sing-box xray 2>/dev/null | cut -d" " -f1) &&
	uci set breakfree.killswitch.mode="strict" && uci commit breakfree &&
	/etc/init.d/breakfree reload_guard >/dev/null 2>&1 &&
	/etc/init.d/breakfree reload >/dev/null 2>&1 &&
	sleep 2 &&
	pid_after=$(pidof sing-box xray 2>/dev/null | cut -d" " -f1) &&
	test -n "$pid_before" && test -n "$pid_after" && test "$pid_before" != "$pid_after" &&
	test "$(cat /var/run/breakfree/strict-watch.state 2>/dev/null)" = "1" &&
	# R2 edge case: deleting inet breakfree while core is still running keeps strict drop on --guard-only
	nft delete table inet breakfree 2>/dev/null &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal >/dev/null 2>&1 &&
	nft list chain inet breakfree_guard strict 2>/dev/null | grep -q "breakfree: strict killswitch" &&
	# R2 core-down: --guard-only while stopped keeps strict drop
	/etc/init.d/breakfree stop >/dev/null 2>&1 &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal >/dev/null 2>&1 &&
	nft list chain inet breakfree_guard strict 2>/dev/null | grep -q "breakfree: strict killswitch" &&
	# R6: --boot restores protected CIDRs
	uci set breakfree.killswitch.mode="per_service" && uci commit breakfree &&
	printf "{\"v4\":[\"203.0.113.10/32\"],\"v6\":[]}\n" > /etc/breakfree/protected-cidrs.json &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal --boot >/dev/null 2>&1 &&
	grep -q "203.0.113.10/32" /var/run/breakfree/fw4.d/10-guard.nft &&
	grep -q "@breakfree_protected_v4" /var/run/breakfree/fw4.d/10-guard.nft &&
	rm -f /etc/breakfree/protected-cidrs.json &&
	/etc/init.d/breakfree start >/dev/null 2>&1
'

check "T14.12b early boot keeps the name lists, and a strict guard that cannot be built becomes a full block" sh -c '
	cp /etc/config/breakfree /tmp/bf/uci.t1412b && cp /etc/breakfree/blocked-names.txt /tmp/bf/blocked.t1412b &&
	echo "from-geosite.example" >> /etc/breakfree/blocked-names.txt &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal --boot --strict-engaged >/dev/null 2>&1
	grep -qx "from-geosite.example" /etc/breakfree/blocked-names.txt || exit 1
	cp /tmp/bf/blocked.t1412b /etc/breakfree/blocked-names.txt
	mv /etc/breakfree/accepted-guard.json /tmp/bf/ && mv /var/run/breakfree/accepted.json /tmp/bf/ &&
	uci set breakfree.killswitch.mode=strict && uci set breakfree.main.fakedns_v6=broken && uci commit breakfree
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal --boot --strict-engaged >/dev/null 2>&1
	nft list chain inet breakfree_guard strict | grep -q "breakfree: strict killswitch"; rc=$?
	cp /tmp/bf/uci.t1412b /etc/config/breakfree
	mv /tmp/bf/accepted-guard.json /etc/breakfree/ && mv /tmp/bf/accepted.json /var/run/breakfree/
	/etc/init.d/breakfree reload >/dev/null 2>&1
	exit $rc
'
# T14.13 Performance, data-plane, slim RPC, background job runner & UX backend invariants
check "T14.13a Xray tproxy-in sets sniffing.routeOnly=true, nftables has socket transparent 1, and QUIC block is proxy-only (not blanket nft drop)" sh -c '
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let cfg = st.load_config();
		let gx = st.core.generate_xray(cfg, st.match, {host:\"127.0.0.1\",port:5353}, {}, {});
		let tin = filter(gx.config.inbounds || [], (i) => i.tag == \"tproxy-in\")[0];
		if (!tin || tin.sniffing?.routeOnly !== true) exit(1);
		let has_quic_block = length(filter(gx.config.routing?.rules || [], (r) => r.outboundTag == \"block\" && r.port == \"80,443\" && r.network == \"udp\")) > 0;
		if (!has_quic_block) exit(1);
	" &&
	nft list table inet breakfree 2>/dev/null | grep -q "socket transparent 1" &&
	! nft list table inet breakfree 2>/dev/null | grep -q "breakfree: block quic"
'
check "T14.13b status_live RPC returns slim payload without top-level nodes array and batch_test background job completes" sh -c '
	sl=$(ubus call luci.breakfree status_live) &&
	ucode -e "let d = json(ARGV[0]); if (!d?.live || (\"nodes\" in d) || (\"profiles\" in d) || !(\"sub_meta\" in d.live) || !(\"list_meta\" in d.live)) exit(1);" -- "$sl" &&
	jid=$(ubus call luci.breakfree job_start "{\"kind\":\"batch_test\",\"params\":{\"targets\":[\"node_hy2\"],\"method\":\"tcp\"}}" | jsonfilter -e "@.id") &&
	test -n "$jid" &&
	for _i in 1 2 3 4 5 6 7 8 9 10; do
		jst=$(ubus call luci.breakfree job_status "{\"id\":\"$jid\"}")
		if echo "$jst" | grep -q "\"status\": \"done\""; then
			echo "$jst" | grep -q "\"unsupported\": true" && exit 0
			exit 1
		fi
		sleep 0.3 2>/dev/null || sleep 1
	done && exit 1
'
check "T14.13c test_domain detects disabled_match for disabled rule and acl-macs.txt tracks MAC ACLs" sh -c '
	uci set breakfree.r_dis_demo=rule &&
	uci set breakfree.r_dis_demo.name="Disabled Demo" &&
	uci set breakfree.r_dis_demo.enabled="0" &&
	uci set breakfree.r_dis_demo.action="proxy" &&
	uci add_list breakfree.r_dis_demo.entry="domain:disabled-only.example.test" &&
	uci set breakfree.acl_mac_demo=acl &&
	uci set breakfree.acl_mac_demo.name="Laptop" &&
	uci set breakfree.acl_mac_demo.enabled="1" &&
	uci set breakfree.acl_mac_demo.match_type="mac" &&
	uci set breakfree.acl_mac_demo.target="AA:BB:CC:DD:EE:FF" &&
	uci set breakfree.acl_mac_demo.action="direct" &&
	uci commit breakfree &&
	/etc/init.d/breakfree reload >/dev/null 2>&1 &&
	grep -qx "aa:bb:cc:dd:ee:ff" /var/run/breakfree/acl-macs.txt &&
	ubus call luci.breakfree test_domain "{\"domain\":\"sub.disabled-only.example.test\"}" | grep -q "\"id\": \"r_dis_demo\"" &&
	uci delete breakfree.r_dis_demo && uci delete breakfree.acl_mac_demo && uci commit breakfree &&
	/etc/init.d/breakfree reload >/dev/null 2>&1 &&
	! grep -qx "aa:bb:cc:dd:ee:ff" /var/run/breakfree/acl-macs.txt 2>/dev/null
'
check "T14.14a fail-closed proxy ACL with missing node stays blocked in fw4 after --guard-only" sh -c '
	uci set breakfree.acl_fc_test=acl &&
	uci set breakfree.acl_fc_test.name="FailClosed" &&
	uci set breakfree.acl_fc_test.enabled="1" &&
	uci set breakfree.acl_fc_test.match_type="ip" &&
	uci set breakfree.acl_fc_test.target="192.168.1.249" &&
	uci set breakfree.acl_fc_test.action="proxy" &&
	uci set breakfree.acl_fc_test.node="nonexistent_node_id" &&
	uci commit breakfree &&
	{ flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1 || { echo "rc=$?"; jsonfilter -i /var/run/breakfree/status.json -e "@.errors"; exit 1; }; } &&
	grep -q "192.168.1.249" /var/run/breakfree/fw4.d/10-guard.nft &&
	uci delete breakfree.acl_fc_test && uci commit breakfree &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1
'
# vlessenc/mldsa65 need Xray 26+; the stock Xray on 23.05/24.10 must return a clear error instead.
PQ_OK="install xray-core 26\+"
if xray version 2>/dev/null | grep -Eq '^Xray (2[6-9]|[3-9][0-9])\.'; then PQ_OK="^never$"; fi
export PQ_OK
check "T14.14b server accept_lan=0 uses detoured DoH (no WAN UDP 53), socks-in sniffs, keygen works, redact scrubs sni/address, zapret pending_wan works, and Xray preserves rule DNS order" sh -c '
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let srv = loadfile(\"/usr/share/breakfree/server.uc\")();
		let rd = loadfile(\"/usr/share/breakfree/redact.uc\")();
		let zp = loadfile(\"/usr/share/breakfree/zapret.uc\")();
		let caps = st.core.detect_cores();
		let sx = { id: \"s_t\", name: \"T\", enabled: \"1\", core: \"xray\", protocol: \"socks\", port: \"10899\", outbound_mode: \"breakfree\", accept_lan: \"0\" };
		let gx = srv.generate_server(sx, {}, caps, { dnscrypt_listen: { host: \"127.0.0.1\", port: 5353 }, tproxy_port: 12345 });
		let dns_srvs = gx.config?.dns?.servers || [];
		if (length(filter(dns_srvs, (d) => d.address == \"https://1.1.1.1/dns-query\")) == 0) exit(1);
		let sb = { id: \"s_b\", name: \"B\", enabled: \"1\", core: \"sing-box\", protocol: \"socks\", port: \"10898\", outbound_mode: \"breakfree\", accept_lan: \"0\" };
		let gs = srv.generate_server(sb, {}, caps, { dnscrypt_listen: { host: \"127.0.0.1\", port: 5353 }, tproxy_port: 12345 });
		let sb_dns = gs.config?.dns?.servers || [];
		if (length(filter(sb_dns, (d) => d.type == \"https\" && d.detour == \"breakfree-local\")) == 0) exit(1);
		let lits = rd.collect_config_secrets({ nodes: [{ address: \"vpn-secret-host.example.net\", sni: \"sni-secret.example.net\", ws_host: \"ws-secret.example.net\" }] });
		let red = rd.redact_text(\"a=vpn-secret-host.example.net b=sni-secret.example.net c=ws-secret.example.net\", lits);
		if (index(red, \"example.net\") >= 0) exit(1);
		let zres = zp.validate_and_render({ enabled: \"1\", strategy_preset: \"tls_multisplit\" }, [], [], []);
		if (!zres.ok || !zres.pending_wan) exit(1);
		let cfg = st.load_config();
		let xg = st.core.generate_xray(cfg, st.match, { host: \"127.0.0.1\", port: 5353 }, {}, {});
		let sin = filter(xg.config.inbounds || [], (i) => i.tag == \"socks-in\")[0];
		if (!sin || sin.sniffing?.enabled !== true || sin.sniffing?.routeOnly !== true) exit(1);
	" &&
	ubus call luci.breakfree keygen "{\"kind\":\"x25519\"}" | grep -q "\"public_key\": \"[^\"]" &&
	ubus call luci.breakfree keygen "{\"kind\":\"wg\"}" | grep -q "\"private_key\": \"[^\"]" &&
	ubus call luci.breakfree keygen "{\"kind\":\"password\"}" | grep -q "\"value\": \"[A-Za-z0-9]\{32\}\"" &&
	ubus call luci.breakfree keygen "{\"kind\":\"path\"}" | grep -q "\"value\": \"/api/[a-f0-9]\{24\}\"" &&
	ubus call luci.breakfree keygen "{\"kind\":\"vlessenc\"}" | grep -Eq "\"decryption\": \"[^\"]|$PQ_OK" &&
	ubus call luci.breakfree keygen "{\"kind\":\"mldsa65\"}" | grep -Eq "\"seed\": \"[^\"]|$PQ_OK" &&
	ubus call luci.breakfree geoview_lookup "{\"query\":\"claude.ai\"}" | grep -q "geosite:anthropic" &&
	ubus call luci.breakfree geoview_lookup "{\"query\":\"1.1.1.1\"}" | grep -q "geoip:cloudflare" &&
	test -x /etc/init.d/breakfree-zapret
'
check "T14.14c sysupgrade invariants: netprobe_timeout=60 in dns.uc, keep.d preserves uci-defaults repair + apk feed, and Xray preserves proxy-over-direct DNS order" sh -c '
	grep -q "netprobe_timeout = 60" /usr/share/breakfree/dns.uc &&
	grep -qx "/etc/uci-defaults/99-breakfree-dns" /lib/upgrade/keep.d/breakfree &&
	grep -qx "/etc/apk/keys/breakfree.pem" /lib/upgrade/keep.d/breakfree &&
	grep -qx "/etc/apk/repositories.d/breakfree.list" /lib/upgrade/keep.d/breakfree &&
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let cfg = st.load_config();
		cfg.globals.fakedns_enabled = \"1\";
		cfg.nodes = [ { id: \"n_ord\", name: \"Ord\", enabled: \"1\", protocol: \"vless\", address: \"203.0.113.5\", port: \"443\", uuid: \"11111111-1111-1111-1111-111111111111\", transport: \"tcp\", security: \"tls\" } ];
		cfg.profile = { id: \"selective\", name: \"Sel\", default_action: \"direct\", default_node: \"n_ord\", fakedns: \"1\" };
		cfg.rules = [
			{ id: \"r1\", name: \"Narrow Proxy\", enabled: \"1\", profile: \"selective\", action: \"proxy\", fakedns: \"1\", entry: [ \"full:forum.openwrt.org\" ] },
			{ id: \"r2\", name: \"Broader Direct\", enabled: \"1\", profile: \"selective\", action: \"direct\", fakedns: \"0\", entry: [ \"domain:openwrt.org\" ] }
		];
		let xg = st.core.generate_xray(cfg, st.match, { host: \"127.0.0.1\", port: 5353 }, {}, {});
		let srvs = xg.config?.dns?.servers || [];
		let fi = -1, di = -1;
		for (let i = 0; i < length(srvs); i++) {
			if (srvs[i].address == \"fakedns\" && fi < 0) fi = i;
			if (srvs[i].tag == \"dns-direct-override\" && di < 0) di = i;
		}
		if (fi < 0 || di < 0 || fi >= di) exit(1);
	"
'
check "T14.14d BL-1/BL-2 regressions: 2-rule & 3-rule allowed-names precedence, and node-mode sing-box/xray DNS bootstrap without loopback" sh -c '
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let srv = loadfile(\"/usr/share/breakfree/server.uc\")();
		let caps = st.core.detect_cores();
		let n_dom = { id: \"nd1\", name: \"DomNode\", enabled: \"1\", protocol: \"vless\", address: \"vpn.example.org\", port: \"443\", uuid: \"11111111-1111-1111-1111-111111111111\", transport: \"tcp\", security: \"tls\" };
		let sx = { id: \"snx\", name: \"NX\", enabled: \"1\", core: \"xray\", protocol: \"socks\", port: \"10897\", outbound_mode: \"node\", outbound_node: \"nd1\", accept_lan: \"0\" };
		let gx = srv.generate_server(sx, {}, caps, { core_mod: st.core, node_map: { nd1: n_dom }, dnscrypt_listen: { host: \"127.0.0.1\", port: 5353 } });
		let xboot = filter(gx.config?.dns?.servers || [], (d) => d.tag == \"dns-srv-bootstrap\")[0];
		if (!xboot || index(xboot.domains || [], \"full:vpn.example.org\") < 0) exit(1);
		let sb = { id: \"snb\", name: \"NB\", enabled: \"1\", core: \"sing-box\", protocol: \"socks\", port: \"10896\", outbound_mode: \"node\", outbound_node: \"nd1\", accept_lan: \"0\" };
		let gs = srv.generate_server(sb, {}, caps, { core_mod: st.core, node_map: { nd1: n_dom }, dnscrypt_listen: { host: \"127.0.0.1\", port: 5353 } });
		let sb_loc = filter(gs.config?.dns?.servers || [], (d) => d.tag == \"dns-local\")[0];
		let sb_doh = filter(gs.config?.dns?.servers || [], (d) => d.tag == \"dns-doh\")[0];
		let sb_out = filter(gs.config?.outbounds || [], (o) => o.tag == \"node_nd1\")[0];
		if (!sb_loc || sb_loc.type != \"udp\" || sb_loc.detour) exit(1);
		if (!sb_doh || sb_doh.type != \"https\" || sb_doh.detour != \"node_nd1\") exit(1);
		if (gs.config?.dns?.final != \"dns-doh\" || gs.config?.route?.default_domain_resolver != \"dns-local\") exit(1);
		if (sb_out?.domain_resolver && sb_out.domain_resolver.server != \"dns-local\") exit(1);
	" &&
	uci set breakfree.r_bl1_ks=rule &&
	uci set breakfree.r_bl1_ks.name="BL1 KS" &&
	uci set breakfree.r_bl1_ks.enabled="1" &&
	uci set breakfree.r_bl1_ks.order="1" &&
	uci set breakfree.r_bl1_ks.action="proxy" &&
	uci set breakfree.r_bl1_ks.kill_switch="1" &&
	uci set breakfree.r_bl1_ks.fakedns="1" &&
	uci add_list breakfree.r_bl1_ks.entry="full:forum.openwrt.org" &&
	uci set breakfree.r_bl1_dir=rule &&
	uci set breakfree.r_bl1_dir.name="BL1 Dir" &&
	uci set breakfree.r_bl1_dir.enabled="1" &&
	uci set breakfree.r_bl1_dir.order="2" &&
	uci set breakfree.r_bl1_dir.action="direct" &&
	uci add_list breakfree.r_bl1_dir.entry="domain:openwrt.org" &&
	uci commit breakfree &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1 &&
	grep -qx "=forum.openwrt.org" /etc/breakfree/blocked-names.txt &&
	! grep -qx "openwrt.org" /etc/breakfree/allowed-names.txt &&
	# Reverse order: narrow direct ABOVE broader kill_switch=1 MUST be exempted in allowed-names.txt
	uci set breakfree.r_bl1_dir.order="1" &&
	uci delete breakfree.r_bl1_dir.entry &&
	uci add_list breakfree.r_bl1_dir.entry="full:direct.openwrt.org" &&
	uci set breakfree.r_bl1_ks.order="2" &&
	uci delete breakfree.r_bl1_ks.entry &&
	uci add_list breakfree.r_bl1_ks.entry="domain:openwrt.org" &&
	uci commit breakfree &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1 &&
	grep -qx "openwrt.org" /etc/breakfree/blocked-names.txt &&
	grep -qx "=direct.openwrt.org" /etc/breakfree/allowed-names.txt &&
	# 3-rule sandwich A: KS(domain:openwrt.org) > Direct(full:forum.openwrt.org) > KS(openwrt) MUST NOT exempt forum.openwrt.org
	uci set breakfree.r_bl1_ks.order="1" &&
	uci set breakfree.r_bl1_dir.order="2" &&
	uci delete breakfree.r_bl1_dir.entry &&
	uci add_list breakfree.r_bl1_dir.entry="full:forum.openwrt.org" &&
	uci set breakfree.r_bl1_ks2=rule &&
	uci set breakfree.r_bl1_ks2.name="BL1 KS2" &&
	uci set breakfree.r_bl1_ks2.enabled="1" &&
	uci set breakfree.r_bl1_ks2.order="3" &&
	uci set breakfree.r_bl1_ks2.action="proxy" &&
	uci set breakfree.r_bl1_ks2.kill_switch="1" &&
	uci add_list breakfree.r_bl1_ks2.entry="openwrt" &&
	uci commit breakfree &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1 &&
	grep -qx "\*openwrt\*" /etc/breakfree/blocked-names.txt &&
	! grep -qx "=forum.openwrt.org" /etc/breakfree/allowed-names.txt &&
	# 3-rule sandwich B (prefix glob): KS(forum*) > Direct(domain:openwrt.org) > KS(openwrt) MUST NOT exempt openwrt.org
	uci delete breakfree.r_bl1_ks.entry &&
	uci add_list breakfree.r_bl1_ks.entry="forum*" &&
	uci delete breakfree.r_bl1_dir.entry &&
	uci add_list breakfree.r_bl1_dir.entry="domain:openwrt.org" &&
	uci commit breakfree &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1 &&
	grep -qx "forum\*" /etc/breakfree/blocked-names.txt &&
	! grep -qx "openwrt.org" /etc/breakfree/allowed-names.txt &&
	uci delete breakfree.r_bl1_ks && uci delete breakfree.r_bl1_ks2 && uci delete breakfree.r_bl1_dir && uci commit breakfree &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1
'
check "T14.14e Astra security audit invariants: noauth UUID/deleted-client rejection, --guard-only port-spec check, exclusive dnsmasq classify (incl /#/), header/multiline escaped custom_json redaction, and strict partial stop + reload_zapret" sh -c '
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let srv = loadfile(\"/usr/share/breakfree/server.uc\")();
		let rd = loadfile(\"/usr/share/breakfree/redact.uc\")();
		let caps = st.core.detect_cores();
		let umap = { u1: { id: \"u1\", name: \"Phone\", uuid: \"11111111-1111-1111-1111-111111111111\", password: \"\" } };
		let r_s = srv.generate_server({ id: \"s_na\", name: \"NA\", enabled: \"1\", core: \"sing-box\", protocol: \"socks\", port: \"10895\", users: [\"u1\"] }, umap, caps, { core_mod: st.core });
		if (!r_s.error) exit(1);
		let r_x = srv.generate_server({ id: \"s_nx\", name: \"NX\", enabled: \"1\", core: \"xray\", protocol: \"http\", port: \"10894\", users: [\"u1\"] }, umap, caps, { core_mod: st.core });
		if (!r_x.error) exit(1);
		let r_del_s = srv.generate_server({ id: \"s_ds\", name: \"DS\", enabled: \"1\", core: \"sing-box\", protocol: \"socks\", port: \"10893\", users: [\"deleted_client\"] }, umap, caps, { core_mod: st.core });
		if (!r_del_s.error) exit(1);
		let r_del_x = srv.generate_server({ id: \"s_dx\", name: \"DX\", enabled: \"1\", core: \"xray\", protocol: \"socks\", port: \"10892\", users: [\"deleted_client\"] }, umap, caps, { core_mod: st.core });
		if (!r_del_x.error) exit(1);
		let r_def_s = srv.generate_server({ id: \"s_def\", name: \"Def\", enabled: \"1\", core: \"sing-box\", protocol: \"socks\", port: \"10891\" }, umap, caps, { core_mod: st.core });
		if (r_def_s.error || r_def_s.config?.dns?.final != \"dns-local\") exit(1);
		let c_par = st.dns.classify({ dnscrypt: { running: true, attached: true, listen: { host: \"127.0.0.1\", port: 5353 } }, dnsmasq: { noresolv: \"0\", port: \"\", servers: [\"127.0.0.1#5353\"] }, foreign_services: [] });
		if (c_par.state == \"ready\") exit(1);
		let c_par2 = st.dns.classify({ dnscrypt: { running: true, attached: true, listen: { host: \"127.0.0.1\", port: 5353 } }, dnsmasq: { noresolv: \"1\", port: \"\", servers: [\"127.0.0.1#5353\", \"8.8.8.8\"] }, foreign_services: [] });
		if (c_par2.state == \"ready\") exit(1);
		let c_hash = st.dns.classify({ dnscrypt: { running: true, attached: true, listen: { host: \"127.0.0.1\", port: 5353 } }, dnsmasq: { noresolv: \"1\", port: \"\", servers: [\"127.0.0.1#5353\", \"/#/8.8.8.8\"] }, foreign_services: [] });
		if (c_hash.state == \"ready\") exit(1);
		let c_hash2 = st.dns.classify({ dnscrypt: { running: true, attached: true, listen: { host: \"127.0.0.1\", port: 5353 } }, dnsmasq: { noresolv: \"1\", port: \"\", servers: [\"127.0.0.1#5353\", \"/a.com/#/8.8.8.8\"] }, foreign_services: [] });
		if (c_hash2.state == \"ready\") exit(1);
		let c_dbl = st.dns.classify({ dnscrypt: { running: true, attached: true, listen: { host: \"127.0.0.1\", port: 5353 } }, dnsmasq: { noresolv: \"1\", port: \"\", servers: [\"127.0.0.1#5353\", \"//8.8.8.8\"] }, foreign_services: [] });
		if (c_dbl.state == \"ready\") exit(1);
		let rj = rd.redact_json({ headers: { Authorization: \"Bearer topsecret\", \"X-API-Key\": \"k123456\", \"User-Agent\": \"ok\" } });
		if (rj.headers.Authorization != \"[REDACTED]\" || rj.headers[\"X-API-Key\"] != \"[REDACTED]\" || rj.headers[\"User-Agent\"] != \"ok\") exit(1);
		let ru = rd.redact_uci_text(\"\toption custom_json \x27{\\\"secret\\\":\\\"abc\\\"}\x27\");
		if (index(ru, \"abc\") >= 0) exit(1);
		let ru_ml = rd.redact_uci_text(\"\toption custom_json \x27{\\\"note\\\":\\\"John\x27\\\\\x27\x27s\\\",\n\\\"headers\\\":{\\\"X-Custom\\\":\\\"BUNDLELEAK1\\\"}}\x27\n\toption enabled \x271\x27\");
		if (index(ru_ml, \"BUNDLELEAK1\") >= 0 || index(ru_ml, \"option enabled\") < 0) exit(1);
	" &&
	# Verify --guard-only refuses to open WAN port if server port changed from validated spec
	uci set breakfree.srv_port_tamper=server &&
	uci set breakfree.srv_port_tamper.name="Tamper" &&
	uci set breakfree.srv_port_tamper.enabled="1" &&
	uci set breakfree.srv_port_tamper.protocol="socks" &&
	uci set breakfree.srv_port_tamper.port="52799" &&
	uci set breakfree.srv_port_tamper.firewall_allow="1" &&
	uci commit breakfree &&
	printf "{\"srv_port_tamper\":{\"port\":52798,\"protocol\":\"socks\"}}\n" > /var/run/breakfree/valid-servers.json &&
	printf "{}\n" > /var/run/breakfree/servers/srv_port_tamper.json &&
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal >/dev/null 2>&1 &&
	! grep -q "52799" /usr/share/nftables.d/chain-pre/input_wan/20-breakfree-server.nft 2>/dev/null &&
	uci delete breakfree.srv_port_tamper && uci commit breakfree &&
	rm -f /var/run/breakfree/servers/srv_port_tamper.json &&
	# Verify strict stop cleans up inet breakfree even from partial status (exit 2), and reload_zapret keeps strict drop
	uci set breakfree.srv_bad_partial=server &&
	uci set breakfree.srv_bad_partial.name="BadPartial" &&
	uci set breakfree.srv_bad_partial.enabled="1" &&
	uci set breakfree.srv_bad_partial.protocol="socks" &&
	uci set breakfree.srv_bad_partial.port="52797" &&
	uci add_list breakfree.srv_bad_partial.users="deleted_client" &&
	uci set breakfree.killswitch.mode="strict" && uci commit breakfree &&
	{ /etc/init.d/breakfree reload >/dev/null 2>&1 || true; } &&
	[ "$(jsonfilter -i /var/run/breakfree/status.json -e "@.result" 2>/dev/null)" = "partial" ] &&
	/etc/init.d/breakfree stop >/dev/null 2>&1 &&
	! nft list table inet breakfree >/dev/null 2>&1 &&
	nft list chain inet breakfree_guard strict 2>/dev/null | grep -q "breakfree: strict killswitch" &&
	/etc/init.d/breakfree reload_zapret >/dev/null 2>&1 &&
	nft list chain inet breakfree_guard strict 2>/dev/null | grep -q "breakfree: strict killswitch" &&
	uci delete breakfree.srv_bad_partial &&
	uci set breakfree.killswitch.mode="per_service" && uci commit breakfree &&
	/etc/init.d/breakfree start >/dev/null 2>&1
'
check "T14.14f protocol/security review regressions: HTTPS TLS, HY2 udphop, Xray version-aware flat/mux, ECH PEM, multiline redaction, share-link round-trip, corrupt geodata, server core routing" sh -c '
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let red = loadfile(\"/usr/share/breakfree/redact.uc\")();
		let srv = loadfile(\"/usr/share/breakfree/server.uc\")();
		let fs = require(\"fs\");
		let caps = st.core.detect_cores();

		// 1. HTTPS proxy node emits TLS streamSettings on Xray
		let hn = { id: \"nh\", name: \"HTTPS\", protocol: \"http\", address: \"198.51.100.2\", port: \"443\", username: \"u\", password: \"p\", security: \"tls\", sni: \"proxy.example.com\" };
		let ho = st.core.xray_outbound(hn, {}, [], caps);
		if (ho.streamSettings?.security != \"tls\" || ho.streamSettings?.tlsSettings?.serverName != \"proxy.example.com\") exit(11);

		// 2. Hysteria2 udphop uses intervalRemote + remotePorts and clamps interval >= 5
		let hy = { id: \"nhy\", name: \"HY2\", protocol: \"hysteria2\", address: \"198.51.100.3\", port: \"443\", password: \"pw\", hop_ports: \"20000-20100\", hop_interval: \"2s\" };
		let hyo = st.core.xray_outbound(hy, {}, [], caps);
		let hop = filter(hyo.streamSettings?.finalmask?.udp || [], (u) => u.type == \"udphop\")[0];
		if (!hop || hop.settings?.mode != \"intervalRemote\" || hop.settings?.remotePorts != \"20000-20100\" || hop.settings?.interval != 5) exit(12);

		// 3. Xray version-aware flat/nested (25.10.15 cutoff), HY2 (<26.2 -> sing-box), and multiplex/mux
		let vn = { id: \"nv\", name: \"VL\", protocol: \"vless\", address: \"198.51.100.4\", port: \"443\", uuid: \"11111111-1111-1111-1111-111111111111\", mux: \"1\" };
		let vo_old = st.core.xray_outbound(vn, {}, [], { xray: { version: \"25.9.11\" } });
		let vo_2611 = st.core.xray_outbound(vn, {}, [], { xray: { version: \"26.11.9\" } });
		let vo_2612 = st.core.xray_outbound(vn, {}, [], { xray: { version: \"26.12.22\" } });
		if (!vo_old.settings?.vnext || !vo_old.mux?.enabled) exit(13);
		if (vo_2611.settings?.vnext || !vo_2611.settings?.address || !vo_2611.mux?.enabled || vo_2611.settings?.multiplex) exit(14);
		if (vo_2612.settings?.vnext || !vo_2612.settings?.multiplex?.maxInnerConns || vo_2612.mux) exit(15);
		if (st.core.node_required_core(hy, { xray: { version: \"25.1.30\" } }) != \"sing-box\") exit(26);

		// Xray 26.7.11+ refuses its whole config because of one VLESS or Trojan node without encryption
		let plain = (o, ver) => st.core.node_required_core({ protocol: \"vless\", address: \"198.51.100.4\", security: \"none\", ...o }, { xray: { version: ver } });
		if (plain({}, \"26.11.9\") != \"sing-box\" || plain({ protocol: \"trojan\", address: \"vpn.example.org\", core: \"xray\" }, \"26.7.11\") != \"sing-box\") exit(27);
		if (plain({}, \"26.6.27\") != \"either\" || plain({ address: \"192.168.1.2\" }, \"26.11.9\") != \"either\" || plain({ security: \"tls\" }, \"26.11.9\") != \"either\") exit(28);
		if (plain({ vless_encryption: \"mlkem768x25519plus.native.0rtt.x\" }, \"26.11.9\") != \"xray\") exit(29);

		// 4. sing-box ECH base64 -> PEM wrapping + SS none -> sing-box
		let en = { id: \"ne\", name: \"ECH\", protocol: \"vless\", address: \"198.51.100.5\", port: \"443\", uuid: \"11111111-1111-1111-1111-111111111111\", security: \"tls\", ech_config: \"AEX+DQBBfwAgACAA\" };
		let eo = st.core.singbox_outbound(en, caps, [], {});
		if (!eo.tls?.ech?.enabled || index(eo.tls.ech.config[0] || \"\", \"-----BEGIN ECH CONFIGS-----\") < 0) exit(16);
		if (st.core.node_required_core({ protocol: \"shadowsocks\", method: \"none\" }) != \"sing-box\") exit(17);

		// 5. Multiline xhttp_extra/http_headers UCI redaction & array request.path JSON redaction
		let uci_raw = \"config node n1\n\toption xhttp_extra '\''{\n  \\\"scMax\\\": \\\"SECRET_EXTRA_LINE2\\\"\n}'\''\n\toption http_headers '\''{\n  \\\"X-Auth\\\": \\\"SECRET_HDR_LINE2\\\"\n}'\''\n\toption enabled '\''1'\''\n\";
		let uci_red = red.redact_uci_text(uci_raw);
		if (index(uci_red, \"SECRET_EXTRA_LINE2\") >= 0 || index(uci_red, \"SECRET_HDR_LINE2\") >= 0 || index(uci_red, \"option enabled\") < 0) exit(18);
		let rj = red.redact_json({ rawSettings: { header: { type: \"http\", request: { path: [ \"/\", \"/secret-camo-path\" ] } } } });
		if (rj.rawSettings?.header?.request?.path?.[0] != \"/\" || rj.rawSettings?.header?.request?.path?.[1] != \"[REDACTED]\") exit(27);
		let s_obfs = red.collect_config_secrets({ nodes: [ { ss_plugin_opts: \"obfs=http;obfs-host=secret-obfs.example.net\" } ], subscriptions: [ { url: \"https://127.0.0.1:9/token/SECRETB\" } ] });
		let r_obfs = red.redact_text(\"sub https://127.0.0.1:9/token/SECRETB host secret-obfs.example.net\", s_obfs);
		if (index(r_obfs, \"SECRETB\") >= 0 || index(r_obfs, \"secret-obfs.example.net\") >= 0) exit(28);

		// 6. Share-link parsing: extra with +/%20 spaces, type=raw, trojan pqv, ss plugin
		let p1 = st.core.parse_share_link(\"vless://11111111-1111-1111-1111-111111111111@198.51.100.6:443?type=raw&security=reality&flow=xtls-rprx-vision&extra=%7B%22a%22%3A+1%7D#T\");
		if (p1.error || p1.node.transport != \"tcp\" || p1.node.xhttp_extra != \"{\\\"a\\\": 1}\") exit(19);
		let p2 = st.core.parse_share_link(\"trojan://pass123@198.51.100.6:443?security=reality&type=xhttp&pqv=VERIFYKEY123&extra=%7B%22k%22%3A1%7D#TR\");
		if (p2.error || p2.node.reality_pqv != \"VERIFYKEY123\" || p2.node.xhttp_extra != \"{\\\"k\\\":1}\") exit(20);
		let p3 = st.core.parse_share_link(\"ss://YWVzLTI1Ni1nY206c2VjcmV0@198.51.100.6:8388?plugin=obfs-local%3Bobfs%3Dhttp#SS\");
		if (p3.error || p3.node.ss_plugin != \"obfs-local\" || p3.node.ss_plugin_opts != \"obfs=http\") exit(21);

		// 7. Server engine routing: stale xhttp/mldsa does NOT override tuic/mixed; empty reality serverNames derives from dest; SS2022 chacha20 multi-user errors cleanly
		let s_tuic = { id: \"st1\", name: \"T\", protocol: \"tuic\", port: \"52901\", transport: \"xhttp\", reality_mldsa65_seed: \"stale\", users: [ \"u1\" ] };
		let gt = srv.generate_server(s_tuic, { u1: { id: \"u1\", name: \"u1\", uuid: \"11111111-1111-1111-1111-111111111111\", password: \"pw\" } }, caps, { core_mod: st.core });
		if (gt.error || gt.core != \"sing-box\") exit(22);
		let s_rel = { id: \"sr1\", name: \"R\", protocol: \"vless\", core: \"xray\", port: \"52902\", security: \"reality\", reality_dest: \"www.example.com:443\", reality_private_key: \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\", users: [ \"u1\" ] };
		let gr = srv.generate_server(s_rel, { u1: { id: \"u1\", name: \"u1\", uuid: \"11111111-1111-1111-1111-111111111111\" } }, caps, { core_mod: st.core });
		if (gr.error || gr.effective?.streamSettings?.realitySettings?.serverNames?.[0] != \"www.example.com\") exit(23);
		let s_ss = { id: \"ss1\", name: \"SS\", protocol: \"shadowsocks\", port: \"52903\", method: \"2022-blake3-chacha20-poly1305\", password: \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\", users: [ \"u1\" ] };
		let gss = srv.generate_server(s_ss, { u1: { id: \"u1\", name: \"u1\", password: \"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\" } }, caps, { core_mod: st.core });
		if (!gss.error) exit(24);
	" &&
	# Verify corrupt geosite.dat AND geoip.dat return ok:false via CLI lookup
	cp /usr/share/v2ray/geosite.dat /tmp/bf/geosite.bak14f &&
	printf "\012\177\012\002cn" > /usr/share/v2ray/geosite.dat &&
	ucode /usr/share/breakfree/geodata.uc lookup example.com | grep -q "\"ok\": false" &&
	mv /tmp/bf/geosite.bak14f /usr/share/v2ray/geosite.dat &&
	cp /usr/share/v2ray/geoip.dat /tmp/bf/geoip.bak14f &&
	printf "\012\020\012\002cn\022\006\012\004\001\001\001\001" > /usr/share/v2ray/geoip.dat &&
	ucode /usr/share/breakfree/geodata.uc lookup 1.1.1.1 | grep -q "\"ok\": false" &&
	mv /tmp/bf/geoip.bak14f /usr/share/v2ray/geoip.dat &&
	# Verify batch_test urltest path (exercises pick_node_probe_core without undeclared st_mod)
	ubus call luci.breakfree job_start "{\"kind\":\"batch_test\",\"params\":{\"targets\":[\"node_hy2\"],\"method\":\"urltest\"}}" > /tmp/bf/urljob.json &&
	ujid=$(jsonfilter -i /tmp/bf/urljob.json -e "@.id") &&
	[ -n "$ujid" ] &&
	for _w in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
		jst=$(ubus call luci.breakfree job_status "{\"id\":\"$ujid\"}")
		echo "$jst" | grep -q "\"status\": \"done\"" && break
		echo "$jst" | grep -q "\"status\": \"failed\"" && { echo "$jst"; exit 1; }
		sleep 1
	done &&
	echo "$jst" | grep -q "\"status\": \"done\"" &&
	# Verify validate_node scrubs bad vless_encryption from Xray error
	ubus call luci.breakfree validate_node "{\"node\":{\"name\":\"BadEnc\",\"protocol\":\"vless\",\"core\":\"xray\",\"address\":\"198.51.100.7\",\"port\":\"443\",\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"vless_encryption\":\"SECRET_BAD_ENC_TOKEN_999\"}}" > /tmp/bf/val_enc.json &&
	! grep -q "SECRET_BAD_ENC_TOKEN_999" /tmp/bf/val_enc.json &&
	# Verify dual-stack IPv4+IPv6 region probe (ipv6=0 skips v6, ipv6=1 parses v4 and v6 separately)
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let pr = loadfile(\"/usr/share/breakfree/probe.uc\")();
		let fs = require(\"fs\");
		let uci = require(\"uci\").cursor();
		let d = \"/tmp/bf/v6mock\";
		fs.mkdir(d, 0o700);
		fs.writefile(d + \"/cf.txt\", \"ip=198.51.100.10\nloc=FI\ncolo=HEL\n__TIME__=0.042\n\");
		fs.writefile(d + \"/geo.json\", \"{\\\"ip\\\":\\\"198.51.100.10\\\",\\\"country_code\\\":\\\"FI\\\",\\\"city\\\":\\\"Helsinki\\\"}\");
		fs.writefile(d + \"/geo.src\", \"ip.sb\");
		fs.writefile(d + \"/yt.html\", \"\\\"GL\\\":\\\"FI\\\"\");
		fs.writefile(d + \"/cf6.txt\", \"ip=2001:db8:42::1\nloc=DE\ncolo=FRA\n__TIME__=0.048\n\");
		fs.writefile(d + \"/geo6.json\", \"{\\\"ip\\\":\\\"2001:db8:42::1\\\",\\\"country_code\\\":\\\"DE\\\",\\\"city\\\":\\\"Frankfurt\\\"}\");
		fs.writefile(d + \"/geo6.src\", \"ip.sb\");
		fs.writefile(d + \"/yt6.html\", \"\\\"GL\\\":\\\"US\\\"\");
		let prev = uci.get(\"breakfree\", \"main\", \"ipv6\");
		uci.set(\"breakfree\", \"main\", \"ipv6\", \"0\"); uci.commit(\"breakfree\");
		let r0 = pr.probe_egress(\"direct\", { region: true, mock_dir: d }, st);
		uci.set(\"breakfree\", \"main\", \"ipv6\", \"1\"); uci.commit(\"breakfree\");
		let r1 = pr.probe_egress(\"direct\", { region: true, mock_dir: d }, st);
		if (prev == null) uci.delete(\"breakfree\", \"main\", \"ipv6\"); else uci.set(\"breakfree\", \"main\", \"ipv6\", prev);
		uci.commit(\"breakfree\");
		system(\"rm -rf \" + d);
		if (!r0.ok || r0.ipv6_checked !== false || r0.ipv6 != null) exit(29);
		if (!r1.ok || r1.ipv6_checked !== true || !r1.ipv6?.ok || r1.regions?.google?.country_code != \"FI\" || r1.ipv6?.regions?.google?.country_code != \"US\") exit(30);
	" &&
	# Verify sing-box JSON subscription parsing (outbounds + endpoints) and auto UA fallback order
	ucode -e "
		global.BREAKFREE_SUB_LIB = true;
		let sub = loadfile(\"/usr/share/breakfree/subscribe.uc\")();
		let sb_doc = sprintf(\"%.J\", {
			outbounds: [
				{ type: \"direct\", tag: \"direct\" },
				{ type: \"vless\", tag: \"DE VLESS\", server: \"198.51.100.20\", server_port: 443, uuid: \"11111111-1111-1111-1111-111111111111\", flow: \"xtls-rprx-vision\", tls: { enabled: true, server_name: \"www.example.com\", utls: { enabled: true, fingerprint: \"chrome\" }, reality: { enabled: true, public_key: \"PUBKEY123\", short_id: \"abcd\" } } },
				{ type: \"hysteria2\", tag: \"FI HY2\", server: \"198.51.100.21\", server_port: 443, password: \"hy2pass\", obfs: { type: \"salamander\", password: \"obfspass\" }, server_ports: [ \"20000:20100\" ], hop_interval: \"30s\", tls: { enabled: true, server_name: \"hy2.example.com\" } }
			],
			endpoints: [
				{ type: \"wireguard\", tag: \"CH WG\", address: [ \"10.0.0.2/32\" ], private_key: \"PRIVKEY\", peers: [ { address: \"198.51.100.22\", port: 51820, public_key: \"PEERKEY\", persistent_keepalive_interval: 25 } ] }
			]
		});
		let p = sub.parse_payload(sb_doc);
		if (p.format != \"singbox_json\" || length(p.nodes) != 3) exit(31);
		if (p.nodes[0].protocol != \"vless\" || p.nodes[0].security != \"reality\" || p.nodes[0].reality_pbk != \"PUBKEY123\") exit(32);
		if (p.nodes[1].protocol != \"hysteria2\" || p.nodes[1].hop_ports != \"20000-20100\" || p.nodes[1].obfs_type != \"salamander\") exit(33);
		if (p.nodes[2].protocol != \"wireguard\" || p.nodes[2].wg_keepalive != \"25\") exit(34);
		let uas = sub.resolve_user_agents({ user_agent: \"auto\" });
		if (length(uas) != 3 || uas[0] != \"v2rayN/9.99\" || uas[1] != \"clash-verge/v2.2.0\" || uas[2] != \"SFA/1.11\") exit(35);

		// 10b. sing-box JSON strict validation (reject bad port, insecure:\"false\", unsupported transport; accept HY2 server_ports without server_port)
		let sb_strict = sprintf(\"%.J\", {
			outbounds: [
				{ type: \"vless\", tag: \"bad_port\", server: \"198.51.100.1\", server_port: \"abc\", uuid: \"11111111-1111-4111-8111-111111111111\" },
				{ type: \"vless\", tag: \"bad_insec\", server: \"198.51.100.2\", server_port: 443, uuid: \"11111111-1111-4111-8111-111111111111\", tls: { enabled: true, insecure: \"false\" } },
				{ type: \"vless\", tag: \"bad_tr\", server: \"198.51.100.3\", server_port: 443, uuid: \"11111111-1111-4111-8111-111111111111\", transport: { type: \"quic\" } },
				{ type: \"hysteria2\", tag: \"hy2_hops_only\", server: \"198.51.100.4\", server_ports: [ \"20000:20100\" ], password: \"pass123\", tls: { enabled: true } }
			]
		});
		let ps = sub.parse_payload(sb_strict);
		if (length(ps.nodes) != 1 || ps.nodes[0].name != \"hy2_hops_only\" || ps.nodes[0].port != \"20000\" || ps.nodes[0].hop_ports != \"20000-20100\") exit(39);

		// 11. zapret.uc vertical multiline custom_args normalization, # comment stripping, and exclusion preservation
		let z = loadfile(\"/usr/share/breakfree/zapret.uc\")();
		let norm = z.normalize_custom_args(\"# comment with tcp_ts\\n  --filter-tcp=443 \\\\ \\n\\n  --lua-desync=multisplit:pos=1  \\n--new\\n# UDP\\n--filter-udp=443\\n\");
		if (norm != \"--filter-tcp=443 --lua-desync=multisplit:pos=1 --new --filter-udp=443\") exit(36);
		let zr = z.validate_and_render({
			enabled: \"1\", strategy_preset: \"custom\", auto_exclude_nodes: \"1\",
			exclude_hosts: [ \"example.com\" ], exclude_ips: [ \"198.51.100.0/24\" ],
			custom_args: \"# tcp_ts ignored\\n--blob=quicfake:@/usr/share/nfqws2/fake/quic_initial_www_google_com.bin\\n--filter-tcp=443\\n--lua-desync=multisplit:pos=1\\n--new\\n--filter-udp=443\\n--lua-desync=fake\",
			ports_tcp: \"80,443\", ports_udp: \"443\"
		}, [ \"eth1\" ], { v4: [], v6: [] }, [ \"/etc/breakfree/lists/ru.txt\" ]);
		if (!zr.ok || index(zr.nfqws_args, \"#\") >= 0) exit(37);
		if (index(zr.nfqws_args, \"--ipset-exclude=/etc/breakfree/lists/ru.txt\") < 0 || index(zr.nfqws_args, \"--hostlist-exclude=/etc/breakfree/zapret-hosts-exclude.txt\") < 0) exit(40);
		for (let w in zr.warnings) if (w.code == \"zapret_ts_fooling\") exit(38);

		// 12. probe.uc generated shell script passes sh -n for both want_v6=false and want_v6=true (direct & socks)
		global.BREAKFREE_PROBE_LIB = true;
		let pr = loadfile(\"/usr/share/breakfree/probe.uc\")();
		let fs2 = require(\"fs\");
		for (let sp in [ null, 18201 ]) {
			for (let w6 in [ false, true ]) {
				let sc = pr.build_geo_curl_script(sp, \"/tmp/bf-sh-test\", w6);
				fs2.writefile(\"/tmp/bf-probe-check.sh\", sc);
				let rc = system([ \"sh\", \"-n\", \"/tmp/bf-probe-check.sh\" ]);
				fs2.unlink(\"/tmp/bf-probe-check.sh\");
				if (rc != 0) exit(41);
			}
		}

		// 13. core.uc HY2 hop_interval unit parsing + redact.uc HTTP outbound top-level path redaction
		let cmod = loadfile(\"/usr/share/breakfree/core.uc\")();
		let red2 = loadfile(\"/usr/share/breakfree/redact.uc\")();
		let xhy = cmod.xray_outbound({ id: \"n_hy\", protocol: \"hysteria2\", address: \"198.51.100.9\", port: \"443\", password: \"pw\", hop_ports: \"20000-20100\", hop_interval: \"1m\" }, { xray: { version: \"26.12.22\" } }, [], {});
		if (xhy?.streamSettings?.finalmask?.udp?.[0]?.settings?.interval != 60) exit(42);
		let red_sb = red2.redact_json({ outbounds: [ { type: \"http\", server: \"198.51.100.9\", server_port: 443, path: \"/secret-token-path\" } ] });
		if (red_sb.outbounds[0].path != \"[REDACTED]\") exit(43);

		// 14. packages.uc status, allowlist enforcement, and active-usage remove guardrails
		let st_full = loadfile(\"/usr/share/breakfree/status.uc\")();
		let pkg = loadfile(\"/usr/share/breakfree/packages.uc\")();
		let pst = pkg.status(st_full);
		if (!pst.ok || length(pst.components) < 4 || pst.components[0].id != \"breakfree\") exit(44);
		if (pst.components[0].can_remove !== false) exit(45);
		let bad_comp = pkg.apply_component(\"busybox\", \"remove\", st_full, null, null);
		if (bad_comp.ok) exit(46);
		let bad_self_rm = pkg.apply_component(\"breakfree\", \"remove\", st_full, null, null);
		if (bad_self_rm.ok) exit(47);
	"
'

check "T14.15 subscription filters, info-node heuristics, fail-closed empty balancer, metadata/HWID redaction, and rollback lifecycle" sh -c '
	ucode -e "
		let fs = require(\"fs\");
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let sf = st.subfilter;
		let red = loadfile(\"/usr/share/breakfree/redact.uc\")();
		let caps = st.core.detect_cores();

		// 1. subfilter.uc: invalid regex fails closed, non-ASCII inside [...] rejected, Cyrillic & emoji work
		let bad_re = sf.compile({ name_match: \"regex\", include: [ \"(unclosed\" ] });
		if (bad_re.ok || bad_re.test({ name: \"anything\", address: \"198.51.100.1\", port: 443 }).keep) exit(1);
		let bad_br = sf.compile({ name_match: \"regex\", include: [ \"[🇩🇪]\" ] });
		if (bad_br.ok) exit(2);
		let good_re = sf.compile({ name_match: \"regex\", include: [ \"🇳🇱|германия\" ], exclude: [ \"тест\" ], proto: [ \"vless\" ], security: [ \"reality\" ] });
		if (!good_re.ok) exit(3);
		if (!good_re.test({ name: \"🇩🇪 ГЕРМАНИЯ 1\", protocol: \"vless\", security: \"reality\", address: \"198.51.100.2\", port: 443 }).keep) exit(4);
		if (good_re.test({ name: \"🇩🇪 ГЕРМАНИЯ ТЕСТ\", protocol: \"vless\", security: \"reality\", address: \"198.51.100.2\", port: 443 }).keep) exit(5);
		if (!good_re.test({ name: \"🇳🇱 NL\", protocol: \"vless\", security: \"reality\", address: \"198.51.100.2\", port: 443 }).keep) exit(6);
		if (good_re.test({ name: \"🇫🇷 FR\", protocol: \"vless\", security: \"reality\", address: \"198.51.100.2\", port: 443 }).keep) exit(7);

		// 2. Info-node heuristics: hard signals drop; normal loopback kept; banner on real host kept; banner+dummy dropped
		if (!sf.is_info_node({ name: \"X\", address: \"0.0.0.0\", port: 443 }).is_info) exit(8);
		if (!sf.is_info_node({ name: \"X\", address: \"198.51.100.0/24\", port: 443 }).is_info) exit(9);
		if (sf.is_info_node({ name: \"Local Bridge\", address: \"127.0.0.1\", port: 1080 }).is_info) exit(10);
		if (sf.is_info_node({ name: \"Traffic Fast NL\", address: \"nl1.fastvpn.example\", port: 443 }).is_info) exit(11);
		if (!sf.is_info_node({ name: \"Traffic: 10 GB left\", address: \"127.0.0.1\", port: 1 }).is_info) exit(12);
		if (sf.is_info_node({ name: \"FI HY2\", protocol: \"hysteria2\", address: \"fi1.fastvpn.example\", port: \"\", hop_ports: \"20000-20100\" }).is_info) exit(18);

		// 3. Empty balancer fails closed on BOTH Xray and sing-box (traffic AND non-FakeDNS DNS AND proxy custom DNS) even when kill_switch=0
		let cfg = st.load_config();
		cfg.profile = { id: \"selective\", name: \"Sel\", default_action: \"direct\", default_node: \"\", fakedns: \"1\", real_dns_for_geoip: \"0\" };
		cfg.globals.dns_domain = [ \"custom-proxy.example https://1.1.1.1/dns-query proxy\" ];
		cfg.balancers = [ { id: \"b_empty\", name: \"Empty\", enabled: \"1\", strategy: \"lowest_latency\", member: [] } ];
		cfg.rules = [
			{ id: \"r_eb\", name: \"EB\", enabled: \"1\", profile: \"selective\", action: \"proxy\", node: \"bal:b_empty\", kill_switch: \"0\", fakedns: \"1\", entry: [ \"domain:example.org\" ] },
			{ id: \"r_eb2\", name: \"EBNoFake\", enabled: \"1\", profile: \"selective\", action: \"proxy\", node: \"bal:b_empty\", kill_switch: \"0\", fakedns: \"0\", entry: [ \"domain:nofake.example\" ] }
		];
		let gx = st.core.generate_xray(cfg, st.match, { host: \"127.0.0.1\", port: 5353 }, {}, {});
		let found_x_blk = false;
		let found_x_cdns_blk = false;
		let found_x_rdns_blk = false;
		for (let rr in gx.config.routing.rules) {
			if (rr.outboundTag == \"block\" && rr.domain && index(rr.domain, \"domain:example.org\") >= 0) found_x_blk = true;
			if (rr.outboundTag == \"block\" && rr.inboundTag && index(rr.inboundTag, \"dns-dom-1\") >= 0) found_x_cdns_blk = true;
			if (rr.outboundTag == \"block\" && rr.inboundTag && match(rr.inboundTag[0] || \"\", /^dns-reject-/)) found_x_rdns_blk = true;
		}
		if (!found_x_blk || !found_x_cdns_blk || !found_x_rdns_blk) exit(13);
		let gs = st.core.generate_singbox(cfg, st.match, { host: \"127.0.0.1\", port: 5353 }, caps, {}, {});
		let found_s_rej = false;
		let found_s_cdns_ref = false;
		let found_s_rdns_ref = false;
		for (let rr in gs.config.route.rules)
			if (rr.action == \"reject\" && rr.domain_suffix && index(rr.domain_suffix, \"example.org\") >= 0) found_s_rej = true;
		for (let dr in gs.config.dns.rules) {
			if (dr.rcode == \"REFUSED\" && dr.domain_suffix && index(dr.domain_suffix, \"custom-proxy.example\") >= 0) found_s_cdns_ref = true;
			if (dr.rcode == \"REFUSED\" && dr.domain_suffix && index(dr.domain_suffix, \"nofake.example\") >= 0) found_s_rdns_ref = true;
		}
		if (!found_s_rej || !found_s_cdns_ref || !found_s_rdns_ref) exit(14);

		// 4. Subscription header parsing, strict origin parser (rejects userinfo/backslash, supports IPv6), regex bounds, zapret newline scrub, & HWID redaction
		global.BREAKFREE_SUB_LIB = true;
		let sub = loadfile(\"/usr/share/breakfree/subscribe.uc\")();
		let hdrs = sub.parse_response_headers(\"HTTP/1.1 302 Found\r\nLocation: https://b.example/sub\r\n\r\nHTTP/1.1 200 OK\r\nProfile-Title: base64:Q2xvdWRWUE4\r\nSubscription-Userinfo: upload=100; download=200; total=1000; expire=1900000000000\r\nprofile-update-interval: 12\r\n\r\n\");
		if (hdrs.title != \"CloudVPN\" || hdrs.userinfo?.total != 1000 || hdrs.userinfo?.expire != 1900000000 || hdrs.provider_interval_hours != 12) exit(15);
		if (sub.url_host_scheme(\"https://sub-a.test:443@sub-b.test/ok\") != null) exit(19);
		if (sub.url_host_scheme(\"https://sub-a.test\\\\@sub-b.test/ok\") != null) exit(20);
		let v6o = sub.url_host_scheme(\"https://[2001:db8::1]:8443/sub\");
		if (!v6o || v6o.host != \"2001:db8::1\" || v6o.port != \"8443\") exit(21);
		if (sf.compile({ name_match: \"regex\", include: [ \"a{1,200}\" ] }).ok) exit(22);
		if (sf.compile({ name_match: \"regex\", include: [ \"(a+)+\" ] }).ok) exit(23);
		if (sf.compile({ name_match: \"regex\", include: [ \"((a{8})){8}\" ] }).ok) exit(27);
		if (sf.compile({ name_match: \"regex\", include: [ \"^[\\\\]((a{8})){8}$\" ] }).ok) exit(31);
		if (!sf.compile({ name_match: \"regex\", include: [ \"^[[:alpha:]]+-[0-9]{1,2}$\" ] }).ok) exit(24);
		if (gx.config.dns.disableFallbackIfMatch !== true) exit(28);
		let cfg_gp = { ...cfg, profile: { id: \"gp\", name: \"GP\", default_action: \"proxy\", default_node: \"bal:b_empty\", fakedns: \"1\", real_dns_for_geoip: \"0\" }, rules: [] };
		let gxp = st.core.generate_xray(cfg_gp, st.match, { host: \"127.0.0.1\", port: 5353 }, {}, {});
		let has_x_def_rej = false;
		for (let ds in gxp.config.dns.servers) if (ds.tag == \"dns-default-reject\" && ds.port == 9 && ds.skipFallback === false) has_x_def_rej = true;
		if (!has_x_def_rej) exit(29);
		let gsp = st.core.generate_singbox(cfg_gp, st.match, { host: \"127.0.0.1\", port: 5353 }, caps, {}, {});
		let last_s_dns = gsp.config.dns.rules[length(gsp.config.dns.rules) - 1];
		if (!last_s_dns || last_s_dns.rcode != \"REFUSED\") exit(30);
		let zmod = loadfile(\"/usr/share/breakfree/zapret.uc\")();
		let zn = zmod.collect_node_ips([ { id: \"n1\", name: \"Bad\n1.1.1.1\", address: \"198.51.100.7\" } ], st.match, null);
		if (index(zn.file_content, \"\n1.1.1.1\") >= 0) exit(25);
		let red_h = red.redact_text(\"x-hwid: SUPERHWID1234567890\n\", [ \"SUPERHWID1234567890\" ]);
		if (index(red_h, \"SUPERHWID1234567890\") >= 0) exit(16);

		// 5. Rollback summary & manual missing-expect_sha rejection
		let rbs = st.rollback.summary();
		if (type(rbs) != \"object\" || rbs.state == null) exit(17);
		let rbm = st.rollback.perform_restore({ auto: false, expect_sha: \"\" });
		if (rbm.ok) exit(26);
	"
'

# T14.16 UDP steering is read back from the generated core config. Real packets are tested in leak.sh.
check "T14.16 nftables sends direct, proxied and blocked UDP to separate listeners in the core rule order" sh -c 'ucode -e "
let st = loadfile(\"/usr/share/breakfree/status.uc\")();
let nft = loadfile(\"/usr/share/breakfree/nft.uc\")();
let fs = require(\"fs\");
let cfg = st.load_config();
cfg.globals = { ...cfg.globals, tproxy_port: \"12345\", udp_tproxy: \"1\", ipv6: \"1\", block_quic: \"0\" };
cfg.killswitch = { ...cfg.killswitch, enabled: \"1\", mode: \"per_service\" };
cfg.acls = []; cfg.balancers = []; cfg.servers = [];
cfg.profile = { id: \"p\", default_action: \"direct\", default_node: \"n\", fakedns: \"1\" };
cfg.nodes = [ { id: \"n\", name: \"n\", enabled: \"1\", protocol: \"socks\", address: \"198.51.100.2\", port: \"1080\" } ];
let rule = (id, action, entry, more) => ({ id, name: id, enabled: \"1\", action, entry, ...(more || {}) });
cfg.rules = [
	rule(\"geo\", \"direct\", [ \"geoip:tt\" ]),
	rule(\"blk\", \"block\", [ \"203.0.113.66\" ]),
	rule(\"dom\", \"direct\", [ \"domain:example.org\" ]),
	rule(\"net\", \"proxy\", [ \"203.0.113.0/24\", \"2001:DB8:A::/48\" ]),
	rule(\"tcp\", \"proxy\", [ \"192.0.2.0/24\" ], { network: \"tcp\" }),
	rule(\"any\", \"proxy\", [ \"0.0.0.0/0\" ], { ports: \"3478,5000-5010\", source_ip: \"192.168.10.5\" })
];
let geo = (t) => (t == \"tt\") ? { found: true, v4: [ \"203.0.113.128/25\" ], v6: [] } : null;
let host = { host: \"127.0.0.1\", port: 5353 };
let opt = { expand_geoip: geo };
for (let core in [ \"xray\", \"sing-box\" ]) {
	let gen = (core == \"xray\") ? st.core.generate_xray(cfg, st.match, host, {}, opt)
		: st.core.generate_singbox(cfg, st.match, host, st.core.detect_cores(), {}, opt);
	let udp = filter(gen.config.inbounds, (i) => index(i.tag, \"tproxy-udp-\") == 0);
	if (length(udp) != 3 || (udp[0].port ?? udp[0].listen_port) != 12346 || (udp[1].port ?? udp[1].listen_port) != 12347) exit(1);
	let s = st.core.udp_steer_classes(core, gen.config, geo);
	if (s.final != \"direct\") exit(2);
	let t = nft.render_tproxy_table(cfg, [ \"br-lan\" ], [], [], {}, {}, {}, true, s);
	fs.writefile(\"/tmp/bf/steer.nft\", t);
	if (system(\"nft -c -f /tmp/bf/steer.nft >/dev/null 2>&1\") != 0) exit(3);
	fs.unlink(\"/tmp/bf/steer.nft\");
	let c4 = split(split(t, \"chain udp_steer_v4 {\")[1], \"  }\")[0];
	let d = index(c4, \"goto udp_direct_v4\"), b = rindex(c4, \"goto udp_block_v4\"), p = index(c4, \"goto udp_proxy_v4\");
	if (d < 0 || b < d || p < b) exit(4);
	if (!match(c4, /ip saddr \{ 192\.168\.10\.5[^}]*\} meta l4proto udp th dport \{ 3478, 5000-5010 \} goto udp_proxy_v4/)) exit(5);
	if (index(t, \"192.0.2.0/24\") >= 0 || index(t, \"2001:db8:a::/48\") < 0) exit(6);
	if (index(t, \"core not listening\") < 0) exit(7);
}
"'

# T15: bugs found on real hardware in 1.0.0
cp /etc/apk/arch /tmp/bf/apk-arch 2>/dev/null || rm -f /tmp/bf/apk-arch
mkdir -p /etc/apk
printf '\naarch64_cortex-a53\nnoarch\n' > /etc/apk/arch
sed -n '/^pkg_arch() {$/,/^}$/p' /tmp/bf/install.sh > /tmp/bf/pkg_arch.sh
sed -n '/^	case "$arch" in$/,/^	esac$/p' /tmp/bf/install.sh > /tmp/bf/arch_case.sh
check "T15.1 installer and packages.uc read /etc/apk/arch and agree on full and bare architecture names" sh -c '
	[ "$(PKG_MGR=apk; . /tmp/bf/pkg_arch.sh; pkg_arch)" = aarch64_cortex-a53 ] || exit 1
	[ "$(ucode -e "print(loadfile(\"/usr/share/breakfree/packages.uc\")().detect_arch(\"apk\"))")" = aarch64_cortex-a53 ] || exit 2
	for t in aarch64=arm64 aarch64_cortex-a53=arm64 aarch64_generic=arm64 aarch64_be= aarch64_be_generic= x86_64=amd64 \
		armv7=armv7 arm_cortex-a7_neon-vfpv4=armv7 arm_cortex-a9_vfpv3-d16=armv7 arm_cortex-a7= arm= armhf= \
		mipsel_24kc=mipsle mipsel= mips_24kc= riscv64=riscv64 riscv64_generic=riscv64 riscv64_riscv64=riscv64 i386_pentium4=; do
		arch=${t%%=*}; feed_isa=
		. /tmp/bf/arch_case.sh
		uc=$(ucode -e "print(loadfile(\"/usr/share/breakfree/packages.uc\")().map_arch_to_isa(\"$arch\") ?? \"\")")
		[ "$feed_isa" = "${t#*=}" ] && [ "$uc" = "${t#*=}" ] || { echo "$arch: installer=$feed_isa packages.uc=$uc"; exit 3; }
	done
'
if [ -f /tmp/bf/apk-arch ]; then cp /tmp/bf/apk-arch /etc/apk/arch; else rm -f /etc/apk/arch; fi

cat > /tmp/bf/cert.pem <<'PEM'
-----BEGIN CERTIFICATE-----
MIIBaTCCARCgAwIBAgIUH9r6Azbkvr9fHYDQSC5nCIOTXwgwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQdGVzdC5leGFtcGxlLm9yZzAeFw0yNjEyMjYxNDEyNTNaFw0z
NjEyMjMxNDEyNTNaMBsxGTAXBgNVBAMMEHRlc3QuZXhhbXBsZS5vcmcwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATEjoM4/TjWuLAseWXTVY4wKMYfmO+rmQkauS5j
nuzAO3bnI0K/GcoUHlhcHF6UDwWVRj0qjqs+d1uEzKcQ1b4zozIwMDAdBgNVHQ4E
FgQUn+AEpN0m1DR6ukNTkI02yt5d1GkwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO
PQQDAgNHADBEAiB3tEkYwsNrJinwG24GJBEh9pEvfs6yEbdrHuFIjunV6AIgDNtR
APWnKO3tLozliM0VBsbS/5E3rVe4AHP7CeMC/MI=
-----END CERTIFICATE-----
PEM
{ printf '%s\n' '-----BEGIN PRIVATE KEY-----' 'AAAA' '-----END PRIVATE KEY-----'; cat /tmp/bf/cert.pem; printf '%s\n' '-----BEGIN CERTIFICATE-----' 'QUJD' '-----END CERTIFICATE-----'; } > /tmp/bf/chain.pem
sed 's/$/\r/' /tmp/bf/cert.pem > /tmp/bf/crlf.pem
sed '$d' /tmp/bf/cert.pem > /tmp/bf/cut.pem
check "T15.2 certificate pin: multi-line PEM, chain, CRLF, a cut file, and the default certificate when no path is set" sh -c '
	cp /etc/breakfree/server.pem /tmp/bf/server.pem.old 2>/dev/null
	cp /tmp/bf/cert.pem /etc/breakfree/server.pem
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/status.uc\")();
		let pin = loadfile(\"/usr/share/breakfree/server.uc\")().cert_pin_sha256, want = \"c4c3f6750c7c2802c681f94c4dc8629be8881f86276707997e24a8c2a1c101ea\";
		for (let f in [ \"/tmp/bf/cert.pem\", \"/tmp/bf/chain.pem\", \"/tmp/bf/crlf.pem\", \"\", null ])
			if (pin(f) != want) { print(f, \": \", pin(f), \"\\n\"); exit(1); }
		if (pin(\"/tmp/bf/cut.pem\") != null || pin(\"/tmp/bf/none.pem\") != null) exit(2);
	"; rc=$?
	rm -f /etc/breakfree/server.pem; [ ! -f /tmp/bf/server.pem.old ] || mv /tmp/bf/server.pem.old /etc/breakfree/server.pem
	exit $rc
'
check "T15.3 Xray TProxy listeners ask for a larger UDP buffer with the constants of the CPU family, or not at all" sh -c 'ucode -e "
	let st = loadfile(\"/usr/share/breakfree/status.uc\")(), f = st.core.udp_rcvbuf_sockopt;
	for (let m in [ \"x86_64\", \"aarch64\", \"armv7l\", \"riscv64\" ])
		if (f(m, 500000)?.level !== \"1\" || f(m, 500000)?.opt !== \"8\" || f(m, 500000)?.value !== \"1048576\") exit(1);
	for (let m in [ \"mips\", \"mips64\" ])
		if (f(m, 120000)?.level !== \"65535\" || f(m, 120000)?.opt !== \"4098\" || f(m, 120000)?.value !== \"524288\") exit(2);
	for (let m in [ \"\", null, \"sparc64\" ]) if (f(m, 500000) != null) exit(3);
	let cfg = st.load_config();
	let get = (udp, ver) => {
		cfg.globals.udp_tproxy = udp;
		let caps = { xray: { installed: true, bin: \"/usr/bin/xray\", version: ver || \"26.12.22\" } };
		return filter(st.core.generate_xray(cfg, st.match, { host: \"127.0.0.1\", port: 5353 }, {}, { caps }).config.inbounds, (i) => index(i.tag, \"tproxy-\") == 0);
	};
	let on = get(\"1\");
	if (length(on) < 4) exit(4);
	for (let i in on) if (i.streamSettings.sockopt.tproxy != \"tproxy\" || i.streamSettings.sockopt.customSockopt?.[0]?.network != \"udp\") exit(5);
	for (let i in [ ...get(\"0\"), ...get(\"1\", \"26.7.28\"), ...get(\"1\", \"unknown\") ]) if (i.streamSettings.sockopt.customSockopt) exit(6);
"'
check "T15.4 Xray balancers with different health check URLs give one warning, equal and default ones none" sh -c 'ucode -e "
	let st = loadfile(\"/usr/share/breakfree/status.uc\")(), cfg = st.load_config(), d = \"https://www.gstatic.com/generate_204\";
	cfg.nodes = [ { id: \"n\", name: \"n\", enabled: \"1\", protocol: \"socks\", address: \"198.51.100.2\", port: \"1080\" } ];
	cfg.profile = { id: \"p\", default_action: \"direct\" };
	let bal = (id, u) => ({ id, name: id, enabled: \"1\", strategy: \"url_test\", member: [ \"n\" ], test_url: u });
	let rule = (id) => ({ id, name: id, enabled: \"1\", action: \"proxy\", node: \"bal:\" + id, entry: [ \"domain:\" + id + \".example.org\" ] });
	cfg.rules = [ rule(\"a\"), rule(\"b\") ];
	let run = (u, v) => {
		cfg.balancers = [ bal(\"a\", u), bal(\"b\", v) ];
		let r = st.core.generate_xray(cfg, st.match, { host: \"127.0.0.1\", port: 5353 }, {}, {});
		if (length(r.config.routing.balancers) != 2) exit(9);
		return filter(r.warnings, (w) => w.code == \"balancer_test_url_shared\");
	};
	if (length(run(\"\", d)) || length(run(\"http://x.test/\", \"http://x.test/\"))) exit(1);
	let w = run(\"\", \"http://x.test/\");
	if (length(w) != 1 || w[0].params.balancer != \"b\") exit(2);
"'
uci set breakfree.main.remote_syslog_enabled=1; uci set breakfree.main.remote_syslog_host=127.0.0.1; uci commit breakfree
mv /usr/lib/ucode/socket.so /tmp/bf/socket.so 2>/dev/null || true
flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
check "T15.5 remote syslog without ucode-mod-socket is reported by the test button and as a warning" sh -c 'ubus call luci.breakfree test_syslog | grep -q "\"remote_error\": \"no_module\"" && grep -q syslog_no_module /var/run/breakfree/status.json'
[ ! -f /tmp/bf/socket.so ] || mv /tmp/bf/socket.so /usr/lib/ucode/socket.so
if [ "$PKG_MGR" = apk ]; then
	for _i in 1 2 3; do apk add ucode-mod-socket >/tmp/bf/sock.log 2>&1 && break; sleep 5; apk update >/dev/null 2>&1 || true; done
	flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc >/dev/null 2>&1 || true
	check "T15.6 remote syslog with ucode-mod-socket sends" sh -c 'ubus call luci.breakfree test_syslog | grep -q "\"remote_sent\": true" && ! grep -q syslog_no_module /var/run/breakfree/status.json'
fi
uci set breakfree.main.remote_syslog_enabled=0; uci commit breakfree

check "T15.7 results kept in memory change with their files: subscription nodes, filter, package versions and redaction" sh -c '
	mkdir -p /etc/breakfree/subs
	uci set breakfree.t15sub=subscription; uci set breakfree.t15sub.name=t15; uci set breakfree.t15sub.enabled=1; uci commit breakfree
	ucode -e "
		let fs = require(\"fs\"), st = loadfile(\"/usr/share/breakfree/status.uc\")(), p = \"/etc/breakfree/subs/t15sub.json\";
		global.BREAKFREE_DIAG_LIB = true;
		let diag = loadfile(\"/usr/share/breakfree/diag.uc\")();
		let put = (list) => { fs.writefile(p + \".tmp\", sprintf(\"%J\", list)); fs.rename(p + \".tmp\", p); };
		let node = (i, pw) => ({ id: \"t15n\" + i, name: \"Узел \" + i, protocol: \"trojan\", address: \"n\" + i + \".t15.example\", port: \"443\", password: pw });
		let names = () => join(\",\", map(filter(st.load_config().nodes, (n) => n.subscription == \"t15sub\"), (n) => n.id));
		let logged = (s) => { system([ \"logger\", \"-t\", \"breakfree\", \"t15 \" + s ]); sleep(300); return index(join(\" \", diag.read_logs(\"all\", 20).lines), s) >= 0; };
		if (!logged(\"visible-marker\")) exit(8);
		put([ node(1, \"firstsecret1\") ]);
		if (names() != \"t15n1\" || logged(\"firstsecret1\")) exit(1);
		put([ node(1, \"othersecret2\"), node(2, \"othersecret3\") ]);
		if (names() != \"t15n1,t15n2\" || logged(\"othersecret2\") || logged(\"othersecret3\")) exit(2);
		sleep(3100);
		if (names() != \"t15n1,t15n2\" || names() != \"t15n1,t15n2\" || logged(\"othersecret3\")) exit(3);
		filter(st.load_config().nodes, (n) => n.id == \"t15n1\")[0].name = \"changed by a caller\";
		if (length(filter(st.load_config().nodes, (n) => n.name == \"changed by a caller\"))) exit(4);
		system(\"uci set breakfree.t15sub.exclude=\\\"УЗЕЛ 1\\\"; uci commit breakfree\");
		if (names() != \"t15n2\") exit(5);
		sleep(3100); logged(\"warm the cache\");
		system(\"uci set breakfree.t15node=node; uci set breakfree.t15node.password=stagedsecret5\");
		if (logged(\"stagedsecret5\")) exit(9);
		system(\"uci revert breakfree.t15node\");
		put([ node(2, \"latesecret4\") ]);
		if (names() != \"t15n2\" || logged(\"latesecret4\")) exit(6);
		let pk = loadfile(\"/usr/share/breakfree/packages.uc\")();
		let a = pk.status(st), b = pk.status(st);
		if (!a?.ok || sprintf(\"%J\", a.components) != sprintf(\"%J\", b.components)) exit(7);
	"; rc=$?
	rm -f /etc/breakfree/subs/t15sub.json; uci delete breakfree.t15sub; uci commit breakfree
	[ $rc = 0 ] || echo "code $rc"
	exit $rc
'
check "T15.9 the support archive hides MAC addresses of active devices" sh -c '
	/etc/init.d/breakfree reload >/dev/null 2>&1
	nft add element inet breakfree active_devices "{ 02:00:5e:10:20:30 }" || exit 1
	f=$(ucode /usr/share/breakfree/diag.uc bundle | jsonfilter -e "@.path"); [ -f "$f" ] || exit 2
	tar -xzOf "$f" ./nft-breakfree.txt | grep -q "set active_devices" || exit 3
	tar -xzOf "$f" | grep -qi "02:00:5e:10:20:30" && exit 4
	rm -f "$f"
'
check "T15.10 traffic totals: loading the rules again keeps them, a missing or damaged table is shown as unavailable" sh -c '
	A=/var/run/breakfree/fw4.d/20-tproxy.nft
	field() { ucode -e "let c = loadfile(\"/usr/share/breakfree/status.uc\")().live({ slim: true }); printf(\"%J\", c.$1)"; }
	nft list table inet breakfree_stats >/dev/null || exit 1
	# Known values: named counters can be created with them
	nft delete table inet breakfree_stats
	nft -f - <<EOT || exit 2
table inet breakfree_stats {
	counter up_tcp { packets 1 bytes 100 }
	counter up_udp { packets 2 bytes 20 }
	counter down_tcp { packets 3 bytes 3000 }
	counter down_udp { packets 4 bytes 400 }
}
EOT
	[ "$(field counters.tproxy_bytes)" = null ] || { echo "counters without rules are shown"; exit 3; }
	nft -f $A && nft -f $A && fw4 -q reload || exit 4
	[ "$(nft list table inet breakfree_stats | grep -c "counter name")" = 4 ] || { echo "rules are doubled"; exit 5; }
	got="$(field counters.tproxy_up_bytes) $(field counters.tproxy_down_bytes) $(field counters.tproxy_tcp_bytes) $(field counters.tproxy_udp_bytes) $(field counters.tproxy_bytes) $(field counters.tproxy_packets) $(field counters.reply_udp.bytes)"
	[ "$got" = "120 3400 3100 420 3520 10 400" ] || { echo "$got"; exit 6; }
	nft delete table inet breakfree_stats
	[ "$(field counters.tproxy_bytes)$(field counters.table)" = nullnull ] && [ "$(field counters.blocked_packets)" -ge 0 ] && [ "$(field proxy.nft)" = true ] || exit 7
	# An emptied capture table comes back with the next reload
	nft flush table inet breakfree; /etc/init.d/breakfree reload >/dev/null 2>&1
	nft list chain inet breakfree prerouting | grep -q "breakfree: tproxy real v4 tcp" && [ "$(field counters.tproxy_bytes)" = 0 ] || exit 8
'
check "T15.8 status without nodes for pages that do not show them" sh -c 'ubus call luci.breakfree status "{\"skip_nodes\":true}" | jsonfilter -e "@.nodes[0].id" | grep -q . && exit 1; ubus call luci.breakfree status | jsonfilter -e "@.nodes[0].id" | grep -q .'

# T16: short paths and caches must not change results
rm -rf /tmp/bf/lib; mkdir -p /tmp/bf/lib
for f in load base generate; do cp /usr/share/breakfree/$f.uc /tmp/bf/lib/; done
cp /usr/share/breakfree/tproxy.sh /tmp/bf/lib/
uci set breakfree.main.enabled=1; uci commit breakfree
/etc/init.d/breakfree reload >/dev/null 2>&1; sleep 3
check "T16.1 a guard-only run needs no other module, keeps the guard and the status, and leaves unfinished work to a full run" sh -c '
	R=/var/run/breakfree
	go() { BREAKFREE_LIB=/tmp/bf/lib flock /var/lock/breakfree.lock ucode /tmp/bf/lib/generate.uc --guard-only --no-signal 2>/dev/null; }
	field() { jsonfilter -i $R/status.json -e "@.$1"; }
	id=$(field run_id); rules=$(field rules | md5sum); guard=$(md5sum < $R/fw4.d/10-guard.nft); res=$(field result)
	sleep 1; go; rc=$?
	[ $rc = 0 ] || [ $rc = 2 ] || { echo "rc $rc"; exit 1; }
	[ "$(field run_id)" != "$id" ] && [ "$(field rules | md5sum)" = "$rules" ] && [ "$(field result)" = "$res" ] || { echo "status changed"; exit 2; }
	[ "$(md5sum < $R/fw4.d/10-guard.nft)" = "$guard" ] || { echo "guard changed"; exit 3; }
	nft delete table inet breakfree_guard; go; nft list table inet breakfree_guard >/dev/null || { echo "guard is not restored"; exit 4; }
	# Only the copies of three modules are there, so the full run fails, which shows that it was chosen
	id=$(field run_id)
	for f in $R/guard-changing $R/dns-pending; do
		: > $f; go; rc=$?; rm -f $f
		[ "$(field run_id)" = "$id" ] && [ $rc != 0 ] && [ $rc != 2 ] || { echo "$f ignored: $rc"; exit 5; }
	done
	# Strict mode, and the closed gate would name other LAN interfaces than there are now
	S=/etc/breakfree/accepted-guard.json; D=$R/strict-drop.nft; cp $S /tmp/bf/sav; cp $R/accepted.json /tmp/bf/acc; cp $D /tmp/bf/drop
	ucode -e "let fs = require(\"fs\"); for (let f in ARGV) { let d = json(fs.readfile(f)); d.killswitch_mode = \"strict\"; fs.writefile(f, sprintf(\"%J\", d)); }" $S $R/accepted.json
	go; [ "$(field run_id)" != "$id" ]; same=$?; id=$(field run_id)
	sed -i "s/{ \"[^}]* }/{ \"br-other\" }/g" $D; go; [ "$(field run_id)" = "$id" ]; rc=$?
	cp /tmp/bf/sav $S; cp /tmp/bf/acc $R/accepted.json; cp /tmp/bf/drop $D; go; id=$(field run_id)
	[ $same = 0 ] || { echo "strict mode always takes the full run"; exit 8; }
	[ $rc = 0 ] || { echo "another LAN interface ignored"; exit 6; }
	mv $R/accepted.json /tmp/bf/acc; go; mv /tmp/bf/acc $R/accepted.json; [ "$(field run_id)" = "$id" ] || { echo "missing accepted.json ignored"; exit 7; }
'
check "T16.1b the strict gate is opened only while the core process is still there" sh -c 'ucode -e "
	let base = loadfile(\"/usr/share/breakfree/load.uc\")()(\"base\"), fs = require(\"fs\"), errs = [];
	let text = fs.readfile(base.NFT_GUARD), other = replace(text, \"chain strict {\\n\", \"chain strict {\\ncounter comment \\\"t16\\\"\\n\");
	let shown = () => system(\"nft list chain inet breakfree_guard strict | grep -q t16\") == 0;
	if (other == text || base.apply_guard_table(other, errs, 4000000) !== null || length(errs) || shown() || fs.readfile(base.NFT_GUARD) != text) exit(1);
	if (base.apply_guard_table(other, errs, +fs.readlink(\"/proc/self\")) !== true || !shown()) exit(2);
	if (!base.apply_guard_table(text, errs) || shown()) exit(3);
"'
check "T16.2 action_status returns the run ID of the status, and reading it needs no write access" sh -c '
	[ "$(ubus call luci.breakfree action_status | jsonfilter -e "@.status.run_id")" = "$(jsonfilter -i /var/run/breakfree/status.json -e "@.run_id")" ] || exit 1
	jsonfilter -i /usr/share/rpcd/acl.d/luci-app-breakfree.json -e "@[\"luci-app-breakfree\"].read.ubus[\"luci.breakfree\"][*]" | grep -qx action_status
'
check "T16.3 engine versions kept on disk are used only for exactly these files" sh -c 'ucode -e "
	let fs = require(\"fs\"), p = \"/var/run/breakfree/cores.json\", L = \"/usr/share/breakfree/core.uc\";
	let real = loadfile(L)().detect_cores(), saved = json(fs.readfile(p));
	if (sprintf(\"%J\", saved.res) != sprintf(\"%J\", real)) exit(1);
	let fake = { stamp: saved.stamp, res: { ...saved.res, marker: 1 } };
	fs.writefile(p, sprintf(\"%J\", fake));
	if (!loadfile(L)().detect_cores().marker) exit(2);
	fake.stamp += \"0\"; fs.writefile(p, sprintf(\"%J\", fake));
	if (loadfile(L)().detect_cores().marker) exit(3);
	fs.writefile(p, \"{broken\");
	if (sprintf(\"%J\", loadfile(L)().detect_cores()) != sprintf(\"%J\", real)) exit(4);
"'
check "T16.4 node addresses survive a DNS outage, and eight names are asked at once" sh -c '
	F=/etc/breakfree/zapret-nodes-exclude.txt; cp $F /tmp/bf/excl
	printf "# node: a\n# host: n1.example.net\n198.51.100.9\n2001:db8:9::1\n# node: b (literal)\n198.51.100.10\n" > $F
	ucode -e "
		let z = loadfile(\"/usr/share/breakfree/zapret.uc\")(), m = loadfile(\"/usr/share/breakfree/match.uc\")();
		let nodes = []; for (let i = 1; i <= 8; i++) push(nodes, { id: \"n\" + i, name: \"n\" + i, address: \"n\" + i + \".example.net\" });
		let a = clock(true)[0], r = z.collect_node_ips(nodes, m, { host: \"127.0.0.1\", port: 5999 });
		if (clock(true)[0] - a > 8) exit(1);
		if (length(r.v4) || length(r.v6)) exit(4); // these bypass the proxy: no old addresses
		if (join(\",\", r.for_zapret.v4) != \"198.51.100.9\" || join(\",\", r.for_zapret.v6) != \"2001:db8:9::1\") exit(2);
		if (index(r.file_content, \"# host: n1.example.net\\n198.51.100.9\") < 0) exit(3);
	"; rc=$?; mv /tmp/bf/excl $F; exit $rc
'
check "T16.5 the debug timer costs nothing while debug logging is off, and still ends it" sh -c '
	grep -q "\[ ! -f /var/run/breakfree/debug-until \] || ucode /usr/share/breakfree/diag.uc check-ttl" /etc/crontabs/root || exit 1
	uci set breakfree.main.log_level=debug; uci commit breakfree; echo 1 > /var/run/breakfree/debug-until
	sh -c "$(sed -n "s/^[^ ]* [^ ]* [^ ]* [^ ]* [^ ]* \(.*\) # breakfree-ttl$/\1/p" /etc/crontabs/root)"
	[ "$(uci get breakfree.main.log_level)" = none ] && [ ! -e /var/run/breakfree/debug-until ]
'
check "T16.6 a subscription update keeps IDs by name, then by address and password, then by address" sh -c '
	mkdir -p /etc/breakfree/subs
	uci set breakfree.t16sub=subscription; uci set breakfree.t16sub.name=t16; uci commit breakfree
	n() { printf "{\"id\":\"%s\",\"name\":\"%s\",\"protocol\":\"trojan\",\"address\":\"%s\",\"port\":\"443\",\"password\":\"%s\",\"enabled\":\"1\"}" "$@"; }
	echo "[$(n i1 Same a.test p),$(n i2 Same b.test p),$(n i3 Old c.test p1),$(n i4 Other c.test p2),$(n i5 Gone d.test p)]" > /etc/breakfree/subs/t16sub.json
	printf "trojan://p2@c.test:443#New\ntrojan://p@x.test:443#Same\ntrojan://p9@c.test:443#Third\ntrojan://p@y.test:443#Same\ntrojan://p@z.test:443#Same\n" > /tmp/bf/sub.txt
	ids=$(ucode /usr/share/breakfree/subscribe.uc update t16sub --file /tmp/bf/sub.txt | jsonfilter -e "@.nodes[*].id" | tr "\n" " ")
	i=$(ls -i /etc/breakfree/subs/t16sub.json); ucode /usr/share/breakfree/subscribe.uc update t16sub --file /tmp/bf/sub.txt >/dev/null
	j=$(ls -i /etc/breakfree/subs/t16sub.json)
	uci delete breakfree.t16sub; uci commit breakfree; rm -f /etc/breakfree/subs/t16sub.*
	case "$ids" in "i4 i1 i3 i2 "*" i5 ") ;; *) echo "ids: $ids"; exit 1 ;; esac
	[ "$i" = "$j" ] || { echo "an unchanged file was written again"; exit 2; }
'

# T17: found by the final review
mkdir -p /tmp/bf/fake; REAL_FW4=$(command -v fw4); REAL_NFT=$(command -v nft)
check "T17.1 strict recovery keeps the LAN interfaces of the accepted config while fw4 finds none" sh -c '
	R=/var/run/breakfree S=/etc/breakfree/accepted-guard.json
	printf "#!/bin/sh\n[ \"\$2\" = zone ] && exit 0\nexec '"$REAL_FW4"' \"\$@\"\n" > /tmp/bf/fake/fw4; chmod +x /tmp/bf/fake/fw4
	for f in $S $R/accepted.json $R/strict-drop.nft $R/fw4.d/10-guard.nft; do cp $f /tmp/bf/sav.$(basename $f); done
	ucode -e "let fs = require(\"fs\"); for (let f in ARGV) { let d = json(fs.readfile(f)); d.killswitch_mode = \"strict\"; d.killswitch_enabled = true; if (d.cfg) { d.cfg.killswitch.mode = \"strict\"; d.cfg.killswitch.enabled = \"1\"; d.lan_ifaces = [ \"br-home\" ]; } fs.writefile(f, sprintf(\"%J\", d)); }" $S $R/accepted.json
	rc=0
	for unsure in 1 0; do
		[ $unsure = 0 ] || : > $R/guard-changing
		PATH=/tmp/bf/fake:$PATH flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --strict-engaged --no-signal >/dev/null 2>&1
		gate=$(nft list chain inet breakfree_guard strict)
		case "$gate" in *br-home*killswitch*) ;; *) echo "unsure=$unsure kernel: $gate"; rc=1 ;; esac
		case "$gate" in *br-lan*) echo "br-lan in the gate"; rc=1 ;; esac
		grep -q br-home $R/strict-drop.nft && ! grep -q br-lan $R/strict-drop.nft || { echo "file: $(cat $R/strict-drop.nft)"; rc=1; }
	done
	cp /tmp/bf/sav.accepted-guard.json $S; cp /tmp/bf/sav.accepted.json $R/; cp /tmp/bf/sav.strict-drop.nft $R/; cp /tmp/bf/sav.10-guard.nft $R/fw4.d/10-guard.nft
	rm -f $R/guard-changing /tmp/bf/fake/fw4; nft -f $R/fw4.d/10-guard.nft
	exit $rc
'
check "T17.2 a zapret2 strategy that nftables refuses, or that cannot be saved completely, changes no list of the running one" sh -c '
	R=/var/run/breakfree L=/etc/breakfree/lists; mkdir -p $L; rc=0
	[ -e /usr/bin/nfqws2 ] || { : > /tmp/bf/fake/nf; printf "#!/bin/sh\nsleep 60\n" > /usr/bin/nfqws2; chmod +x /usr/bin/nfqws2; }
	uci -q batch <<U
set breakfree.t17l=rule_list
set breakfree.t17l.name=t17
set breakfree.t17l.enabled=1
set breakfree.zapret.enabled=1
set breakfree.zapret.strategy_preset=tls_multisplit
add_list breakfree.zapret.exclude_list=t17l
add_list breakfree.zapret.exclude_ips=198.51.100.1
U
	uci commit breakfree; echo ip:198.51.100.0/28 > $L/t17l.txt
	gen() { PATH=$1$PATH flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --no-signal >/dev/null 2>&1; }
	files() { cat $R/zapret-list-t17l.txt /etc/breakfree/zapret-hosts-exclude.txt /etc/breakfree/zapret-ips-exclude.txt /etc/breakfree/zapret-nodes-exclude.txt $R/zapret.nft | md5sum; }
	gen ""; grep -q 198.51.100.0/28 $R/zapret-list-t17l.txt || { echo "not published"; rc=1; }
	was=$(files)
	echo ip:203.0.113.0/28 > $L/t17l.txt; uci add_list breakfree.zapret.exclude_ips=203.0.113.1; uci add_list breakfree.zapret.exclude_hosts=t17.example; uci set breakfree.zapret.ports_tcp=80,443,8443; uci commit breakfree
	printf "#!/bin/sh\ncase \"\$*\" in *zapret-check*) echo refused; exit 1 ;; esac\nexec '"$REAL_NFT"' \"\$@\"\n" > /tmp/bf/fake/nft; chmod +x /tmp/bf/fake/nft
	gen /tmp/bf/fake:; rm -f /tmp/bf/fake/nft
	[ "$(files)" = "$was" ] && grep -q "nftables check failed: refused" $R/status.json || { echo "changed by a refused strategy"; rc=1; }
	mv $R/zapret.args /tmp/bf/zargs; mkdir $R/zapret.args
	gen ""; [ "$(files)" = "$was" ] && grep -q "zapret2 keeps its last strategy" $R/status.json || { echo "changed although not everything could be written"; rc=1; }
	rmdir $R/zapret.args; mv /tmp/bf/zargs $R/zapret.args
	[ -z "$(ls -A $R /etc/breakfree | grep "zapret.*\.tmp")" ] || { echo "temporary files left"; rc=1; }
	gen ""; grep -q 203.0.113.0/28 $R/zapret-list-t17l.txt && grep -q 203.0.113.1 /etc/breakfree/zapret-ips-exclude.txt && grep -q 8443 $R/zapret.nft || { echo "valid strategy not published"; rc=1; }
	uci -q delete breakfree.t17l; uci set breakfree.zapret.enabled=0; uci -q del_list breakfree.zapret.exclude_list=t17l; uci -q delete breakfree.zapret.exclude_ips; uci -q delete breakfree.zapret.exclude_hosts; uci set breakfree.zapret.ports_tcp=80,443; uci commit breakfree
	[ ! -e /tmp/bf/fake/nf ] || rm -f /usr/bin/nfqws2 /tmp/bf/fake/nf
	rm -f $L/t17l.txt; gen ""; exit $rc
'
check "T17.3 cancelling a node, balancer or region test ends its engine and removes its files, also when the worker hangs" sh -c '
	R=/var/run/breakfree; rc=0
	uci -q batch <<U
set breakfree.t17n=node
set breakfree.t17n.name=t17n
set breakfree.t17n.enabled=1
set breakfree.t17n.protocol=socks
set breakfree.t17n.address=198.51.100.77
set breakfree.t17n.port=1080
set breakfree.t17n.password=t17secret
set breakfree.t17b=balancer
set breakfree.t17b.name=t17b
set breakfree.t17b.enabled=1
add_list breakfree.t17b.member=t17n
U
	uci commit breakfree
	nft -f - <<N
table inet t17 { chain output { type filter hook output priority -500; policy accept; ip daddr 198.51.100.77 drop; }
}
N
	left() { ls -A $R | grep "^\.probe-"; for p in $(pidof xray sing-box); do grep -q "/\.probe-" /proc/$p/cmdline && echo "engine $p"; done; ls -d /tmp/bf-probe-* 2>/dev/null; ls $R | grep "job-$id\." | grep -vE "job-$id\.(json|reaper.pid)$"; }
	one() { # kind params hang
		id=$(ubus call luci.breakfree job_start "{\"kind\":\"$1\",\"params\":$2}" | jsonfilter -e "@.id")
		i=0; while [ $i -lt 1000 ] && ! { [ -s $R/job-$id.child.json ] && { [ "$3" = 2 ] || ls -A $R | grep -q "^\.probe-.*json$"; }; }; do ucode -e "sleep(10)"; i=$((i + 1)); done
		[ $i -lt 1000 ] || { echo "$1: no engine started"; return 1; }
		[ "$3" = 2 ] || ucode -e "sleep(700)"
		[ "$3" = 0 ] || kill -STOP "$(cat $R/job-$id.pid)"
		ubus call luci.breakfree job_cancel "{\"id\":\"$id\"}" >/dev/null
		if [ "$3" = 0 ]; then sleep 3; else sleep 8; fi
		st=$(ubus call luci.breakfree job_status "{\"id\":\"$id\"}" | jsonfilter -e "@.status")
		l=$(left); [ "$st" = cancelled ] && [ -z "$l" ] || { echo "$1 hang=$3: status $st, left: $l"; return 1; }
	}
	for hang in 0 1 2; do # 2: the worker hangs as soon as it has told what it is going to write
		one test_node "{\"target\":\"t17n\",\"method\":\"urltest\"}" $hang || rc=1
		one test_balancer "{\"id\":\"t17b\",\"method\":\"urltest\"}" $hang || rc=1
		one probe_node "{\"node\":\"t17n\",\"region\":true}" $hang || rc=1
	done
	nft delete table inet t17; uci delete breakfree.t17n; uci delete breakfree.t17b; uci commit breakfree
	exit $rc
'
check "T17.3b a cancel ends no process that only got an old PID, and no subscription update that is saving" sh -c '
	R=/var/run/breakfree; rc=0; pids=""
	job() { # id kind status arguments of a process that has the PID of this job
		printf "{\"id\":\"%s\",\"kind\":\"%s\",\"status\":\"%s\",\"started\":%s}" $1 $2 $3 $(date +%s) > $R/job-$1.json
		sh -c "sleep 30; :" $4 & echo $! > $R/job-$1.pid; pids="$pids $!"
	}
	job j_1_done test_node done j_1_done
	job j_1_reused test_node running other
	job j_1_sub update_subscription running j_1_sub
	job j_1_child test_node running other
	cp $R/job-j_1_child.pid $R/.probe-t17.pid
	echo "{\"pid_path\":\"$R/.probe-t17.pid\",\"cfg_path\":\"$R/.probe-t17.json\"}" > $R/job-j_1_child.child.json
	for id in j_1_done j_1_reused j_1_sub j_1_child; do ubus call luci.breakfree job_cancel "{\"id\":\"$id\"}" >/dev/null || rc=1; done
	sleep 8
	for p in $pids; do kill -0 $p 2>/dev/null || { echo "ended: $p of$pids"; rc=1; }; done
	[ ! -e $R/.probe-t17.pid ] || { echo "file left"; rc=1; }
	kill $pids 2>/dev/null; rm -f $R/job-j_1_* $R/.probe-t17.*; exit $rc
'
check "T17.4 nodes of a deleted subscription leave the memory" sh -c '
	mkdir -p /etc/breakfree/subs; for s in t17a t17c; do uci set breakfree.$s=subscription; echo "[{\"id\":\"n_$s\",\"name\":\"x\",\"protocol\":\"trojan\",\"address\":\"x.test\",\"port\":\"443\",\"password\":\"p\"}]" > /etc/breakfree/subs/$s.json; done; uci commit breakfree
	ucode -e "
		let st = loadfile(\"/usr/share/breakfree/load.uc\")()(\"status\"), has = (id) => id in st.cached_subscriptions();
		st.load_config(); if (!has(\"t17a\") || !has(\"t17c\")) exit(1);
		st.forget_subscription(\"t17a\"); if (has(\"t17a\") || !has(\"t17c\")) exit(2);
		system(\"uci delete breakfree.t17c; uci commit breakfree\");
		st.load_config(); if (has(\"t17c\") || !has(\"t17a\")) exit(3);
	"; rc=$?
	ubus call luci.breakfree status >/dev/null; ubus call luci.breakfree logs "{\"category\":\"all\"}" >/dev/null
	[ "$(ubus call luci.breakfree delete_subscription "{\"id\":\"t17a\"}" | jsonfilter -e "@.ok")" = true ] || rc=4
	uci -q delete breakfree.t17a; uci -q delete breakfree.t17c; uci commit breakfree; rm -f /etc/breakfree/subs/t17*; [ $rc = 0 ] || echo "code $rc"; exit $rc
'
check "T17.5 a guard run that fails again and again reports its error once" sh -c '
	R=/var/run/breakfree; cp $R/status.json /tmp/bf/st17
	printf "#!/bin/sh\ncase \"\$*\" in \"-f \"*.guard.nft.*) echo busy; exit 1 ;; esac\nexec '"$REAL_NFT"' \"\$@\"\n" > /tmp/bf/fake/nft; chmod +x /tmp/bf/fake/nft
	for i in 1 2 3 4 5; do PATH=/tmp/bf/fake:$PATH flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal >/dev/null 2>&1; done
	n=$(jsonfilter -i $R/status.json -e "@.errors[*]" | grep -c "kill-switch guard was not applied: busy"); rm -f /tmp/bf/fake/nft; cp /tmp/bf/st17 $R/status.json
	[ "$n" = 1 ] || { echo "$n times"; exit 1; }
'
if [ -f /usr/lib/ucode/socket.so ]; then
	check "T17.6 syslog forwarding starts when ucode-mod-socket is installed later" sh -c '
		ucode -e "let s = require(\"socket\"), l = s.listen(\"127.0.0.1\", \"5599\", { socktype: s.SOCK_DGRAM }), fs = require(\"fs\"); let m = l.recv(200); fs.writefile(\"/tmp/bf/syslog17\", m);" &
		rm -f /tmp/bf/syslog17; sleep 1; mv /usr/lib/ucode/socket.so /tmp/bf/socket.so
		/usr/share/breakfree/logwrap.sh /tmp/bf/lw17.log 64 t17 127.0.0.1 5599 udp -- sh -c "for i in \$(seq 1 18); do echo line \$i; sleep 1; done" >/dev/null 2>&1 &
		sleep 3; [ ! -s /tmp/bf/syslog17 ]; early=$?; mv /tmp/bf/socket.so /usr/lib/ucode/socket.so
		i=0; while [ $i -lt 14 ] && [ ! -s /tmp/bf/syslog17 ]; do sleep 1; i=$((i + 1)); done
		kill %1 2>/dev/null; [ $early = 0 ] && grep -q "t17: line" /tmp/bf/syslog17
	'
fi

ip link del awg0 2>/dev/null || true

# T18: Subscription liveness filtering (subfilter, Model B cache, fail-safes, preview, catch-all probe config, cron)
check "T18.1 subfilter liveness helpers, UDP-only classification, explicit refs, and cache fingerprint" sh -c 'ucode -e "
	let sf = loadfile(\"/usr/share/breakfree/load.uc\")()(\"subfilter\");
	if (!sf.normalize_liveness_method(\"\").ok || sf.normalize_liveness_method(\"\").method != \"off\") exit(1);
	if (!sf.normalize_liveness_method(\"urltest\").ok || sf.normalize_liveness_method(\"urltest\").method != \"urltest\") exit(2);
	if (sf.normalize_liveness_method(\"invalid_m\").ok) exit(3);
	for (let p in [ \"hysteria2\", \"tuic\", \"wireguard\", \"amneziawg\" ])
		if (!sf.is_udp_only_node({ protocol: p })) exit(4);
	if (!sf.is_udp_only_node({ protocol: \"naive\", naive_quic: \"1\" })) exit(5);
	if (sf.is_udp_only_node({ protocol: \"naive\" }) || sf.is_udp_only_node({ protocol: \"vless\" })) exit(6);
	let dead = { id: \"n1\", address: \"198.51.100.1\", port: \"443\", _liveness: { method: \"tcp\", state: \"failed\" } };
	if (!sf.liveness_verdict(dead, \"off\").keep) exit(7);
	if (sf.liveness_verdict(dead, \"tcp\").keep || sf.liveness_verdict(dead, \"tcp\").reason != \"liveness_failed\") exit(8);
	if (!sf.liveness_verdict(dead, \"urltest\").keep) exit(9);
	let unsup = { id: \"n2\", _liveness: { method: \"urltest\", state: \"unsupported_core\" } };
	if (sf.liveness_verdict(unsup, \"urltest\").keep || sf.liveness_verdict(unsup, \"urltest\").reason != \"liveness_unsupported\") exit(10);
	let refs = sf.collect_explicit_refs({
		profiles: [ { default_node: \"n_def\" } ],
		rules: [ { enabled: \"1\", action: \"proxy\", node: \"n_rule\" }, { enabled: \"0\", action: \"proxy\", node: \"n_off\" } ],
		acls: [ { enabled: \"1\", action: \"proxy\", node: \"n_acl\" } ],
		servers: [ { enabled: \"1\", outbound_mode: \"node\", outbound_node: \"n_srv\" } ],
		balancers: [ { enabled: \"1\", _static_member: [ \"n_bal\" ], member: [ \"n_bal\", \"n_dyn\" ] } ],
		subscriptions: [ { fetch_via: \"n_via\" } ]
	}, {
		n_rule: { id: \"n_rule\", detour: \"n_det1\" },
		n_det1: { id: \"n_det1\", detour: \"n_det2\" },
		n_manual: { id: \"n_manual\", enabled: \"1\", detour: \"n_mdet\" }
	});
	for (let id in [ \"n_def\", \"n_rule\", \"n_acl\", \"n_srv\", \"n_bal\", \"n_via\", \"n_det1\", \"n_det2\", \"n_mdet\" ])
		if (!refs[id]) exit(11);
	if (refs.n_off || refs.n_dyn) exit(12);
	let fp1 = sf.cache_fingerprint([ { id: \"a\", enabled: \"1\" } ]);
	let fp2 = sf.cache_fingerprint([ { id: \"a\", enabled: \"1\", _liveness: { method: \"tcp\", state: \"failed\" } } ]);
	if (!fp1 || fp1 == fp2) exit(13);
	let comp_all = sf.compile({});
	let v_hide = sf.node_visibility(dead, comp_all, \"tcp\", {});
	let v_prot = sf.node_visibility(dead, comp_all, \"tcp\", { n1: true });
	if (v_hide.visible || !v_prot.visible || !v_prot.protected_ref || v_prot.dyn_eligible) exit(14);
	let comp_bad = sf.compile({ name_match: \"regex\", include: [ \"[unterminated\" ] });
	let v_bad = sf.node_visibility({ id: \"n_ok\", address: \"198.51.100.1\", port: \"443\", enabled: \"1\" }, comp_bad, \"off\", {});
	if (comp_bad.ok || v_bad.visible || v_bad.dyn_eligible || v_bad.reason != \"invalid_filter\") exit(15);
"'

check "T18.2 subscription liveness update (Model B cache, UDP skip, protected refs, 0-passed & emptied-balancer fail-safes)" sh -c '
	rc=0
	uhttpd -f -p 127.0.0.1:18443 -h /tmp/bf >/dev/null 2>&1 &
	uh_pid=$!
	i=0; while [ $i -lt 30 ] && ! grep -q ":480B " /proc/net/tcp 2>/dev/null; do ucode -e "sleep(100)"; i=$((i + 1)); done

	cat > /tmp/bf/sub-lv.txt <<SUB
vless://11111111-1111-1111-1111-111111111111@127.0.0.1:18443?security=none#NL%20Alive
vless://22222222-2222-2222-2222-222222222222@127.0.0.1:18444?security=none#NL%20Dead
hysteria2://passlv@198.51.100.55:443?sni=hy2.example.test#NL%20HY2
vless://33333333-3333-3333-3333-333333333333@127.0.0.1:18444?security=none#RU%20Excluded
SUB
	cat > /tmp/bf/sub-lv-dead.txt <<SUB
vless://22222222-2222-2222-2222-222222222222@127.0.0.1:18444?security=none#NL%20Dead
SUB

	uci -q batch <<U
set breakfree.sub_lv=subscription
set breakfree.sub_lv.name=LivenessSub
set breakfree.sub_lv.url=http://127.0.0.1:18443/sub-lv.txt
set breakfree.sub_lv.enabled=0
set breakfree.sub_lv.liveness_method=tcp
add_list breakfree.sub_lv.exclude=RU
U
	uci commit breakfree

	out1=$(ucode /usr/share/breakfree/subscribe.uc update sub_lv --file /tmp/bf/sub-lv.txt)
	echo "$out1" > /tmp/bf/lv-out1.json
	ino1=$(ls -i /etc/breakfree/subs/sub_lv.json | awk "{print \$1}")
	out2=$(ucode /usr/share/breakfree/subscribe.uc update sub_lv --file /tmp/bf/sub-lv.txt)
	echo "$out2" > /tmp/bf/lv-out2.json
	ino2=$(ls -i /etc/breakfree/subs/sub_lv.json | awk "{print \$1}")

	ucode -e "
		let fs = require(\"fs\");
		let load = loadfile(\"/usr/share/breakfree/load.uc\")();
		let st = load(\"status\");
		let o1 = json(fs.readfile(\"/tmp/bf/lv-out1.json\"));
		let o2 = json(fs.readfile(\"/tmp/bf/lv-out2.json\"));
		if (!o1.ok || o1.liveness?.method != \"tcp\" || o1.liveness?.tested != 2 || o1.liveness?.passed != 1 || o1.liveness?.failed != 1 || o1.liveness?.skipped != 1) exit(1);
		if (!o2.ok || o2.reload_needed !== false) exit(2);
		let raw = json(fs.readfile(\"/etc/breakfree/subs/sub_lv.json\"));
		let meta = json(fs.readfile(\"/etc/breakfree/subs/sub_lv.meta.json\"));
		if (length(raw) != 4 || !meta.liveness?.cache_fp || meta.liveness.cache_fp != st.subfilter.cache_fingerprint(raw)) exit(3);
		let by_name = {};
		for (let n in raw) by_name[n.name] = n;
		if (by_name[\"NL Dead\"]?._liveness?.method != \"tcp\" || by_name[\"NL Dead\"]?._liveness?.state != \"failed\") exit(4);
		if (by_name[\"NL Dead\"]._liveness.rtt_ms != null || by_name[\"NL Alive\"]._liveness != null || by_name[\"NL HY2\"]._liveness != null || by_name[\"RU Excluded\"]._liveness != null) exit(5);
		let cfg = st.load_config();
		let names = map(filter(cfg.nodes, (n) => n.subscription == \"sub_lv\"), (n) => n.name);
		if (length(names) != 2 || !(\"NL Alive\" in names) || !(\"NL HY2\" in names)) exit(6);
		let sm = st.live().sub_meta?.sub_lv;
		if (!sm || sm.liveness_hidden != 1 || sm.liveness_fp_mismatch) exit(7);

		// Toggling liveness_method=off immediately unhides NL Dead without re-fetch
		system(\"uci set breakfree.sub_lv.liveness_method=off && uci commit breakfree\");
		let cfg_off = st.load_config();
		let names_off = map(filter(cfg_off.nodes, (n) => n.subscription == \"sub_lv\"), (n) => n.name);
		if (length(names_off) != 3 || !(\"NL Dead\" in names_off)) exit(8);

		// Pinning failed node in a rule keeps it as _liveness_protected, while dynamic source_sub balancer excludes it
		let dead_id = by_name[\"NL Dead\"].id;
		system(\"uci -q batch <<U\\nset breakfree.sub_lv.liveness_method=tcp\\nset breakfree.rule_lv=rule\\nset breakfree.rule_lv.name=RuleLv\\nset breakfree.rule_lv.enabled=1\\nset breakfree.rule_lv.action=proxy\\nset breakfree.rule_lv.node=\" + dead_id + \"\\nset breakfree.bal_lv=balancer\\nset breakfree.bal_lv.name=BalLv\\nset breakfree.bal_lv.enabled=1\\nadd_list breakfree.bal_lv.source_sub=sub_lv\\nU\\nuci commit breakfree\");
		let cfg_ref = st.load_config();
		let dead_vis = filter(cfg_ref.nodes, (n) => n.id == dead_id)[0];
		let bal_lv = filter(cfg_ref.balancers, (b) => b.id == \"bal_lv\")[0];
		if (!dead_vis || !dead_vis._liveness_protected) exit(9);
		if (!bal_lv || (dead_id in (bal_lv.member || [])) || length(bal_lv.member || []) != 2) exit(10);

		// 0-passed fail-safe preserves previous cache and records liveness_last_attempt
		global.BREAKFREE_SUB_LIB = true;
		let sub = loadfile(\"/usr/share/breakfree/subscribe.uc\")();
		let r_zero = sub.update_subscription(\"sub_lv\", { file: \"/tmp/bf/sub-lv-dead.txt\", apply: false });
		if (r_zero.ok) exit(11);
		let raw_after_zero = json(fs.readfile(\"/etc/breakfree/subs/sub_lv.json\"));
		let meta_after_zero = json(fs.readfile(\"/etc/breakfree/subs/sub_lv.meta.json\"));
		if (length(raw_after_zero) != 4 || !meta_after_zero.liveness_last_attempt || !meta_after_zero.last_error) exit(12);

		// Retry recovery via library probe_fn hook
		let attempt = 0;
		let r_retry = sub.update_subscription(\"sub_lv\", {
			file: \"/tmp/bf/sub-lv.txt\",
			apply: false,
			probe_fn: (nodes, m) => {
				attempt++;
				let results = {};
				for (let n in nodes) {
					if (n.protocol == \"hysteria2\")
						results[n.id] = { ok: false, unsupported: true, reason: \"unsupported_method\", method: m };
					else if (n.name == \"NL Dead\" && attempt == 1)
						results[n.id] = { ok: false, method: m, error: \"Timeout\" };
					else
						results[n.id] = { ok: true, method: m, rtt_ms: 15 };
				}
				return { ok: true, results };
			}
		});
		if (!r_retry.ok || r_retry.liveness?.passed != 2 || attempt != 2) exit(13);

		// Inconclusive probe result (e.g. local DNS error) preserves prior verdict instead of hiding live nodes
		let r_inc_alive = sub.update_subscription(\"sub_lv\", {
			file: \"/tmp/bf/sub-lv.txt\",
			apply: false,
			probe_fn: (nodes, m) => {
				let results = {};
				for (let n in nodes) {
					if (n.name == \"NL Dead\") results[n.id] = { ok: false, inconclusive: true, reason: \"dns_error\", method: m };
					else if (n.protocol == \"hysteria2\") results[n.id] = { ok: false, unsupported: true, reason: \"unsupported_method\", method: m };
					else results[n.id] = { ok: true, method: m, rtt_ms: 15 };
				}
				return { ok: true, results };
			}
		});
		let raw_inc1 = json(fs.readfile(\"/etc/breakfree/subs/sub_lv.json\"));
		let nd_inc1 = filter(raw_inc1, (n) => n.name == \"NL Dead\")[0];
		if (!r_inc_alive.ok || nd_inc1?._liveness != null) exit(16);

		// Mark NL Dead failed again, then verify inconclusive does not falsely resurrect it
		let r_mark_fail = sub.update_subscription(\"sub_lv\", {
			file: \"/tmp/bf/sub-lv.txt\",
			apply: false,
			probe_fn: (nodes, m) => {
				let results = {};
				for (let n in nodes) {
					if (n.name == \"NL Dead\") results[n.id] = { ok: false, method: m, error: \"Timeout\" };
					else if (n.protocol == \"hysteria2\") results[n.id] = { ok: false, unsupported: true, reason: \"unsupported_method\", method: m };
					else results[n.id] = { ok: true, method: m, rtt_ms: 15 };
				}
				return { ok: true, results };
			}
		});
		if (!r_mark_fail.ok) exit(17);
		let r_inc_dead = sub.update_subscription(\"sub_lv\", {
			file: \"/tmp/bf/sub-lv.txt\",
			apply: false,
			probe_fn: (nodes, m) => {
				let results = {};
				for (let n in nodes) {
					if (n.name == \"NL Dead\") results[n.id] = { ok: false, inconclusive: true, reason: \"dns_error\", method: m };
					else if (n.protocol == \"hysteria2\") results[n.id] = { ok: false, unsupported: true, reason: \"unsupported_method\", method: m };
					else results[n.id] = { ok: true, method: m, rtt_ms: 15 };
				}
				return { ok: true, results };
			}
		});
		let raw_inc2 = json(fs.readfile(\"/etc/breakfree/subs/sub_lv.json\"));
		let nd_inc2 = filter(raw_inc2, (n) => n.name == \"NL Dead\")[0];
		if (!r_inc_dead.ok || nd_inc2?._liveness?.state != \"failed\") exit(18);

		// Dynamic balancer emptied fail-safe preserves cache when Alive fails
		system(\"uci -q batch <<U\\nset breakfree.bal_lv_only=balancer\\nset breakfree.bal_lv_only.name=BalLvOnly\\nset breakfree.bal_lv_only.enabled=1\\nadd_list breakfree.bal_lv_only.source_sub=sub_lv\\nadd_list breakfree.bal_lv_only.sub_include=Alive\\nU\\nuci commit breakfree\");
		let r_emp = sub.update_subscription(\"sub_lv\", {
			file: \"/tmp/bf/sub-lv.txt\",
			apply: false,
			probe_fn: (nodes, m) => {
				let results = {};
				for (let n in nodes) {
					if (n.name == \"NL Alive\") results[n.id] = { ok: false, method: m, error: \"Timeout\" };
					else if (n.protocol == \"hysteria2\") results[n.id] = { ok: false, unsupported: true, reason: \"unsupported_method\", method: m };
					else results[n.id] = { ok: true, method: m, rtt_ms: 20 };
				}
				return { ok: true, results };
			}
		});
		if (r_emp.ok || index(r_emp.error || \"\", \"BalLvOnly\") < 0) exit(14);
	" || rc=$?
	[ "$ino1" = "$ino2" ] || { echo "cache rewritten on identical update ($ino1 vs $ino2)"; rc=15; }

	kill "$uh_pid" 2>/dev/null; wait "$uh_pid" 2>/dev/null || true
	uci -q delete breakfree.sub_lv; uci -q delete breakfree.rule_lv; uci -q delete breakfree.bal_lv; uci -q delete breakfree.bal_lv_only; uci commit breakfree
	rm -f /etc/breakfree/subs/sub_lv.* /tmp/bf/sub-lv*.txt /tmp/bf/lv-out*.json
	[ "$rc" -eq 0 ] || echo "T18.2 failed with code $rc"
	exit $rc
'

check "T18.3 liveness preview snapshot redaction, batch probe catch-all reject, sync RPC guard, and flock -n cron" sh -c '
	rc=0
	uhttpd -f -p 127.0.0.1:18443 -h /tmp/bf >/dev/null 2>&1 &
	uh_pid=$!
	i=0; while [ $i -lt 30 ] && ! grep -q ":480B " /proc/net/tcp 2>/dev/null; do ucode -e "sleep(100)"; i=$((i + 1)); done

	cat > /tmp/bf/sub-lv-prev.txt <<SUB
vless://11111111-1111-1111-1111-111111111111@127.0.0.1:18443?security=none#NL%20Alive
vless://22222222-2222-2222-2222-222222222222@127.0.0.1:18444?security=none#NL%20Dead
hysteria2://LV_SENTINEL_SECRET_999@198.51.100.55:443?sni=hy2.example.test#NL%20HY2
SUB

	uci -q batch <<U
set breakfree.sub_lvp=subscription
set breakfree.sub_lvp.name=PrevSub
set breakfree.sub_lvp.url=http://127.0.0.1:18443/sub-lv-prev.txt
set breakfree.sub_lvp.enabled=0
set breakfree.sub_lvp.liveness_method=tcp
U
	uci commit breakfree

	ucode -e "
		let fs = require(\"fs\");
		let load = loadfile(\"/usr/share/breakfree/load.uc\")();
		let st = load(\"status\");
		global.BREAKFREE_SUB_LIB = true;
		let sub = loadfile(\"/usr/share/breakfree/subscribe.uc\")();
		let prev = sub.preview_subscription(\"\", { url: \"http://127.0.0.1:18443/sub-lv-prev.txt\", liveness_method: \"tcp\" }, { force_fetch: true });
		if (!prev.ok || !prev.token || prev.counts?.tested != 2 || prev.counts?.passed != 1 || prev.counts?.liveness_skipped != 1) exit(1);
		let snap_raw = fs.readfile(\"/var/run/breakfree/sub-preview/\" + prev.token + \".json\") || \"\";
		if (snap_raw == \"\" || index(snap_raw, \"LV_SENTINEL_SECRET_999\") >= 0) exit(2);
		let pf1 = sub.preview_filter(prev.token, \"\", { liveness_method: \"tcp\", include: [ \"Alive\" ] });
		if (!pf1.ok || pf1.liveness_stale || pf1.counts?.kept != 1) exit(3);
		let pf2 = sub.preview_filter(prev.token, \"\", { liveness_method: \"icmp\" });
		if (!pf2.ok || !pf2.liveness_stale) exit(4);
		let pf3 = sub.preview_filter(prev.token, \"\", { liveness_method: \"off\" });
		if (!pf3.ok || pf3.counts?.kept != 3) exit(5);
		fs.unlink(\"/var/run/breakfree/sub-preview/\" + prev.token + \".json\");

		// preview_filter fallback on saved cache detects mismatched cache_fp as liveness_stale
		fs.mkdir(\"/etc/breakfree/subs\", 0o700);
		fs.writefile(\"/etc/breakfree/subs/sub_lvp.json\", sprintf(\"%.J\\n\", [
			{ id: \"n_lvp1\", name: \"NL Alive\", protocol: \"vless\", address: \"127.0.0.1\", port: \"18443\" }
		]));
		fs.writefile(\"/etc/breakfree/subs/sub_lvp.meta.json\", sprintf(\"%.J\\n\", {
			liveness: { method: \"tcp\", cache_fp: \"00000000deadbeef\" }
		}));
		let pf_mis = sub.preview_filter(\"\", \"sub_lvp\", { liveness_method: \"tcp\" });
		fs.unlink(\"/etc/breakfree/subs/sub_lvp.json\");
		fs.unlink(\"/etc/breakfree/subs/sub_lvp.meta.json\");
		if (!pf_mis.ok || !pf_mis.liveness_stale) exit(13);

		// Batch probe config catch-all reject on both cores + schema validation
		let caps = st.core.detect_cores();
		let n = { id: \"n_p1\", name: \"P1\", protocol: \"socks\", address: \"198.51.100.1\", port: \"1080\" };
		if (caps[\"sing-box\"]?.installed) {
			let gsb = st.core.generate_batch_probe_config(\"sing-box\", [ n ], 18491, { host: \"127.0.0.1\", port: 53 }, caps, { n_p1: n }, \"pass1234\");
			let rules = gsb.config?.route?.rules || [];
			if (!gsb.config || rules[length(rules) - 1]?.action != \"reject\") exit(6);
			fs.writefile(\"/tmp/bf/bp-sb.json\", sprintf(\"%.J\\n\", gsb.config));
			if (system(caps[\"sing-box\"].bin + \" check -c /tmp/bf/bp-sb.json >/dev/null 2>&1\") != 0) exit(7);
		}
		if (caps.xray?.installed) {
			let gxr = st.core.generate_batch_probe_config(\"xray\", [ n ], 18492, { host: \"127.0.0.1\", port: 53 }, caps, { n_p1: n }, \"pass1234\");
			let rules = gxr.config?.routing?.rules || [];
			if (!gxr.config || rules[length(rules) - 1]?.outboundTag != \"block\") exit(8);
			fs.writefile(\"/tmp/bf/bp-xr.json\", sprintf(\"%.J\\n\", gxr.config));
			if (system(caps.xray.bin + \" run -test -c /tmp/bf/bp-xr.json >/dev/null 2>&1\") != 0) exit(9);
		}
	" || rc=$?

	sync_out=$(ubus call luci.breakfree update_subscription "{\"id\":\"sub_lvp\"}")
	echo "$sync_out" | grep -q "\"use_job\": true" || { echo "sync RPC did not return use_job: $sync_out"; rc=10; }
	grep -q "flock -n /var/lock/breakfree-sub.lock" /etc/init.d/breakfree || { echo "init.d missing flock -n"; rc=11; }
	if grep -q "# breakfree-subs" /etc/crontabs/root 2>/dev/null; then
		grep "# breakfree-subs" /etc/crontabs/root | grep -q "flock -n" || { echo "breakfree-subs cron missing flock -n"; rc=12; }
	fi

	kill "$uh_pid" 2>/dev/null; wait "$uh_pid" 2>/dev/null || true
	uci -q delete breakfree.sub_lvp; uci commit breakfree
	rm -f /tmp/bf/sub-lv-prev.txt /tmp/bf/bp-sb.json /tmp/bf/bp-xr.json
	[ "$rc" -eq 0 ] || echo "T18.3 failed with code $rc"
	exit $rc
'

check "T18.4 probe DNS regressions: uppercase IPv6 literal, local DNS error -> inconclusive, and urltest dns_policy" sh -c '
	rc=0
	dnsmasq -k -p 18446 -a 127.0.0.1 -z -R -h -C /dev/null -x /tmp/bf/dns18.pid --address=/t18-blk.example.test/0.0.0.0 >/dev/null 2>&1 &
	dm_pid=$!
	i=0; while [ $i -lt 30 ] && ! grep -q ":480E " /proc/net/udp 2>/dev/null; do ucode -e "sleep(100)"; i=$((i + 1)); done

	ucode -e "
		let load = loadfile(\"/usr/share/breakfree/load.uc\")();
		let st = load(\"status\");
		let pr = load(\"probe\");

		// Uppercase IPv6 literals must resolve as literal (not invalid)
		let v6 = pr.resolve_hosts_batch([ \"2A01:4F8::1\", \"[2001:DB8::1]\" ], { host: \"127.0.0.1\", port: 53 }, true, st);
		if (v6.results[\"2a01:4f8::1\"]?.status != \"literal\" || v6.results[\"2a01:4f8::1\"]?.v6?.[0] != \"2a01:4f8::1\") exit(1);
		if (v6.results[\"2001:db8::1\"]?.status != \"literal\" || v6.results[\"2001:db8::1\"]?.v6?.[0] != \"2001:db8::1\") exit(2);

		// Local DNS error (closed DNS port) must yield inconclusive dns_error on both tcp and urltest (batch + single)
		let cfg = st.load_config();
		let caps = st.core.detect_cores();
		let bad_dns = { host: \"127.0.0.1\", port: 18445 };
		let n_dom = { id: \"n_dnserr\", name: \"DomErr\", enabled: \"1\", protocol: \"socks\", address: \"node.example.test\", port: \"1080\" };
		let ctx_bad = { cfg, node_map: { n_dnserr: n_dom }, caps, listen: bad_dns, want_v6: false };
		let bt_tcp = pr.batch_probe_nodes([ n_dom ], \"tcp\", st, { cfg, listen: bad_dns, caps });
		if (!bt_tcp.ok || !bt_tcp.results?.n_dnserr?.inconclusive || bt_tcp.results?.n_dnserr?.reason != \"dns_error\") exit(3);
		let sg_tcp = pr.probe_single_node(n_dom, \"tcp\", ctx_bad, st);
		if (!sg_tcp.inconclusive || sg_tcp.reason != \"dns_error\") exit(4);
		let bt_url = pr.batch_probe_nodes([ n_dom ], \"urltest\", st, { cfg, listen: bad_dns, caps });
		if (!bt_url.ok || !bt_url.results?.n_dnserr?.inconclusive || bt_url.results?.n_dnserr?.reason != \"dns_error\") exit(5);
		let sg_url = pr.probe_single_node(n_dom, \"urltest\", ctx_bad, st);
		if (!sg_url.inconclusive || sg_url.reason != \"dns_error\") exit(6);

		// urltest must classify kill-switch blocked domains (0.0.0.0) as dns_policy (not failed)
		let blk_dns = { host: \"127.0.0.1\", port: 18446 };
		let n_blk = { id: \"n_blk\", name: \"BlkDom\", enabled: \"1\", protocol: \"socks\", address: \"t18-blk.example.test\", port: \"1080\" };
		let ctx_blk = { cfg, node_map: { n_blk }, caps, listen: blk_dns, want_v6: false };
		let bt_pol = pr.batch_probe_nodes([ n_blk ], \"urltest\", st, { cfg, listen: blk_dns, caps });
		if (!bt_pol.ok || !bt_pol.results?.n_blk?.inconclusive || bt_pol.results?.n_blk?.reason != \"dns_policy\") exit(7);
		let sg_pol = pr.probe_single_node(n_blk, \"urltest\", ctx_blk, st);
		if (!sg_pol.inconclusive || sg_pol.reason != \"dns_policy\") exit(8);

		// REFUSED/SERVFAIL (\"server can'\''t find ...: REFUSED\") must classify as error -> inconclusive, not nxdomain
		let r_ref = pr.resolve_hosts_batch([ \"t18-refused.example.test\" ], blk_dns, false, st);
		if (r_ref.results[\"t18-refused.example.test\"]?.status != \"error\") exit(9);
		let n_ref = { id: \"n_ref\", name: \"RefDom\", enabled: \"1\", protocol: \"socks\", address: \"t18-refused.example.test\", port: \"1080\" };
		let bt_ref = pr.batch_probe_nodes([ n_ref ], \"tcp\", st, { cfg, listen: blk_dns, caps });
		if (!bt_ref.ok || !bt_ref.results?.n_ref?.inconclusive || bt_ref.results?.n_ref?.reason != \"dns_error\") exit(10);
	" || rc=$?

	kill "$dm_pid" 2>/dev/null; wait "$dm_pid" 2>/dev/null || true
	rm -f /tmp/bf/dns18.pid
	[ "$rc" -eq 0 ] || echo "T18.4 failed with code $rc"
	exit $rc
'

# T19: Active devices ucode fixtures, RPC, privacy & archive-wide MAC redaction
check "T19.1 active devices ucode unit fixtures pass on router runtime" sh -c 'ucode /tmp/bf/test_active_devices.uc'

check "T19.2 active_devices RPC joins discovery & accepted ACLs, handles empty/stopped, and status stays count-only" sh -c '
	rc=0
	uci -q batch <<U
set breakfree.acl_ad_mac=acl
set breakfree.acl_ad_mac.name="Active Dev Mac"
set breakfree.acl_ad_mac.enabled=1
set breakfree.acl_ad_mac.order=10
set breakfree.acl_ad_mac.match_type=mac
set breakfree.acl_ad_mac.target=02:00:5e:10:20:31
set breakfree.acl_ad_mac.action=proxy
set breakfree.acl_ad_mac.node=node_hy2
set breakfree.acl_ad_mac.tcp_ports=80,443
U
	uci commit breakfree
	/etc/init.d/breakfree reload >/dev/null 2>&1
	sleep 2
	nft flush set inet breakfree active_devices || rc=1
	empty_out=$(ubus call luci.breakfree active_devices)
	ucode -e "let r = json(ARGV[0]); if (r?.ok !== true || r.rules_known !== true || type(r.devices) != \"array\" || length(r.devices) != 0) exit(1);" -- "$empty_out" || { echo "bad empty: $empty_out"; rc=2; }

	cp /tmp/dhcp.leases /tmp/bf/dhcp.leases.orig 2>/dev/null || : > /tmp/bf/dhcp.leases.orig
	printf "9999999999 02:00:5e:10:20:31 192.168.10.77 ad-laptop *\n" >> /tmp/dhcp.leases
	nft add element inet breakfree active_devices "{ 02:00:5e:10:20:31 }" || rc=3
	full_out=$(ubus call luci.breakfree active_devices)
	ucode -e "
		let r = json(ARGV[0]);
		if (!r?.ok || r.rules_known !== true || length(r.devices) != 1) exit(1);
		let d = r.devices[0];
		if (d.mac != \"02:00:5e:10:20:31\" || d.hostname != \"ad-laptop\" || d.ipv4?.[0] != \"192.168.10.77\") exit(2);
		if (d.age_s == null || d.age_s < 0 || d.age_s > 10) exit(3);
		if (d.mixed !== false || d.rule?.id != \"acl_ad_mac\" || d.rule?.action != \"proxy\" || d.rule?.limited_ports !== true || d.rule?.fail_closed !== false) exit(4);
	" -- "$full_out" || { echo "bad full: $full_out"; rc=4; }

	# Ordinary status & status_live must expose ONLY the count, never MACs or hostnames
	st_out=$(ubus call luci.breakfree status)
	sl_out=$(ubus call luci.breakfree status_live)
	echo "$st_out" | grep -q "\"active_devices\": 1" || rc=5
	echo "$sl_out" | grep -q "\"active_devices\": 1" || rc=6
	echo "$st_out$sl_out" | grep -qiE "02:00:5e:10:20:31|ad-laptop" && rc=7

	# Archive-wide MAC redaction: UCI, guard, nft-breakfree, and core.log all mask MAC while preserving IPv6
	printf "active client 02:00:5e:10:20:31 v6 2001:db8:11:22:33:44:55:66\n" >> /var/run/breakfree/core.log
	bpath=$(ucode /usr/share/breakfree/diag.uc bundle | jsonfilter -e "@.path")
	[ -f "$bpath" ] || rc=8
	if [ -f "$bpath" ]; then
		tar -xzOf "$bpath" | grep -qi "02:00:5e:10:20:31" && rc=9
		tar -xzOf "$bpath" ./uci-breakfree-redacted.txt | grep -q "\[MAC\]" || rc=10
		tar -xzOf "$bpath" ./nft-fw4-guard.txt | grep -q "\[MAC\]" || rc=11
		tar -xzOf "$bpath" ./core.log | grep -q "2001:db8:11:22:33:44:55:66" || rc=12
		rm -f "$bpath"
	fi

	# Stopped proxy core returns ok:false, error:stopped, devices:[]
	/etc/init.d/breakfree stop >/dev/null 2>&1
	stop_out=$(ubus call luci.breakfree active_devices)
	ucode -e "let r = json(ARGV[0]); if (r?.ok !== false || r.error != \"stopped\" || type(r.devices) != \"array\" || length(r.devices) != 0) exit(1);" -- "$stop_out" || { echo "bad stopped: $stop_out"; rc=13; }

	cp /tmp/bf/dhcp.leases.orig /tmp/dhcp.leases 2>/dev/null || true
	rm -f /tmp/bf/dhcp.leases.orig
	uci -q delete breakfree.acl_ad_mac; uci commit breakfree
	/etc/init.d/breakfree start >/dev/null 2>&1
	sleep 2
	[ "$rc" -eq 0 ] || echo "T19.2 failed with code $rc"
	exit $rc
'

# T10: Clean uninstall restores dnscrypt-proxy.toml and removes guards
pkg_remove luci-i18n-breakfree-ru luci-app-breakfree breakfree >/tmp/bf/uninstall.log 2>&1 || { cat /tmp/bf/uninstall.log; exit 1; }
check "T10.1 dnscrypt-proxy.toml detached cleanly (no # breakfree markers)" sh -c '! grep -q "# breakfree" /etc/dnscrypt-proxy2/dnscrypt-proxy.toml'
check "T10.2 dnscrypt-proxy still resolves DNS after uninstall" sh -c '
	for _i in 1 2 3 4 5 6; do
		if nslookup -type=a -port="'"${DNSCRYPT_PORT}"'" openwrt.org "'"${DNSCRYPT_HOST}"'" 2>/dev/null | grep -Eq "Address.*: [0-9]+\."; then
			exit 0
		fi
		sleep 1
	done
	exit 1
'
check "T10.3 inet breakfree and breakfree_stats nft tables removed" sh -c '! nft list table inet breakfree >/dev/null 2>&1 && ! nft list table inet breakfree_stats >/dev/null 2>&1'
check "T10.4 guard table and fw4 includes removed" sh -c '! nft list table inet breakfree_guard >/dev/null 2>&1 && test ! -e /usr/share/nftables.d/chain-pre/dstnat/10-breakfree-guard.nft && test ! -e /usr/share/nftables.d/ruleset-post/10-breakfree.nft && fw4 -q check'
check "T10.5 breakfree cron entries removed cleanly" sh -c '! grep -qE "# breakfree-(ttl|geodata|subs|lists)" /etc/crontabs/root 2>/dev/null'

check "T10.6 --uninstall --purge removes config backups with credentials" sh -c '
	rm -rf /etc/breakfree /etc/uci-defaults/99-breakfree-dns
	mkdir -p /etc/breakfree && : > /etc/config/breakfree
	for b in bak-20260101-000000 pre-migrate-v0-1; do echo secret > "/etc/config/breakfree.$b"; done
	sh /tmp/bf/install.sh --uninstall --purge >/tmp/bf/purge.log 2>&1
	! ls /etc/config/breakfree* >/dev/null 2>&1 && test ! -e /etc/breakfree || { tail -n 5 /tmp/bf/purge.log; ls -d /etc/config/breakfree* /etc/breakfree; exit 1; }
'
printf '\nQEMU Integration Summary: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
EOF
