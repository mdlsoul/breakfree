#!/bin/sh
# leak.sh - packet-level kill-switch suite. Other tests check rules and configs; this one counts
# packets that reach the "internet" from the router's own address while settings change.
#
# Usage: sh tests/integration/leak.sh [--instance N] [--openwrt-version VER] [--core xray|sing-box] [--mode per_service|strict] [--part changes|failures] [--boot-only] [--keep]
#
# Topology inside a disposable VM (no external network is used):
#   netns bf_lan (client) -- br-lan [router, breakfree] vw0 -- netns bf_wan (internet + two SOCKS nodes)
#
# Traffic classes, sent continuously by leakgen while each scenario runs:
#   P  proxy rule with "Block without proxy"    must never arrive directly
#   U  proxy rule without that option           must not arrive directly while settings change
#   B, C  block rules (C on an uncommon port)   must not arrive while breakfree is in charge
#   T  DNS over TLS port 853                    must never arrive
#   F  FakeDNS address                          must never arrive
#   D, E  no rule (E on a port that is not captured), X direct exception inside U
#                                               must arrive directly (positive control)
#
# Part "changes" also checks that game and call UDP without a rule is forwarded by the kernel and never
# enters the core, and that zapret queues only the first packets of such a flow.
#
# shellcheck shell=sh

set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
INSTANCE=20
OPENWRT_VER="${OPENWRT_VERSION:-25.12.5}"
CORES=""
MODES="per_service strict"
KEEP=0
BOOT_ONLY=0
PARTS="changes failures"

while [ "$#" -gt 0 ]; do
	case "$1" in
		--instance) INSTANCE="$2"; shift ;;
		--openwrt-version) OPENWRT_VER="$2"; shift ;;
		--core) CORES="$2"; shift ;;
		--mode) MODES="$2"; shift ;;
		--part) PARTS="$2"; shift ;;
		--boot-only) BOOT_ONLY=1 ;;
		--keep) KEEP=1 ;;
		*) echo "usage: $0 [--instance N] [--openwrt-version VER] [--core xray|sing-box] [--mode per_service|strict] [--part changes|failures] [--boot-only] [--keep]" >&2; exit 2 ;;
	esac
	shift
done
# OpenWrt 23.05 ships sing-box 1.11, which is older than breakfree supports
[ -n "$CORES" ] || case "$OPENWRT_VER" in 23.05.*) CORES="xray" ;; *) CORES="xray sing-box" ;; esac

VM="$ROOT/tests/integration/qemu-vm.sh"
# Two engines, two test nodes and the traffic generator need more than the default 512 MiB
vm() { BREAKFREE_VM_MEMORY=1024 OPENWRT_VERSION="$OPENWRT_VER" sh "$VM" --instance "$INSTANCE" "$@"; }

TMP=$(mktemp -d)
cleanup() {
	rm -rf "$TMP"
	[ "$KEEP" -eq 1 ] || vm stop >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

"${CC:-cc}" -O2 -static -Wall -o "$TMP/leakgen" "$ROOT/tests/integration/leakgen.c"
APK=$(find "$ROOT/dist" -maxdepth 1 -name 'breakfree-*.apk' | sort | tail -n 1)
IPK=$(find "$ROOT/dist" -maxdepth 1 -name 'breakfree_*.ipk' | sort | tail -n 1)
[ -f "$APK" ] && [ -f "$IPK" ] || { echo "missing packages in dist/; run scripts/build.sh first" >&2; exit 1; }

vm start
vm put "$TMP/leakgen" /tmp/leakgen
vm put "$APK" /tmp/breakfree.apk
vm put "$IPK" /tmp/breakfree.ipk
vm put "$ROOT/tests/integration/leak-guest.sh" /tmp/leak-guest.sh
# Switching engines needs both of them in a supported version
case "$OPENWRT_VER" in 23.05.*) BOTH=0 ;; *) BOTH=1 ;; esac
case "$CORES $MODES" in *" "*" "*) BOOT=0 ;; *) BOOT=1 ;; esac
[ "$PARTS" != changes ] || BOOT=0
rc=0
vm ssh "chmod +x /tmp/leakgen; CORES='$CORES' MODES='$MODES' PARTS='$PARTS' BOTH_ENGINES=$BOTH PREPARE_BOOT=$BOOT BOOT_ONLY=$BOOT_ONLY sh /tmp/leak-guest.sh" > "$TMP/guest.txt" || rc=1
cat "$TMP/guest.txt"
if ! grep -q 'Leak suite summary' "$TMP/guest.txt"; then
	echo "FAIL  the suite stopped in the middle"
	tail -c 200000 "/tmp/breakfree-qemu-$INSTANCE/console.log" 2>/dev/null | tr -d "\r" | grep -aE "panic|Oops|BUG|Kernel|reboot|Restarting|Out of memory|Killed|Call Trace|procd" | tail -n 25 || true
	vm ssh 'dmesg | tail -n 25; logread | tail -n 60; free; df /tmp; ps w | tail -n 40' 2>&1 || true
	exit 1
fi
# The reboot tests need one engine and one mode (--core and --mode), and run with part "failures"
[ "$BOOT" = 1 ] || exit $rc

# Real reboot. The probe starts before the network and sends from the moment br-lan is up, so it covers
# the time before the core runs.
get() { sed -n "s/.*packets \([0-9]*\) .*comment \"$1\".*/\1/p" "$TMP/boot.txt"; }
reboot_probe() {
	old_boot=$(vm ssh 'cat /proc/sys/kernel/random/boot_id')
	vm ssh reboot >/dev/null 2>&1 || true
	i=0
	# gen1.out and gen2.out get their only line when the generators end
	until vm ssh "[ -s /tmp/gen1.out ] && [ -s /tmp/gen2.out ] && ! grep -q '$old_boot' /proc/sys/kernel/random/boot_id &&
		ip netns exec bf_wan nft list table inet count" > "$TMP/boot.txt" 2>/dev/null && [ -s "$TMP/boot.txt" ]; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || { echo "FAIL  no probe results after reboot"; exit 1; }
		sleep 2
	done
	ok=0
	for k in leak_P leak_P6 leak_F leak_T; do [ "$(get $k)" = 0 ] || ok=1; done
	[ "$MODES" != strict ] || for k in leak_U leak_U6 leak_B leak_C leak_C6; do [ "$(get $k)" = 0 ] || ok=1; done
	# Unprotected traffic goes direct before the core runs: proves that this window was really covered
	[ "$MODES" = strict ] || [ "$(get leak_U)" -gt 0 ] || ok=1
}
reboot_report() {
	if [ "$ok" = 0 ]; then
		echo "PASS  [$CORES $MODES] $1"
	else
		echo "FAIL  [$CORES $MODES] $1: $(sed -n 's/.*packets \([0-9]*\) .*comment "\(.*\)"/\2=\1/p' "$TMP/boot.txt" | tr '\n' ' ')"
		rc=1
	fi
}

reboot_probe
for k in direct_D direct_D6 proxied; do [ "$(get $k)" -gt 0 ] || ok=1; done
reboot_report "reboot with traffic from the first moment"

# UCI now holds a weaker config of the other kill-switch mode that cannot be accepted: there is no core
# after the reboot, and the protection of the last accepted config must be back.
if vm ssh "sh /root/leak-guest.sh reject"; then
	reboot_probe
	for k in direct_D direct_D6 direct_X direct_E; do
		if [ "$MODES" = strict ]; then [ "$(get $k)" = 0 ] || ok=1; else [ "$(get $k)" -gt 0 ] || ok=1; fi
	done
else
	ok=1
fi
reboot_report "reboot after a rejected config"
exit $rc
