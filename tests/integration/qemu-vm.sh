#!/bin/sh
# qemu-vm.sh - self-contained QEMU OpenWrt 25.12 VM harness for CI and local testing.
#
# Usage:
#   sh tests/integration/qemu-vm.sh [--instance N] prepare|start|stop|ssh|put ...
#
# Environment:
#   OPENWRT_VERSION      OpenWrt release (default: 25.12.5)
#   BREAKFREE_VM_CACHE   Prepared image cache dir (default: ~/.cache/breakfree-vm)
#   BREAKFREE_VM_MEMORY  RAM in MiB (default: 512)
#   BREAKFREE_VM_CPUS    vCPUs (default: 2)
#
# shellcheck shell=sh
# shellcheck disable=SC3043

set -eu

VERSION="${OPENWRT_VERSION:-25.12.5}"
CACHE="${BREAKFREE_VM_CACHE:-$HOME/.cache/breakfree-vm}"
MEMORY="${BREAKFREE_VM_MEMORY:-512}"
CPUS="${BREAKFREE_VM_CPUS:-2}"
DISK_SIZE="512M"
INSTANCE=0

while [ "$#" -gt 0 ]; do
	case "$1" in
		--instance) INSTANCE="$2"; shift ;;
		--) shift; break ;;
		-*) echo "qemu-vm.sh: unknown option $1" >&2; exit 2 ;;
		*) break ;;
	esac
	shift
done

CMD="${1:-}"
[ -n "$CMD" ] || { echo "usage: $0 [--instance N] prepare|start|stop|ssh|put" >&2; exit 2; }
shift

SSH_PORT=$((15522 + INSTANCE))
HTTP_PORT=$((18180 + INSTANCE))
RUN_DIR="/tmp/breakfree-qemu-$INSTANCE"
PID_FILE="$RUN_DIR/qemu.pid"
CON_SOCK="$RUN_DIR/console.sock"
CON_LOG="$RUN_DIR/console.log"
QEMU_LOG="$RUN_DIR/qemu.log"
SNAP_TMP="$RUN_DIR/snap"

KEY_PRIV="$CACHE/id_ed25519"
KEY_PUB="$CACHE/id_ed25519.pub"
IMAGE="$CACHE/openwrt-${VERSION}-ci.qcow2"
READY_MARK="$CACHE/openwrt-${VERSION}-ci.ready"

DOWNLOADS="https://downloads.openwrt.org/releases/${VERSION}/targets/x86/64"
IMG_ARCHIVE="openwrt-${VERSION}-x86-64-generic-squashfs-combined.img.gz"

SSH_OPTS="-o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentitiesOnly=yes"

die() {
	echo "qemu-vm.sh: ERROR: $1" >&2
	exit 1
}

need_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "missing required host tool: $1"
}

ensure_key() {
	mkdir -p "$CACHE"
	if [ ! -f "$KEY_PRIV" ] || [ ! -f "$KEY_PUB" ]; then
		need_cmd ssh-keygen
		rm -f "$KEY_PRIV" "$KEY_PUB"
		ssh-keygen -q -t ed25519 -N '' -f "$KEY_PRIV" -C 'breakfree-ci'
		chmod 600 "$KEY_PRIV"
	fi
}

vm_ssh() {
	# shellcheck disable=SC2086
	ssh $SSH_OPTS -i "$KEY_PRIV" -p "$SSH_PORT" root@127.0.0.1 "$@"
}

vm_put() {
	[ "$#" -eq 2 ] || die "usage: put <local-src> <remote-dst>"
	[ -f "$1" ] || die "local file not found: $1"
	vm_ssh "cat > '$2'" < "$1"
}

stop_vm() {
	if [ -f "$PID_FILE" ]; then
		pid=$(cat "$PID_FILE" 2>/dev/null || true)
		if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
			kill "$pid" 2>/dev/null || true
			i=0
			while [ "$i" -lt 25 ] && kill -0 "$pid" 2>/dev/null; do
				sleep 0.2
				i=$((i + 1))
			done
			kill -9 "$pid" 2>/dev/null || true
		fi
	fi
	rm -rf "$RUN_DIR"
}

launch_qemu() {
	local disk="$1" snapshot="$2"
	local accel_args="" drive_args=""
	need_cmd qemu-system-x86_64

	stop_vm
	mkdir -p "$RUN_DIR" "$SNAP_TMP"

	if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
		accel_args="-machine q35,accel=kvm -cpu host"
	else
		echo "qemu-vm.sh: /dev/kvm unavailable, falling back to TCG emulation" >&2
		accel_args="-machine q35 -cpu max"
	fi

	drive_args="-drive file=$disk,if=virtio,format=qcow2,cache=writeback"
	if [ "$snapshot" = "1" ]; then
		drive_args="$drive_args -snapshot"
	fi

	# shellcheck disable=SC2086
	TMPDIR="$SNAP_TMP" qemu-system-x86_64 \
		-name "breakfree-ci-$INSTANCE" \
		$accel_args \
		-smp "$CPUS" -m "$MEMORY" \
		-nographic -display none \
		$drive_args \
		-device e1000,netdev=lan,mac=52:54:00:bf:10:01,addr=0x4 \
		-device e1000,netdev=wan,mac=52:54:00:bf:10:02,addr=0x5 \
		-netdev "user,id=lan,restrict=on,ipv6=off,net=192.168.10.0/24,host=192.168.10.2,hostfwd=tcp:127.0.0.1:${SSH_PORT}-192.168.10.1:22,hostfwd=tcp:127.0.0.1:${HTTP_PORT}-192.168.10.1:80" \
		-netdev user,id=wan \
		-chardev "socket,id=con,path=$CON_SOCK,server=on,wait=off,logfile=$CON_LOG" \
		-serial chardev:con \
		-pidfile "$PID_FILE" \
		> "$QEMU_LOG" 2>&1 &

	i=0
	while [ "$i" -lt 40 ] && [ ! -S "$CON_SOCK" ]; do
		sleep 0.2
		i=$((i + 1))
	done
	[ -S "$CON_SOCK" ] || { cat "$QEMU_LOG" >&2; die "QEMU failed to create serial socket"; }
}

console_send() {
	{ printf '%s\n' "$1"; sleep "${2:-2}"; } |
		timeout "$((${2:-2} + 10))" socat -u - UNIX-CONNECT:"$CON_SOCK" >/dev/null 2>&1 || true
}

console_wait_prompt() {
	local deadline=$(( $(date +%s) + ${1:-180} ))
	local mark
	while [ "$(date +%s)" -lt "$deadline" ]; do
		if grep -q 'Please press Enter to activate this console' "$CON_LOG" 2>/dev/null; then
			break
		fi
		sleep 2
	done
	[ "$(date +%s)" -lt "$deadline" ] || return 1

	# The console answers before the first boot has generated /etc/config/network; settings made then get lost
	while [ "$(date +%s)" -lt "$deadline" ]; do
		mark=$(wc -c < "$CON_LOG" 2>/dev/null || echo 0)
		console_send 'uci -q get network.lan.proto && ubus list network.interface.lan && echo BF_VM""_READY' 2
		if tail -c "+$mark" "$CON_LOG" 2>/dev/null | grep -q 'BF_VM_READY'; then
			return 0
		fi
	done
	return 1
}

wait_for_ssh() {
	local deadline=$(( $(date +%s) + ${1:-120} ))
	while [ "$(date +%s)" -lt "$deadline" ]; do
		if vm_ssh 'exit 0' >/dev/null 2>&1; then
			return 0
		fi
		sleep 2
	done
	return 1
}

prepare_image() {
	ensure_key
	if [ -s "$IMAGE" ] && [ -f "$READY_MARK" ]; then
		echo "qemu-vm.sh: cached CI image ready at $IMAGE"
		return 0
	fi

	need_cmd curl
	need_cmd gunzip
	need_cmd sfdisk
	need_cmd qemu-img
	need_cmd socat
	need_cmd ssh

	mkdir -p "$CACHE"
	local archive="$CACHE/$IMG_ARCHIVE"
	local sums="$CACHE/sha256sums-$VERSION.txt"
	local raw="$CACHE/openwrt-${VERSION}.raw"
	local tmp_img="${IMAGE}.building"

	if [ ! -s "$archive" ]; then
		echo "qemu-vm.sh: downloading $IMG_ARCHIVE"
		curl -fL -sS --retry 5 --retry-all-errors -o "${archive}.part" "${DOWNLOADS}/${IMG_ARCHIVE}"
		mv -f "${archive}.part" "$archive"
	fi
	if [ ! -s "$sums" ]; then
		curl -fL -sS --retry 5 --retry-all-errors -o "${sums}.part" "${DOWNLOADS}/sha256sums"
		mv -f "${sums}.part" "$sums"
	fi
	(
		cd "$CACHE"
		grep " \*${IMG_ARCHIVE}\$" "$sums" | sed 's/ \*/  /' | sha256sum -c -
	) || die "checksum mismatch for $IMG_ARCHIVE"

	echo "qemu-vm.sh: building resized 512M OpenWrt $VERSION qcow2 image"
	rm -f "$raw" "$tmp_img" "$READY_MARK"
	gunzip -kfc "$archive" > "$raw"
	truncate -s "$DISK_SIZE" "$raw"
	p2_start=$(sfdisk -d "$raw" | sed -n 's|.*2 : start= *\([0-9]*\).*|\1|p')
	label_id=$(sfdisk -d "$raw" | sed -n 's/^label-id: *//p')
	[ -n "$p2_start" ] && [ -n "$label_id" ] || die "failed to read partition table"
	printf 'label: dos\nlabel-id: %s\nunit: sectors\n\nstart=512, size=32768, type=83, bootable\nstart=%s, type=83\n' \
		"$label_id" "$p2_start" | sfdisk --no-reread --no-tell-kernel "$raw" >/dev/null 2>&1
	qemu-img convert -f raw -O qcow2 "$raw" "$tmp_img"
	rm -f "$raw"

	echo "qemu-vm.sh: booting fresh OpenWrt $VERSION for one-time provisioning"
	trap 'stop_vm; rm -f "$tmp_img"' EXIT INT TERM
	launch_qemu "$tmp_img" 0

	console_wait_prompt 180 || { tail -n 40 "$CON_LOG" >&2; die "guest console never reached shell"; }

	pub_key=$(cat "$KEY_PUB")
	console_send "uci set network.lan.ipaddr='192.168.10.1'; uci set network.lan.netmask='255.255.255.0'" 2
	console_send "uci -q delete network.lan.ip6assign" 2
	console_send "uci set network.wan=interface; uci set network.wan.device='eth1'; uci set network.wan.proto='dhcp'" 2
	console_send "uci set network.wan6=interface; uci set network.wan6.device='eth1'; uci set network.wan6.proto='dhcpv6'" 2
	console_send "uci commit network" 2
	console_send "mkdir -p /etc/dropbear && printf '%s\\n' '$pub_key' > /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys" 3
	console_send "/etc/init.d/network restart >/dev/null 2>&1; /etc/init.d/firewall restart >/dev/null 2>&1" 10

	wait_for_ssh 120 || { tail -n 40 "$CON_LOG" >&2; die "SSH did not become reachable during provisioning"; }

	echo "qemu-vm.sh: installing OpenWrt base test packages (luci, curl, kmods)"
	vm_ssh <<'PROV'
set -eu
# downloads.openwrt.org drops connections now and then
retry() {
	for n in 1 2 3 4 5; do
		"$@" && return 0
		sleep $((n * 5))
	done
	return 1
}
for i in 1 2 3 4 5 6 7 8 9 10; do
	ip route | grep -q '^default ' && break
	sleep 2
done
if command -v apk >/dev/null 2>&1; then
	retry apk update
	retry apk add \
		luci curl ca-bundle ip-full \
		kmod-veth kmod-dummy kmod-nft-tproxy kmod-nft-socket kmod-nft-queue kmod-nfnetlink-queue \
		xray-core sing-box
elif command -v opkg >/dev/null 2>&1; then
	retry opkg update
	retry opkg install \
		luci curl ca-bundle ip-full \
		ucode ucode-mod-fs ucode-mod-uci ucode-mod-ubus \
		kmod-veth kmod-dummy kmod-nft-tproxy kmod-nft-socket kmod-nft-queue kmod-nfnetlink-queue \
		kmod-tun kmod-inet-diag
	retry opkg install xray-core sing-box
else
	echo "unsupported package manager" >&2
	exit 1
fi
/etc/init.d/uhttpd enable 2>/dev/null || true
/etc/init.d/rpcd enable 2>/dev/null || true
sync
PROV

	echo "qemu-vm.sh: shutting down provisioned image cleanly"
	vm_ssh 'sync && poweroff' >/dev/null 2>&1 || true
	pid=$(cat "$PID_FILE" 2>/dev/null || true)
	i=0
	while [ -n "$pid" ] && [ "$i" -lt 60 ] && kill -0 "$pid" 2>/dev/null; do
		sleep 1
		i=$((i + 1))
	done
	stop_vm
	trap - EXIT INT TERM

	mv -f "$tmp_img" "$IMAGE"
	date -u +%Y-%m-%dT%H:%M:%SZ > "$READY_MARK"
	echo "qemu-vm.sh: prepared $IMAGE"
}

start_snapshot() {
	prepare_image
	echo "qemu-vm.sh: starting disposable snapshot VM (instance $INSTANCE, ssh 127.0.0.1:$SSH_PORT)"
	launch_qemu "$IMAGE" 1
	wait_for_ssh 120 || { tail -n 40 "$CON_LOG" >&2; stop_vm; die "SSH did not become reachable on snapshot boot"; }
}

case "$CMD" in
	prepare) prepare_image ;;
	start) start_snapshot ;;
	stop) stop_vm ;;
	ssh) ensure_key; vm_ssh "$@" ;;
	put) ensure_key; vm_put "$@" ;;
	*) die "unknown command: $CMD" ;;
esac
