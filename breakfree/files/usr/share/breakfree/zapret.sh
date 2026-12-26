#!/bin/sh
# zapret.sh start|stop|reload|status - manage breakfree built-in zapret2 (nfqws2)
# via dedicated procd service /etc/init.d/breakfree-zapret (automatic crash respawn,
# independent of proxy core lifecycle, diff-aware reload).
#
# shellcheck shell=sh

RUN="/var/run/breakfree"
NFT_FILE="$RUN/zapret.nft"
ARGS_FILE="$RUN/zapret.args"
BIN_FILE="$RUN/zapret.bin"
ERR_FILE="$RUN/zapret.err"
HASH_FILE="$RUN/zapret.running.hash"
INIT="/etc/init.d/breakfree-zapret"

nfqws_running() {
	if command -v ubus >/dev/null 2>&1 && command -v jsonfilter >/dev/null 2>&1; then
		_z_info=$(ubus call service list '{"name":"breakfree-zapret"}' 2>/dev/null || true)
		_z_run=$(printf '%s' "$_z_info" | jsonfilter -e '@["breakfree-zapret"].instances.nfqws2.running' 2>/dev/null || true)
		_z_pid=$(printf '%s' "$_z_info" | jsonfilter -e '@["breakfree-zapret"].instances.nfqws2.pid' 2>/dev/null || true)
		[ "$_z_run" = "true" ] && [ -n "$_z_pid" ] && kill -0 "$_z_pid" 2>/dev/null
		return $?
	fi
	pidof nfqws2 >/dev/null 2>&1
}

stop_zapret() {
	if [ -x "$INIT" ]; then
		"$INIT" stop >/dev/null 2>&1 || true
	fi
	rm -f "$RUN/fw4.d/30-zapret.nft"
	nft delete table inet breakfree_zapret 2>/dev/null || true
	rm -f "$ERR_FILE" "$HASH_FILE"
}

start_zapret() {
	enabled=$(uci -q get breakfree.zapret.enabled 2>/dev/null || echo 0)
	if [ "$enabled" != "1" ]; then
		stop_zapret
		return 0
	fi
	[ -f "$NFT_FILE" ] && [ -f "$ARGS_FILE" ] && [ -f "$BIN_FILE" ] || {
		# May be waiting for WAN interface on boot (hotplug will trigger reload)
		return 0
	}
	bin=$(cat "$BIN_FILE")
	[ -x "$bin" ] || {
		logger -t breakfree -p daemon.err "nfqws2 binary not executable: $bin"
		return 1
	}

	# Diff-aware reload: skip restart when nfqws2 + nft table are healthy and artifacts unchanged
	cur_hash=$(sha256sum "$bin" "$BIN_FILE" "$ARGS_FILE" "$NFT_FILE" 2>/dev/null | tr '\n' ' ')
	if [ -n "$cur_hash" ] && [ -f "$HASH_FILE" ]; then
		prev_hash=$(cat "$HASH_FILE" 2>/dev/null)
		if [ "$cur_hash" = "$prev_hash" ] && nfqws_running \
			&& nft list table inet breakfree_zapret >/dev/null 2>&1; then
			return 0
		fi
	fi

	nft -c -f "$NFT_FILE" >/dev/null 2>&1 || {
		logger -t breakfree -p daemon.err "zapret2 nftables check failed; leaving previous state untouched"
		return 1
	}

	if [ -x "$INIT" ]; then
		"$INIT" restart >/dev/null 2>&1 || {
			printf '%s\n' "failed to start breakfree-zapret service" > "$ERR_FILE"
			return 1
		}
	else
		return 1
	fi

	sleep 1
	if ! nfqws_running; then
		logger -t breakfree -p daemon.err "nfqws2 exited immediately after start (check custom_args / strategy)"
		stop_zapret
		printf '%s\n' "nfqws2 exited immediately after start (check custom_args / strategy)" > "$ERR_FILE"
		return 1
	fi
	rm -f "$ERR_FILE"
	return 0
}

case "${1:-}" in
	start|reload|restart) start_zapret ;;
	stop) stop_zapret ;;
	status)
		if nfqws_running; then
			echo "running"
			exit 0
		fi
		echo "stopped"
		exit 3
		;;
	*) echo "usage: $0 start|stop|reload|status" >&2; exit 2 ;;
esac
