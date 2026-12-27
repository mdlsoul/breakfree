#!/bin/sh
# tproxy.sh load|started|unload|crashed|close-gate|uninstall|flush|flush-offloaded - the only place that puts inet breakfree into the
# kernel or removes it, and that resets connection tracking.
#
# tproxy.nft holds the table of the last accepted config. Its first line names the core config it was
# made for, and `load` refuses it (exit 3, tproxy-pending; exit 1 if nftables refuses it) while a core with another config runs: that
# core would route traffic steered by rules it does not have. `started` is called by logwrap.sh right
# before it starts a core: it loads a waiting table and records the config of that core.
# fw4.d/20-tproxy.nft is a copy of the table in use: fw4 includes it, so a firewall reload in the
# middle of a core swap cannot load rules that the running core does not have.
# The fw4 lock keeps a reload that has already read the old copy from committing it after ours.
# The same file holds inet breakfree_stats, the traffic totals. Loading it again keeps them, `started` resets them.
#
# shellcheck shell=sh
# shellcheck disable=SC3043

RUN="/var/run/breakfree"
ACTIVE="$RUN/fw4.d/20-tproxy.nft"
RUNNING="$RUN/core.running.sha256"
PENDING="$RUN/tproxy-pending"

# OpenWrt kernels clear the whole connection table on this write; conntrack-tools are not needed
flush_conntrack() {
	echo f > /proc/net/nf_conntrack 2>/dev/null || true
}

# Offloaded connections skip the forward chain, so neither the guard nor the strict gate sees them
flush_offloaded() {
	! nft list flowtables 2>/dev/null | grep -q 'flowtable ' || flush_conntrack
}

sources() {
	grep -hoE '(ip|ip6|ether) saddr .*' "$1" 2>/dev/null | sed 's/ counter .*//' | sort -u
}

case "${1:-}" in
	flush) flush_conntrack; exit 0 ;;
	flush-offloaded) flush_offloaded; exit 0 ;;
esac

if [ -z "${BREAKFREE_FW4_LOCKED:-}" ]; then
	export BREAKFREE_FW4_LOCKED=1
	exec flock /var/run/fw4.lock "$0" "$@"
fi

gate_closed() {
	nft list chain inet breakfree_guard strict 2>/dev/null | grep -q 'breakfree: strict killswitch'
}

table_core() { sed -n '1s/^# core //p' "$1" 2>/dev/null; }

install_table() {
	local tmp src
	tmp="$RUN/fw4.d/.20-tproxy.$$.tmp"
	mkdir -p "$RUN/fw4.d"
	if ! { cp "$RUN/tproxy.nft" "$tmp" && nft -f "$tmp"; }; then
		rm -f "$tmp"
		logger -t breakfree -p daemon.err "nftables refused the transparent proxy table"
		return 1
	fi
	# A flow that went direct before keeps its source NAT when it is captured now: the core would
	# see the router's address instead of the client's, and rules for that client would not match.
	src=$(sources "$tmp")
	[ -z "$src" ] || [ "$src" = "$(sources "$ACTIVE")" ] || flush_conntrack
	# Offloaded flows skip nftables and would stay on their old route
	cmp -s "$tmp" "$ACTIVE" || flush_offloaded
	mv -f "$tmp" "$ACTIVE"
	rm -f "$RUN/core-down" "$PENDING" "$RUN/table-refused"
}

# A new core starts new totals. If they cannot be reset, the table goes: no numbers are better than those of
# the last core. It is only for show, so this never keeps the core from starting.
reset_stats() {
	nft list table inet breakfree_stats >/dev/null 2>&1 || return 0
	nft reset counters table inet breakfree_stats >/dev/null 2>&1 && return 0
	logger -t breakfree -p daemon.err "cannot reset the traffic counters; they are off until the rules are loaded again"
	nft delete table inet breakfree_stats 2>/dev/null || true
}

delete_tables() {
	nft delete table inet breakfree 2>/dev/null
	nft delete table inet breakfree_stats 2>/dev/null
	return 0
}

case "${1:-}" in
	started)
		# Exit 1: the core must not start, because the table for its config is not in the kernel
		cfg=$(sha256sum "$RUN/core.json" | cut -d' ' -f1)
		if [ -f "$PENDING" ] || { [ -f "$ACTIVE" ] && [ "$(table_core "$ACTIVE")" != "$cfg" ]; }; then
			[ "$(table_core "$RUN/tproxy.nft")" = "$cfg" ] || exit 1
			install_table || { : > "$RUN/table-refused"; exit 1; }
		fi
		reset_stats
		printf '%s\n' "$cfg" > "$RUNNING"
		;;
	load)
		if [ "$(table_core "$RUN/tproxy.nft")" != "$(cat "$RUNNING" 2>/dev/null)" ] &&
			grep -q '/var/run/breakfree/[c]ore\.json' /proc/[0-9]*/cmdline 2>/dev/null; then
			: > "$PENDING"
			exit 3
		fi
		install_table && exit 0
		sleep 1
		install_table && exit 0
		: > "$PENDING"; : > "$RUN/table-refused"
		exit 1
		;;
	unload|crashed)
		rm -f "$RUN/core-down" "$PENDING" "$ACTIVE"
		[ "$1" = unload ] || : > "$RUN/core-down"
		delete_tables
		;;
	close-gate)
		# Needs no space: the link makes fw4 load the drop rule again after the guard table. The next guard
		# that generate.uc applies carries the gate itself and removes the link.
		[ -s "$RUN/strict-drop.nft" ] || exit 1
		ln -sf ../strict-drop.nft "$RUN/fw4.d/15-gate.nft"
		gate_closed || nft -f "$RUN/strict-drop.nft"
		flush_offloaded
		gate_closed
		;;
	uninstall)
		# Whatever state the service is in, nothing may keep steering traffic to a core that is gone
		rm -f "$RUN/core-down" "$PENDING" "$ACTIVE"
		delete_tables
		for fam in -4 -6; do
			while ip $fam rule del fwmark 0x1 lookup 100 2>/dev/null; do :; done
			ip $fam route flush table 100 2>/dev/null
		done
		! nft list table inet breakfree >/dev/null 2>&1 && ! nft list table inet breakfree_stats >/dev/null 2>&1
		;;
	*) echo "usage: $0 load|started|unload|crashed|close-gate|uninstall|flush|flush-offloaded" >&2; exit 2 ;;
esac
