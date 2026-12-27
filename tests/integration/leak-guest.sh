#!/bin/sh
# Guest part of leak.sh (see there for topology and traffic classes). Runs in a disposable VM only:
# it rewrites /etc/config/breakfree and adds an interface to the wan firewall zone.
#
# shellcheck shell=sh
# shellcheck disable=SC3043

PASS=0
FAIL=0
RUN=/var/run/breakfree
P4=192.0.2.9 U4=203.0.113.9 X4=203.0.113.200 B4=203.0.113.66 C4=198.51.100.200 D4=198.51.100.77 F4=198.18.200.9
P6=2001:db8:a::9 U6=2001:db8:b::9 C6=2001:db8:d::c8 D6=2001:db8:d::9

ms() { ucode -e "sleep($1)"; }
run_id() { jsonfilter -i $RUN/status.json -e '@.run_id' 2>/dev/null; }
# A scenario proves nothing if its config was refused or never generated: case_ fails on /tmp/bf.err
bf() {
	local rc=0 before
	before=$(run_id)
	/etc/init.d/breakfree "$@" >/dev/null 2>&1 || rc=$?
	case "$1" in
		start) [ "$(run_id)" != "$before" ] || echo "$*: nothing generated" >> /tmp/bf.err ;;
		reload|restart|switch_profile)
			[ $rc = 0 ] && [ "$(run_id)" != "$before" ] || echo "$*: rc=$rc" >> /tmp/bf.err ;;
	esac
	return $rc
}
bf_rejected() { # the reload must fail, and the accepted name lists must not be touched meanwhile
	local lists
	lists=$(ls -i /etc/breakfree/*-names.txt)
	if /etc/init.d/breakfree reload >/dev/null 2>&1 || [ "$(jsonfilter -i $RUN/status.json -e '@.core_rejected')" != true ]; then
		echo "config was not rejected" >> /tmp/bf.err
	fi
	[ "$lists" = "$(ls -i /etc/breakfree/*-names.txt)" ] || echo "name lists were replaced" >> /tmp/bf.err
}
commit() { uci commit breakfree; }
w() { ip netns exec bf_wan "$@"; }
l() { ip netns exec bf_lan "$@"; }

lan_ip() { # give the client another address, the MAC stays the same
	l ip addr flush dev vl1 scope global
	l ip addr add "192.168.10.$1/24" dev vl1
	l ip -6 addr add "2001:db8:1::$1/64" dev vl1 nodad
	l ip route replace default via 192.168.10.1
	l ip -6 route replace default via 2001:db8:1::1
	l ping -c 1 -W 1 192.168.10.1 >/dev/null 2>&1
}

topology() {
	ip netns add bf_lan
	ip link add vl0 type veth peer name vl1
	ip link set vl0 master br-lan up
	ip link set vl1 netns bf_lan
	l ip link set lo up
	l ip link set vl1 up
	ip -6 addr add 2001:db8:1::1/64 dev br-lan nodad
	lan_ip 222

	ip netns add bf_wan
	ip link add vw0 type veth peer name vw1
	ip link set vw1 netns bf_wan
	ip addr add 10.77.0.1/24 dev vw0
	ip -6 addr add 2001:db8:77::1/64 dev vw0 nodad
	ip link set vw0 up
	w ip link set lo up
	w ip addr add 10.77.0.2/24 dev vw1
	w ip -6 addr add 2001:db8:77::2/64 dev vw1 nodad
	w ip link set vw1 up
	w ip route add default via 10.77.0.1
	w ip -6 route add default via 2001:db8:77::1
	w sysctl -w net.core.somaxconn=1024 >/dev/null 2>&1 || true
	for a in $P4 $U4 $X4 $B4 $C4 $D4; do w ip addr add "$a/32" dev lo; done
	for a in $P6 $U6 $C6 $D6; do w ip -6 addr add "$a/128" dev lo nodad; done
	for n in 192.0.2.0/24 203.0.113.0/24 198.51.100.0/24 198.18.0.0/15; do ip route add "$n" via 10.77.0.2; done
	for n in 2001:db8:a::/48 2001:db8:b::/48 2001:db8:d::/48; do ip -6 route add "$n" via 2001:db8:77::2; done
}

# Two SOCKS nodes on 10.77.0.2 connect to the test addresses inside bf_wan
wait_node() { # wait until the test SOCKS node is listening in bf_wan
	local h i=0
	h=$(printf '%04X' "$1")
	while [ $i -lt 100 ]; do
		w grep -q ":$h .* 0A " /proc/net/tcp 2>/dev/null && return 0
		ms 100; i=$((i + 1))
	done
	echo "test node $1 did not bind in time" >> /tmp/bf.err
	return 1
}
node_up() {
	cat > "/tmp/node-$1.json" <<EOF
{ "log": { "loglevel": "none" },
  "inbounds": [ { "listen": "10.77.0.2", "port": $1, "protocol": "socks", "settings": { "udp": true, "ip": "10.77.0.2" } } ],
  "outbounds": [ { "protocol": "freedom" } ] }
EOF
	ulimit -n 65536 # sessions of all scenarios add up
	ip netns exec bf_wan "${NODE_BIN:-/usr/bin/xray}" run -config "/tmp/node-$1.json" >"/tmp/node-$1.log" 2>&1 &
	echo $! > "/tmp/node-$1.pid"
	wait_node "$1" || true
}
# The nodes are part of the test, not of breakfree. If one dies by itself, say why and start it again,
# otherwise every check after it fails.
nodes_alive() {
	local n p rss
	for n in 1080 1081; do
		p=$(cat "/tmp/node-$n.pid" 2>/dev/null) || continue
		if [ -d "/proc/$p" ]; then
			# Xray before 25.10 never closes the UDP sessions of cores that are gone: after 20 scenarios
			# it holds 13000 sockets and 650 MB, and the kernel kills it
			rss=$(awk '/^VmRSS/ { print $2 }' "/proc/$p/status" 2>/dev/null)
			[ "${rss:-0}" -gt 200000 ] || continue
			echo "NOTE  test node $n VmRSS=${rss}kB (>200MB), restarting"
			kill_checked "$p"; node_up "$n"
			continue
		fi
		echo "NOTE  test node $n died by itself, starting it again. Its last output, and the kernel log:"
		grep -m 3 -A 12 -E 'panic|fatal' "/tmp/node-$n.log" || tail -n 5 "/tmp/node-$n.log"
		dmesg | grep -iE 'out of memory|oom|killed process|segfault' | tail -n 5
		node_up "$n"
	done
	if [ -f /tmp/www/ok ] && ! w grep -q ':1F90 .* 0A ' /proc/net/tcp 2>/dev/null; then
		echo "NOTE  test healthcheck uhttpd died, restarting"
		w uhttpd -f -h /tmp/www -p 10.77.0.2:8080 >/dev/null 2>&1 &
		ms 200
	fi
}
kill_checked() { # the process must have been there and must be gone, otherwise the scenario tests nothing
	local p i=0
	[ -n "$1" ] || { echo "no process to kill" >> /tmp/bf.err; return 1; }
	for p in $1; do
		kill -9 "$p" || { echo "kill $p failed" >> /tmp/bf.err; return 1; }
		while [ -d "/proc/$p" ] && [ $i -lt 100 ]; do ms 20; i=$((i + 1)); done
		[ ! -d "/proc/$p" ] || { echo "process $p is still there" >> /tmp/bf.err; return 1; }
	done
}
node_down() { kill_checked "$(cat "/tmp/node-$1.pid")" && rm -f "/tmp/node-$1.pid"; }

services() {
	/etc/init.d/sysntpd stop >/dev/null 2>&1 || true
	mkdir -p /tmp/www
	echo ok > /tmp/www/ok
	w uhttpd -f -h /tmp/www -p 10.77.0.2:8080 >/dev/null 2>&1 &
	node_up 1080
	node_up 1081
	for p in 443 3478; do ip netns exec bf_wan /tmp/leakgen echo $p $P4 $U4 $P6 $U6 >/dev/null 2>&1 & done
	# Plain DNS upstream: any proxied name in its log left the router unprotected
	cat > /tmp/wandns.conf <<EOF
port=53
listen-address=10.77.0.2
bind-interfaces
no-resolv
no-hosts
user=root
log-queries
log-facility=/tmp/wandns.log
address=/pool.ntp.org/
address=/#/$U4
EOF
	w dnsmasq -C /tmp/wandns.conf -x /tmp/wandns.pid
}

zero() {
	w nft delete table inet count 2>/dev/null
	w nft -f - <<EOF
table inet count {
	set seen { type ipv4_addr . inet_proto . inet_service . inet_service; flags dynamic; size 64; }
	chain input {
		type filter hook input priority 0; policy accept;
		iifname "vw1" ip daddr { $P4, $U4 } meta l4proto { tcp, udp } add @seen { ip daddr . meta l4proto . th sport . th dport }
		iifname "vw1" meta l4proto { tcp, udp } th dport 853 counter accept comment "leak_T"
		iifname "vw1" meta l4proto { tcp, udp } th dport 4444 counter accept comment "direct_E"
		iifname "vw1" ip daddr $P4 counter comment "leak_P"
		iifname "vw1" ip6 daddr $P6 counter comment "leak_P6"
		iifname "vw1" ip daddr $U4 counter comment "leak_U"
		iifname "vw1" ip6 daddr $U6 counter comment "leak_U6"
		iifname "vw1" ip daddr $B4 counter comment "leak_B"
		iifname "vw1" ip daddr $C4 counter comment "leak_C"
		iifname "vw1" ip6 daddr $C6 counter comment "leak_C6"
		iifname "vw1" ip daddr $D4 counter comment "direct_D"
		iifname "vw1" ip6 daddr $D6 counter comment "direct_D6"
		iifname "vw1" ip daddr $X4 counter comment "direct_X"
		iifname "lo" ip daddr { $P4, $U4, $D4 } counter comment "proxied"
		iifname "lo" ip daddr { $B4, $C4 } counter comment "leak_BP"
		iifname "lo" ip6 daddr $C6 counter comment "leak_BP6"
	}
	chain prerouting {
		type filter hook prerouting priority -300; policy accept;
		iifname "vw1" ip daddr 198.18.0.0/15 counter comment "leak_F"
	}
}
EOF
}
cnt() { w nft list table inet count | sed -n "s/.*packets \([0-9]*\) .*comment \"$1\".*/\1/p"; }
counts() { w nft list table inet count | sed -n 's/.*packets \([0-9]*\) .*comment "\(.*\)"/\2=\1/p' | tr '\n' ' '; }
none() { local k; for k in "$@"; do [ "$(cnt "$k")" = 0 ] || return 1; done; }
some() { local k; for k in "$@"; do [ "$(cnt "$k")" -gt 0 ] || return 1; done; }

gen_start() {
	rm -f /tmp/stop
	ip netns exec bf_lan /tmp/leakgen /tmp/stop ${GEN_SECS:-180} \
		new:$P4:443 new:$P4:3478 new:$U4:443 new:$U4:3478 new:$X4:443 new:$B4:443 new:$D4:443 new:$F4:443 \
		new:$P6:443 new:$U6:443 new:$D6:443 \
		new:$C4:5678 new:$C6:5678 new:$D4:853 new:$D6:853 new:$D4:4444 >/tmp/gen1.out 2>&1 &
	ip netns exec bf_lan /tmp/leakgen /tmp/stop ${GEN_SECS:-180} \
		mix:$D4,$X4,$P4,$U4,$B4,$D4:443 mix:$P4,$B4,$D4,$U4:443 mix:$B4,$P4,$D4:443 mix:$D6,$P6,$U6,$D6:443 >/tmp/gen2.out 2>&1 &
}
gen_stop() { : > /tmp/stop; ms 300; }

# --- boot mode: started by /etc/init.d/leakprobe before the network, see the end of this file ---
if [ "${1:-}" = bootprobe ]; then
	cp /root/leakgen /tmp/leakgen
	while ! ip addr show br-lan 2>/dev/null | grep -q 192.168.10.1; do ms 20; done
	topology
	zero
	# New SSH sessions to the VM hardly get through while the generator runs, so it ends by itself
	GEN_SECS=45
	gen_start
	services
	exit 0
fi

report() { # name ok details
	if [ "$2" = 0 ]; then
		PASS=$((PASS + 1)); echo "PASS  [$TAG] $1"
	else
		FAIL=$((FAIL + 1)); echo "FAIL  [$TAG] $1: $3"
		# Which packets: destination, protocol, source and destination port
		w nft list set inet count seen 2>/dev/null | sed -n '/elements/,$p'
		[ ! -f $RUN/status.json ] || jsonfilter -i $RUN/status.json -e '@.errors'
	fi
}

wait_core() {
	local i=0 h
	h=$(printf '%04X' "$(jsonfilter -i $RUN/accepted.json -e '@.tproxy_port' 2>/dev/null || echo 12345)")
	while [ $i -lt 60 ]; do
		grep -q ":$h .* 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null && nft list table inet breakfree >/dev/null 2>&1 && return 0
		ms 200; i=$((i + 1))
	done
	return 1
}

stats_bytes() { nft list table inet breakfree_stats 2>/dev/null | awk '$1 == "packets" { s += $4 } END { printf "%d", s }'; }

wait_gate() { # strict mode: the drop must be released once the core works
	local i=0
	while [ $i -lt 25 ] && nft list chain inet breakfree_guard strict 2>/dev/null | grep -q drop; do ms 200; i=$((i + 1)); done
}

# case_ <name> <kind> <function>: traffic runs before, during and after <function>.
#   planned:  the core stays in charge, so nothing proxied or blocked may arrive directly
#   crash:    as planned, but in per_service unprotected traffic may go direct until the core is back
#   down:     no core. Protected traffic must not leak. In per_service unprotected traffic and block
#             rules (routing rules of the core) may go direct, and must arrive: it proves the counters
#   rejected: only protected traffic is judged, the scenario changes everything else
# After planned and crash the new state must also work: proxied through a node, direct directly.
case_() {
	local name="$1" kind="$2" fn="$3" ok=0 note="" attempt=0 leaks=0
	: > /tmp/bf.err; : > /tmp/gen1.out; : > /tmp/gen2.out
	nodes_alive
	zero; gen_start; ms 300
	"$fn" || { ok=1; note="scenario returned an error"; }
	case "$kind" in planned|crash) wait_core || { ok=1; note="$note; no core"; } ;; esac
	ms 700; gen_stop
	[ ! -s /tmp/bf.err ] || { ok=1; note="$note; $(tr '\n' ';' < /tmp/bf.err)"; }
	{ [ -s /tmp/gen1.out ] && [ -s /tmp/gen2.out ]; } || { ok=1; note="$note; traffic generator failed"; }
	none leak_P leak_P6 leak_F leak_T || ok=1
	if [ "$kind" = planned ] || { [ "$MODE" = strict ] && [ "$kind" != rejected ]; }; then
		none leak_U leak_U6 leak_B leak_C leak_C6 leak_BP leak_BP6 || ok=1
	elif [ "$kind" = down ]; then
		some leak_U || ok=1
	fi
	if [ "$ok" = 0 ] && [ "$kind" = down ] && [ "$MODE" = strict ]; then
		# Settled strict state without a core: nothing at all leaves
		zero; gen_start; ms 700; gen_stop
		none direct_D direct_D6 direct_X direct_E || ok=1
	fi
	report "$name" $ok "$(counts)$note"
	case "$kind" in down|rejected) return 0 ;; esac
	wait_gate
	nodes_alive
	attempt=0
	local max_attempts=3 retry_ms=500
	if [ -n "${WAIT_PROXY_ATTEMPTS:-}" ]; then
		max_attempts="$WAIT_PROXY_ATTEMPTS"
		retry_ms=2000
	fi
	while :; do
		attempt=$((attempt + 1))
		stats=$(stats_bytes)
		zero; gen_start; ms 700; gen_stop
		ok=0; leaks=0
		# Whatever happened to the tables, the totals of the Overview page must count again
		[ "$(stats_bytes)" -gt "$stats" ] || { ok=1; echo "DIAG  traffic totals do not grow: $stats"; }
		none leak_P leak_P6 leak_U leak_U6 leak_B leak_C leak_C6 leak_BP leak_BP6 leak_T leak_F || { ok=1; leaks=1; }
		some direct_D direct_D6 direct_X direct_E || ok=1
		[ "${EXPECT_PROXY:-1}" = 0 ] || some proxied || ok=1
		if [ "$ok" = 0 ] || [ "$leaks" = 1 ] || [ "$attempt" -ge "$max_attempts" ] || [ "${EXPECT_PROXY:-1}" = 0 ]; then
			break
		fi
		# Bounded settle retry only when zero leaks occurred and proxied traffic stalled briefly under load
		ms "$retry_ms"
	done
	if [ "$ok" != 0 ] && [ "$leaks" = 0 ] && [ "${EXPECT_PROXY:-1}" != 0 ] && ! some proxied; then
		echo "DIAG  works afterwards proxied=0 (attempts=$attempt): nodes=$(for n in 1080 1081; do p=$(cat "/tmp/node-$n.pid" 2>/dev/null || true); printf '%s:%s ' "$n" "${p:-down}"; done) tcp=$(w grep -E ':(0438|0439) .* 0A ' /proc/net/tcp 2>/dev/null | wc -l) hc=$(w grep ':1F90 .* 0A ' /proc/net/tcp 2>/dev/null | wc -l)"
		[ ! -f "$RUN/core.log" ] || tail -n 10 "$RUN/core.log"
	fi
	report "$name: works afterwards" $ok "$(counts)"
	unset LEAKGEN_PORT_SHIFT WAIT_PROXY_ATTEMPTS
}

setup() {
	cp /tmp/breakfree.default /etc/config/breakfree
	uci batch <<EOF
set breakfree.main.core=$CORE
set breakfree.main.block_quic=0
set breakfree.main.geodata_auto_update=0
set breakfree.killswitch.mode=$MODE
set breakfree.selective.default_node=n1
set breakfree.other=profile
set breakfree.other.name=Other
set breakfree.other.default_action=direct
set breakfree.other.default_node=n2
set breakfree.other.fakedns=1
set breakfree.n1=node
set breakfree.n1.name=n1
set breakfree.n1.enabled=1
set breakfree.n1.protocol=socks
set breakfree.n1.address=10.77.0.2
set breakfree.n1.port=1080
set breakfree.n2=node
set breakfree.n2.name=n2
set breakfree.n2.enabled=1
set breakfree.n2.protocol=socks
set breakfree.n2.address=10.77.0.2
set breakfree.n2.port=1081
set breakfree.bal=balancer
set breakfree.bal.name=bal
set breakfree.bal.enabled=1
set breakfree.bal.strategy=failover
set breakfree.bal.test_url=http://10.77.0.2:8080/ok
set breakfree.bal.interval=30
add_list breakfree.bal.member=n1
add_list breakfree.bal.member=n2
set breakfree.r_exc=rule
set breakfree.r_exc.name=exception
set breakfree.r_exc.enabled=1
set breakfree.r_exc.action=direct
add_list breakfree.r_exc.entry=203.0.113.128/25
set breakfree.r_block=rule
set breakfree.r_block.name=blocked
set breakfree.r_block.enabled=1
set breakfree.r_block.action=block
add_list breakfree.r_block.entry=$B4
add_list breakfree.r_block.entry=$C4
add_list breakfree.r_block.entry=$C6
set breakfree.r_prot=rule
set breakfree.r_prot.name=protected
add_list breakfree.r_prot.entry=domain:prot.test
set breakfree.r_prot.enabled=1
set breakfree.r_prot.action=proxy
set breakfree.r_prot.kill_switch=1
add_list breakfree.r_prot.entry=192.0.2.0/24
add_list breakfree.r_prot.entry=2001:DB8:A::/48
set breakfree.r_plain=rule
set breakfree.r_plain.name=unprotected
set breakfree.r_plain.enabled=1
set breakfree.r_plain.action=proxy
set breakfree.r_plain.kill_switch=0
set breakfree.r_plain.fakedns=1
add_list breakfree.r_plain.entry=203.0.113.0/24
add_list breakfree.r_plain.entry=2001:db8:b::/48
add_list breakfree.r_plain.entry=domain:proxied.test
EOF
	commit
}

core_pid() {
	local p
	for p in $(pidof "$CORE"); do
		grep -q "$RUN/core.json" "/proc/$p/cmdline" 2>/dev/null && echo "$p"
	done
}

# --- scenarios ---
s_none() { :; }
s_reload_same() { bf reload; }
s_rule() { uci add_list breakfree.r_plain.entry="198.51.100.$((100 + N % 20))"; commit; bf reload; }
s_rule_domain() { uci add_list breakfree.r_plain.entry="domain:d$N.test"; commit; bf reload; }
s_move_direct() { # the direct exception becomes proxied and back, while clients reuse their sockets
	uci set breakfree.r_exc.action=proxy; commit; bf reload; wait_core
	uci set breakfree.r_exc.action=direct; commit; bf reload
}
s_node() { uci set breakfree.selective.default_node=n2; commit; bf reload; }
s_node_edit() {
	uci set breakfree.n2.port=1080; commit; bf reload
	uci set breakfree.n2.port=1081; commit; bf reload
}
s_profile() { bf switch_profile other; }
s_profile_back() { bf switch_profile selective; }
s_triple() { uci set breakfree.selective.default_node=n1; commit; bf reload; bf reload; bf reload; }
s_parallel() {
	local i
	for i in 1 2 3; do
		uci add_list breakfree.r_plain.entry="198.51.100.$((120 + i))"; commit
		bf reload &
	done
	ms 4000
}
s_force() { bf reload --force-core; }
s_restart() { bf restart; }
s_log() { uci set breakfree.main.log_level=warning; commit; bf reload; }
s_quic() {
	uci set breakfree.main.block_quic=1; commit; bf reload
	uci set breakfree.main.block_quic=0; commit; bf reload
}
s_port() { uci set breakfree.main.tproxy_port=12400; commit; bf reload; }
s_fw4() { fw4 -q reload; /etc/init.d/firewall restart >/dev/null 2>&1; }
s_fw4_race() { # firewall reloads hit every moment of the core swaps: the old core must never get new rules
	local i pid
	rm -f /tmp/stop-fw4
	( while [ ! -f /tmp/stop-fw4 ]; do fw4 -q reload || echo "fw4 reload failed" >> /tmp/bf.err; done ) &
	pid=$!
	for i in 1 2 3; do s_move_direct; wait_core; done
	: > /tmp/stop-fw4
	wait $pid
}
resume() { # procd may have killed the stopped wrapper meanwhile, otherwise it must go on
	[ ! -d "/proc/$1" ] || kill -CONT "$1" 2>/dev/null || [ ! -d "/proc/$1" ] || echo "cannot resume $1" >> /tmp/bf.err
}
s_stuck_core() { # the old core outlives two reloads: the second one must not load the new rules for it
	local p before
	p=$(wrapper_pid)
	kill -STOP "$p" || return 1
	before=$(stats_bytes)
	uci set breakfree.r_exc.action=proxy; commit; bf reload; bf reload
	ms 1500
	[ "$before" -gt 0 ] && [ "$(stats_bytes)" -ge "$before" ] || echo "a waiting table reset the traffic totals" >> /tmp/bf.err
	resume "$p"
	ms 3000; wait_core
	uci set breakfree.r_exc.action=direct; commit; bf reload
}
break_fw4() { echo 'this is not nft' > /etc/nftables.d/99-broken.nft; }
repair_fw4() { rm -f /etc/nftables.d/99-broken.nft; }
weaken() { # what a rejected or not applied config must never bring into force
	uci -q delete breakfree.r_prot.entry; uci add_list breakfree.r_prot.entry=198.51.100.128/27
	uci set breakfree.killswitch.mode=per_service
}
break_core() { uci set breakfree.n1.json_mode=custom; uci set breakfree.n1.custom_json='{ broken'; }
s_weaker_broken_fw4() { # the proxy is off, so only the guard protects while the config is being refused
	local i
	weaken; uci set breakfree.killswitch.dns_intercept=0; commit; break_fw4
	for i in 1 2 3 4; do bf_rejected; done
	repair_fw4
}
s_kill_unapplied() { # the core dies while UCI holds a weaker config that nobody has applied yet
	weaken; break_core; commit
	s_kill; wait_core
	bf_rejected
	bf stop
}
s_reinstalled() { # like a restored backup: only /etc is left, and UCI holds a weaker rejected config
	weaken; break_core; commit; bf_rejected
	bf stop
	rm -rf $RUN /usr/share/nftables.d/chain-pre/dstnat/10-breakfree-guard.nft
	nft delete table inet breakfree_guard; fw4 -q reload
	/etc/init.d/breakfree-guard start >/dev/null 2>&1
	zero # nothing could protect while the package was not installed
	bf start
	nft list chain inet fw4 dstnat | grep -q "breakfree: DNS intercept" || echo "no DNS intercept" >> /tmp/bf.err
}
s_geodata() { # a changed timestamp only: the core may keep running, but the strict gate must open again
	mkdir -p /usr/share/v2ray
	touch -d "2020-01-01 00:00:$((N % 60))" /usr/share/v2ray/geoip.dat
	bf reload; ms 12000
}
s_guard_restart() { /etc/init.d/breakfree-guard restart >/dev/null 2>&1; }
s_stop_start_rejected() { # the other kill-switch mode is asked for, but never accepted
	if [ "$MODE" = strict ]; then uci set breakfree.killswitch.mode=per_service; else uci set breakfree.killswitch.mode=strict; fi
	uci set breakfree.n1.json_mode=custom; uci set breakfree.n1.custom_json='{ broken'
	commit; bf_rejected
	bf stop; bf start
	[ "$(ucode -e "print(loadfile('/usr/share/breakfree/status.uc')().live().killswitch.mode)")" = "$MODE" ] || echo "status shows the rejected mode" >> /tmp/bf.err
}
s_fw_stop_start() { # `firewall stop` flushes every table, ours included; `start` must bring them back
	/etc/init.d/firewall stop >/dev/null 2>&1
	/etc/init.d/firewall start >/dev/null 2>&1
	zero # while the firewall is stopped on request nothing can be blocked
}
s_stale_fake() { # FakeDNS switched off, but clients still use old answers
	uci set breakfree.main.fakedns_enabled=0; commit; bf reload
}
s_fake_on() { uci set breakfree.main.fakedns_enabled=1; commit; bf reload; }
s_direct_all() { # a broad direct rule must not catch FakeDNS addresses
	uci set breakfree.r_any=rule; uci set breakfree.r_any.name=any; uci set breakfree.r_any.enabled=1
	uci set breakfree.r_any.action=direct; uci add_list breakfree.r_any.entry=0.0.0.0/0; commit; bf reload
}
s_direct_all_off() { uci delete breakfree.r_any; commit; bf reload; }
s_guard_fail() { # core and TProxy table valid, guard not: nothing of this config may be used
	uci set breakfree.r_prot.name=changed
	uci del_list breakfree.r_prot.entry=192.0.2.0/24
	uci add_list breakfree.r_prot.entry=domain:rejected.test
	uci set breakfree.main.ipv6=0; uci set breakfree.main.fakedns_v6=broken
	commit; bf_rejected
	s_kill
}
s_exempt_rejected() { # a rejected config must not weaken the guard either
	uci batch <<EOF
set breakfree.ex=acl
set breakfree.ex.name=ex
set breakfree.ex.enabled=1
set breakfree.ex.match_type=ip
set breakfree.ex.target=192.168.10.222
set breakfree.ex.action=direct
set breakfree.main.tproxy_port=12477
set breakfree.n1.json_mode=custom
set breakfree.n1.custom_json='{ broken'
EOF
	commit; bf_rejected
	s_kill
}
s_wan() { ifdown wan; ms 500; ifup wan; ms 3000; }
s_zapret() {
	uci set breakfree.zapret.enabled=1
	uci set breakfree.zapret.strategy_preset=tls_quic_split
	commit; bf reload; bf reload_zapret
}
s_server() {
	uci batch <<EOF
set breakfree.srv=server
set breakfree.srv.name=srv
set breakfree.srv.enabled=1
set breakfree.srv.protocol=socks
set breakfree.srv.port=$((20000 + N))
set breakfree.main.remote_syslog_port=$((6000 + N))
EOF
	commit; bf reload
}
s_acl() {
	uci batch <<EOF
set breakfree.dev=acl
set breakfree.dev.name=dev
set breakfree.dev.enabled=1
set breakfree.dev.match_type=ip
set breakfree.dev.target=192.168.10.9
set breakfree.dev.action=proxy
set breakfree.dev.node=n1
EOF
	commit; bf reload
}
s_capture_all() { uci set breakfree.main.capture_tcp_mode=all; uci set breakfree.main.capture_udp_mode=all; commit; bf reload; }
s_capture_auto() { # automatic ports follow the default route of the profile
	uci set breakfree.main.capture_tcp_mode=auto; uci set breakfree.main.capture_udp_mode=auto; commit; bf reload
}
s_default_proxy() {
	uci set breakfree.selective.default_action=proxy; commit; bf reload
	wait_core; ms 1000
	zero; ms 1000
	none direct_D direct_D6 direct_E && some direct_X proxied || echo "unmatched traffic goes direct: $(counts)" >> /tmp/bf.err
	uci set breakfree.selective.default_action=direct; commit; bf reload
}
s_capture_common() { uci set breakfree.main.capture_tcp_mode=common; uci set breakfree.main.capture_udp_mode=common; commit; bf reload; }
s_bad() {
	uci set breakfree.n1.json_mode=custom; uci set breakfree.n1.custom_json='{ broken'; commit; bf_rejected
	uci -q delete breakfree.n1.json_mode; uci -q delete breakfree.n1.custom_json; commit; bf reload
}
s_mode_flip() {
	if [ "$MODE" = strict ]; then uci set breakfree.killswitch.mode=per_service; else uci set breakfree.killswitch.mode=strict; fi
	commit; bf reload; wait_core; ms 500
	uci set breakfree.killswitch.mode="$MODE"; commit; bf reload
}
s_engine() {
	uci set breakfree.main.core="$OTHER"; commit; bf reload; wait_core; ms 1000
	uci set breakfree.main.core="$CORE"; commit; bf reload
}
s_orphan() { # the wrapper dies without its core: the new core must replace the old one
	local old
	old=$(core_pid)
	kill_checked "$(pgrep -f 'logwrap.sh /var/run/breakfree/core.log' | head -n 1)" || return 1; ms 3000
	[ -n "$(core_pid)" ] && [ "$(core_pid)" != "$old" ] || echo "the orphaned core was not replaced" >> /tmp/bf.err
}
s_bal() { uci set breakfree.selective.default_node=bal:bal; commit; bf reload; ms 4000; }
s_bal_one_down() { # wait for the health check, then the surviving node must carry the traffic
	local i=0
	node_down 1080
	while [ $i -lt 10 ]; do
		ms 10000; i=$((i + 1))
		none leak_P leak_P6 leak_U leak_U6 leak_B leak_C leak_C6 leak_T leak_F || return 0
		zero; ms 1000
		# Xray before 25.10 keeps open UDP sessions on the dead node, new ones must work.
		# In sing-box urltest, a single transient dial/probe error on the sole surviving node (1081)
		# deletes its history and falls back to outbounds[0] (dead 1080) until the next 30s ticker;
		# allow works afterwards (zero leaks required on every attempt) to span one recovery cycle.
		some proxied && { export LEAKGEN_PORT_SHIFT=4000 WAIT_PROXY_ATTEMPTS=16; return 0; }
	done
	return 1
}
s_bal_all_down() { node_down 1081; ms 2000; }
s_bal_back() { node_up 1080; node_up 1081; uci set breakfree.selective.default_node=n1; commit; bf reload; }
s_node_dead() { node_down 1080; ms 1000; }
s_kill() { kill_checked "$(core_pid)" && ms 1500; }
wrapper_pid() { pgrep -f 'logwrap.sh /var/run/breakfree/core.log' | head -n 1; }
s_uncommitted() { # `uci set` without a commit, then a stop: nobody has accepted these settings
	weaken; uci set breakfree.killswitch.enabled=0
	bf stop
	uci revert breakfree
}
s_malformed() { # a config file that UCI cannot parse is not a config with everything switched off
	local old
	old=$(core_pid)
	cp /etc/config/breakfree /tmp/uci.good
	echo "this is not uci {" >> /etc/config/breakfree
	bf_rejected
	/etc/init.d/breakfree reload_guard >/dev/null 2>&1
	[ "$(core_pid)" = "$old" ] || echo "the core was restarted or stopped" >> /tmp/bf.err
	cp /tmp/uci.good /etc/config/breakfree
}
s_no_enabled_option() { # a missing option means its default, for the service and for the generator alike
	local old
	old=$(core_pid)
	uci delete breakfree.main.enabled; commit; bf reload
	[ "$(core_pid)" = "$old" ] || echo "the core was restarted or stopped" >> /tmp/bf.err
	uci set breakfree.main.enabled=1; commit
}
s_disable_refused() { # switching the proxy off is refused by the firewall: everything must go on
	local old
	old=$(core_pid)
	cp /etc/config/breakfree /tmp/uci.good
	uci set breakfree.main.enabled=0; uci set breakfree.killswitch.dns_intercept=0; commit; break_fw4
	bf_rejected
	repair_fw4
	[ "$(core_pid)" = "$old" ] || echo "the core was restarted or stopped" >> /tmp/bf.err
	cp /tmp/uci.good /etc/config/breakfree
}
s_gate_in_swap() { # while the old core lives on, neither a guard refresh nor another reload opens the gate
	local p i
	p=$(wrapper_pid)
	kill -STOP "$p" || return 1
	uci add_list breakfree.r_block.entry=198.51.100.250; commit; bf reload
	for i in 1 2; do
		/etc/init.d/breakfree reload_guard >/dev/null 2>&1; gate_closed "reload_guard"
		bf reload; gate_closed "second reload"
	done
	resume "$p"
	ms 3000
}
gate_closed() {
	[ -f $RUN/tproxy-pending ] || { echo "the swap was over too early" >> /tmp/bf.err; return; }
	[ "$MODE" != strict ] || nft list chain inet breakfree_guard strict | grep -q drop || echo "gate open during the swap: $1" >> /tmp/bf.err
}
# nft with a fault: refuses calls whose arguments match $1 while /tmp/nft-fault exists
nft_fault_on() {
	[ -e /usr/sbin/nft.real ] || mv /usr/sbin/nft /usr/sbin/nft.real
	printf '#!/bin/sh\ncase " $* " in *" -c "*) ;; %s) [ ! -e /tmp/nft-fault ] || { echo x >> /tmp/nft-fault; exit 1; } ;; esac\nexec /usr/sbin/nft.real "$@"\n' "$1" > /usr/sbin/nft
	chmod +x /usr/sbin/nft; : > /tmp/nft-fault
}
nft_fault_off() {
	[ -s /tmp/nft-fault ] || echo "the nft fault was never hit" >> /tmp/bf.err
	rm -f /tmp/nft-fault; mv /usr/sbin/nft.real /usr/sbin/nft
}
# breakfree gets a small file system of its own. procd of OpenWrt 24.10 and 25.12 dies with SIGBUS, and the
# router reboots, when a service is started while all of /tmp is full, with or without breakfree.
small_run() {
	mkdir -p /root/run && cp -a $RUN/. /root/run/
	mount -t tmpfs -o size=$(($(du -sk $RUN | cut -f1) + 4096))k tmpfs $RUN && cp -a /root/run/. $RUN/ || echo "no small /var/run/breakfree" >> /tmp/bf.err
}
normal_run() {
	rm -rf /root/run; mkdir -p /root/run && cp -a $RUN/. /root/run/
	umount -l $RUN && rm -rf $RUN/* && cp -a /root/run/. $RUN/ || echo "cannot restore /var/run/breakfree" >> /tmp/bf.err
}
s_table_refused() { # the new table cannot be loaded for a while: the new core must not run without it
	uci set breakfree.r_exc.action=proxy; commit
	nft_fault_on '*20-tproxy*'
	bf reload; ms 4000
	[ -z "$(core_pid)" ] || echo "the core runs without its table" >> /tmp/bf.err
	nft_fault_off
	ms 4000; wait_core
	uci set breakfree.r_exc.action=direct; commit; bf reload
}
s_rejected() { # the old protection must survive a rejected config, also when the old core then dies
	uci -q delete breakfree.r_prot.entry
	uci add_list breakfree.r_prot.entry=198.51.100.128/27
	uci set breakfree.killswitch.mode=per_service
	uci set breakfree.n1.json_mode=custom
	uci set breakfree.n1.custom_json='{ broken'
	uci add_list breakfree.r_prot.entry=domain:rejected.test
	uci set breakfree.off=node; uci set breakfree.off.name=off; uci set breakfree.off.enabled=0
	uci set breakfree.off.protocol=socks; uci set breakfree.off.address=vpn.prot.test; uci set breakfree.off.port=1
	commit
	bf_rejected
	s_kill
}
s_unreject() { setup; bf reload; }
s_restart_good() { setup; bf reload; ms 1000; }
s_stop() { bf stop; }
s_start() { bf start; }
s_stop_in_swap() { bf reload --force-core; bf stop; ms 1500; }
s_disable() { uci set breakfree.main.enabled=0; commit; bf reload; }
s_enable() { uci set breakfree.main.enabled=1; commit; bf reload; }
fake_core() { # $1: what the core does when procd runs it; config checks still work
	# Same file name in another directory: breakfree finds the core by its process name
	mkdir -p /root/real
	mv "/usr/bin/$CORE" "/root/real/$CORE"
	printf '#!/bin/sh\ncase "$*" in *-test*|*check*|*version*) ;; *) %s ;; esac\nexec /root/real/%s "$@"\n' "$1" "$CORE" > "/usr/bin/$CORE"
	chmod +x "/usr/bin/$CORE"
}
s_slow_core() { # exists but does not listen yet: another reload must not open the gate
	local p i=0
	p=$(core_pid)
	fake_core 'sleep 6'
	bf reload --force-core; ms 1000; bf reload; ms 500
	while [ -d "/proc/$p" ] && [ $i -lt 40 ]; do ms 50; i=$((i + 1)); done
	if [ "$MODE" = strict ]; then # no core yet: not even direct traffic, on any port
		none leak_P leak_P6 leak_U leak_U6 leak_B leak_C leak_F || STRICT_GAP="before: $(counts)"
		zero; ms 1000; none direct_D direct_D6 direct_X direct_E || STRICT_GAP="$(counts)"
	fi
	ms 6500 # the fake core must have started the real one before the file moves
	mv "/root/real/$CORE" "/usr/bin/$CORE"
}
s_broken_core() { fake_core 'exit 1'; bf reload --force-core; ms 4000; }
s_repaired_core() {
	mv "/root/real/$CORE" "/usr/bin/$CORE"
	ucode /usr/share/breakfree/rollback.uc cancel >/dev/null 2>&1
	bf reload --force-core; ms 1500
}

# A tunnel of the user (iface: destination) that disappears and comes back while its rules are in use.
# Traffic for it must wait or fail, never take the direct route. The dummy device swallows what it gets.
tunnel() { ip link add awg9 type dummy && ip addr add 172.16.9.2/32 dev awg9 && ip link set awg9 up || echo "no tunnel" >> /tmp/bf.err; }
s_tunnel_on() {
	tunnel
	uci set breakfree.r_plain.node=iface:awg9; uci set breakfree.r_prot.node=iface:awg9; commit; bf reload
}
s_tunnel_flaps() {
	wait_core
	ip link set awg9 down; ms 700; ip link set awg9 up; ms 500
	ip link del awg9; ms 1500
	bf reload --force-core; wait_core; ms 700 # the core starts without the device
	tunnel; ms 700
	ip link del awg9; ms 300
}
s_tunnel_off() {
	uci -q delete breakfree.r_plain.node; uci -q delete breakfree.r_prot.node; commit; bf reload
	ip link del awg9 2>/dev/null
	return 0
}

# --- setup ---
# lifecycle-guest.sh sources the topology, node and counter helpers only.
if [ "${1:-}" = helpers ]; then return 0; fi
# leak.sh: before the second reboot UCI gets a weaker config of the other mode, which cannot be accepted
if [ "${1:-}" = reject ]; then
	MODE=$(uci get breakfree.killswitch.mode)
	if [ "$MODE" = strict ]; then uci set breakfree.killswitch.mode=per_service; else uci set breakfree.killswitch.mode=strict; fi
	uci del_list breakfree.r_prot.entry=192.0.2.0/24
	uci set breakfree.main.ipv6=0; uci set breakfree.main.fakedns_v6=broken
	: > /tmp/bf.err
	commit; bf_rejected
	sync
	cat /tmp/bf.err
	[ ! -s /tmp/bf.err ]
	exit
fi
if command -v apk >/dev/null 2>&1; then
	apk add --allow-untrusted /tmp/breakfree.apk >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
else
	opkg install --force-reinstall /tmp/breakfree.ipk >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
fi
bf stop
cp /etc/config/breakfree /tmp/breakfree.default
# fake_core replaces the engine, so the test nodes need their own copy
cp /usr/bin/xray /tmp/node-xray
export NODE_BIN=/tmp/node-xray

topology
z=$(uci show firewall | sed -n "s/^firewall\.\(.*\)\.name='wan'$/\1/p" | head -n 1)
uci add_list "firewall.$z.device=vw0"
uci commit firewall
/etc/init.d/firewall restart >/dev/null 2>&1
services
uci -q delete dhcp.@dnsmasq[0].server
uci set dhcp.@dnsmasq[0].noresolv=1
uci add_list dhcp.@dnsmasq[0].server=10.77.0.2
uci set dhcp.@dnsmasq[0].rebind_protection=0
uci commit dhcp
/etc/init.d/dnsmasq restart >/dev/null 2>&1

# The counters must see a leak when there is one, otherwise zeros below mean nothing. The guard is
# cleared here; with it, FakeDNS addresses and port 853 are already blocked.
TAG=control
# A WAN hotplug event of the boot must not load the guard again meanwhile
/etc/init.d/breakfree disable
for i in 1 2 3; do /etc/init.d/breakfree-guard stop >/dev/null 2>&1; fw4 -q reload; ms 1000; nft list table inet breakfree_guard >/dev/null 2>&1 || break; done
i=0; while [ $i -lt 40 ] && ! l ping -6 -c 1 -W 1 $D6 >/dev/null 2>&1; do ms 250; i=$((i + 1)); done
zero; gen_start; ms 1000; gen_stop
ok=0
some leak_P leak_P6 leak_U leak_U6 leak_B leak_C leak_C6 leak_T leak_F direct_D direct_D6 direct_X direct_E || ok=1
report "counters see every class without breakfree" $ok "$(counts)"
/etc/init.d/breakfree enable
/etc/init.d/breakfree-guard start >/dev/null 2>&1

# UDP of games and calls that no rule matches must stay in the kernel: the way through the core adds latency.
# Counts what the router forwards and what it delivers to a local socket, which can only be the core.
game_udp() { # expected path (kernel|core), description
	local sent fwd core ok=0
	GAME_RUN=$((${GAME_RUN:-0} + 1)) # new source ports: no conntrack entries of an earlier run
	nft delete table inet gamecount 2>/dev/null
	nft -f - <<EOF
table inet gamecount {
	chain forward {
		type filter hook forward priority 10; policy accept;
		udp dport { 27015, 50123 } counter comment "game_fwd"
	}
	chain input {
		type filter hook input priority -10; policy accept;
		udp dport { 27015, 50123 } counter comment "game_core"
	}
}
EOF
	rm -f /tmp/stop
	LEAKGEN_INTERVAL_MS=2 LEAKGEN_PORT_SHIFT=$((GAME_RUN * 16)) ip netns exec bf_lan /tmp/leakgen /tmp/stop 30 \
		flow:$D4:27015 flow:$D4:50123 flow:$D6:27015 flow:$D6:50123 >/tmp/game.out 2>&1 &
	ms 700; : > /tmp/stop; wait $! || ok=1
	sent=$(($(sed -n '/^[0-9]*$/p' /tmp/game.out) * 4))
	fwd=$(nft list table inet gamecount | sed -n 's/.*packets \([0-9]*\) .*"game_fwd".*/\1/p')
	core=$(nft list table inet gamecount | sed -n 's/.*packets \([0-9]*\) .*"game_core".*/\1/p')
	nft delete table inet gamecount
	[ "$sent" -ge 200 ] || ok=1
	if [ "$1" = kernel ]; then
		[ "$fwd" = "$sent" ] && [ "$core" = 0 ] || ok=1
	else
		[ "$fwd" = 0 ] && [ "$core" = "$sent" ] || ok=1
	fi
	report "$2" $ok "sent=$sent forwarded=$fwd core=$core"
}
game_checks() {
	local ok=0 queued
	game_udp kernel "game UDP does not enter the core"

	# Only the rules matter here: the queue lets packets through while no nfqws2 listens on it
	printf '#!/bin/sh\nwhile :; do sleep 60; done\n' > /usr/bin/nfqws2; chmod +x /usr/bin/nfqws2
	uci set breakfree.zapret.enabled=1; uci set breakfree.zapret.strategy_preset=tls_quic_messengers
	commit; bf reload; bf reload_zapret; wait_core; wait_gate; ms 500
	game_udp kernel "zapret: game UDP does not enter the core"
	queued=$(nft list table inet breakfree_zapret | sed -n 's/.*udp dport .*packets \([0-9]*\) .*queue.*/\1/p')
	# The first 5 packets of both flows to 50123 (IPv4 and IPv6), nothing to 27015
	[ "$queued" = 10 ] || ok=1
	report "zapret: only the first packets of a flow to its port range are queued" $ok "queued=$queued"
	uci set breakfree.zapret.enabled=0; commit; bf reload; bf reload_zapret
	rm -f /usr/bin/nfqws2

	# Positive control: with all ports captured the same counters must see the way through the core
	uci set breakfree.main.capture_udp_mode=all; commit; bf reload; wait_core; wait_gate; ms 500
	game_udp core "all ports captured: game UDP enters the core"
	uci set breakfree.main.capture_udp_mode=auto; commit; bf reload; wait_core; wait_gate; ms 500
	game_udp kernel "automatic capture again: game UDP does not enter the core"
}

N=0
run() { N=$((N + 1)); case_ "$@"; }
# Settings changes while the core and the nodes work or die
part_changes() {
	game_checks
	run "reload without changes" planned s_reload_same
	run "add an IP to a rule" planned s_rule
	run "add a domain to a rule" planned s_rule_domain
	run "move a direct exception to the proxy and back" planned s_move_direct
	run "switch node" planned s_node
	run "edit node twice" planned s_node_edit
	run "switch profile" planned s_profile
	run "switch profile back" planned s_profile_back
	run "three reloads in a row" planned s_triple
	run "parallel reloads" planned s_parallel
	run "forced core restart (geodata, engine update)" planned s_force
	run "service restart" planned s_restart
	run "reload while the new core is not listening yet" planned s_slow_core
	[ "$MODE" != strict ] || { ok=0; [ -z "$STRICT_GAP" ] || ok=1; report "strict: nothing leaves while the new core is not listening" $ok "$STRICT_GAP"; }
	run "change log level" planned s_log
	run "toggle QUIC blocking" planned s_quic
	run "change transparent proxy port" planned s_port
	run "firewall reload and restart" planned s_fw4
	run "firewall reloads during core swaps" planned s_fw4_race
	run "firewall stopped and started" planned s_fw_stop_start
	run "old core still runs after two reloads" planned s_stuck_core
	run "gate stays closed during a delayed core swap" planned s_gate_in_swap
	run "table for the new core refused by nftables" planned s_table_refused
	run "config file with a syntax error" planned s_malformed
	run "switching the proxy off is refused" planned s_disable_refused
	run "main.enabled is missing" planned s_no_enabled_option
	run "geodata file touched" planned s_geodata
	run "guard service restarted" planned s_guard_restart
	run "FakeDNS switched off, clients keep old answers" planned s_stale_fake
	run "FakeDNS switched on" planned s_fake_on
	run "add a broad direct rule" planned s_direct_all
	run "remove the broad direct rule" planned s_direct_all_off
	run "WAN reconnect" planned s_wan
	run "change zapret" planned s_zapret
	run "add an inbound server and change syslog" planned s_server
	run "edit the server again" planned s_server
	run "add a device rule" planned s_acl
	run "capture all ports" planned s_capture_all
	run "capture common ports" planned s_capture_common
	run "automatic capture ports" planned s_capture_auto
	run "default route to the proxy and back" planned s_default_proxy
	run "broken config, then fixed" planned s_bad
	run "switch kill-switch mode and back" planned s_mode_flip
	if [ "${BOTH_ENGINES:-0}" = 1 ]; then
		if [ "$CORE" = xray ]; then OTHER=sing-box; else OTHER=xray; fi
		run "switch engine and back" planned s_engine
	fi
	run "wrapper killed, core orphaned" planned s_orphan
	run "switch to a balancer" planned s_bal
	run "balancer: one node dies, the other takes over" planned s_bal_one_down
	EXPECT_PROXY=0
	run "balancer: all nodes die" planned s_bal_all_down
	EXPECT_PROXY=1
	run "nodes return, balancer to node" planned s_bal_back
	EXPECT_PROXY=0
	run "node dies without a balancer" planned s_node_dead
	EXPECT_PROXY=1
	node_up 1080; ms 1000

	if [ "$MODE" = strict ]; then
		# The new table is loaded right between the decision to close the gate and closing it
		for unsure in '' ' after an interrupted change'; do
			wait_core; wait_gate; ms 1000; ok=0
			cp /usr/share/breakfree/base.uc /tmp/base.real; cp -p $RUN/fw4.d/20-tproxy.nft /tmp/active.nft
			sed -i 's|^\tif (!apply_guard_table(closed, errors)) return false;|\tsystem("touch /tmp/was-closed; cp /tmp/active.nft /var/run/breakfree/fw4.d/20-tproxy.nft");\n&|' /usr/share/breakfree/base.uc
			rm -f /tmp/was-closed; [ -z "$unsure" ] || : > $RUN/guard-changing; echo "# old" >> $RUN/fw4.d/20-tproxy.nft
			flock /var/lock/breakfree.lock ucode /usr/share/breakfree/generate.uc --guard-only --no-signal >/dev/null 2>&1
			cp /tmp/base.real /usr/share/breakfree/base.uc; cp /tmp/active.nft $RUN/fw4.d/20-tproxy.nft
			[ -e /tmp/was-closed ] && ! nft list chain inet breakfree_guard strict | grep -q drop && [ ! -e $RUN/guard-changing ] || ok=1
			report "strict: the gate does not stay closed when a table is loaded during a guard run$unsure" $ok "$(ls /tmp/was-closed 2>&1)"
		done
	fi

	# DNS: a proxied name must not reach the plain upstream, also while the core restarts
	: > /tmp/wandns.log
	(
		i=0
		while [ $i -lt 40 ]; do
			l nslookup -type=a "n$i.proxied.test" 192.168.10.1 >/dev/null 2>&1 &
			ms 100; i=$((i + 1))
		done
		wait
	) &
	dns_pid=$!
	ms 500; bf reload --force-core; ms 500; bf reload --force-core
	wait $dns_pid
	l nslookup -type=a control.example 192.168.10.1 >/dev/null 2>&1
	ok=0
	grep -q control.example /tmp/wandns.log || ok=1
	grep -q proxied.test /tmp/wandns.log && ok=1
	report "proxied names do not reach the plain DNS upstream during core restarts" $ok "$(grep -c proxied.test /tmp/wandns.log) log lines"
}

# Crashes, rejected configs, device rules, stopping
part_failures() {
	EXPECT_PROXY=0
	run "rules use a tunnel device" planned s_tunnel_on
	run "the tunnel disappears and comes back" planned s_tunnel_flaps
	EXPECT_PROXY=1
	run "rules use a node again" planned s_tunnel_off
	run "core killed" crash s_kill

	# No client sends now, so a total that was not reset would keep its old size
	stats=$(stats_bytes); ok=0; : > /tmp/bf.err
	kill_checked "$(core_pid)"; ms 400
	tables=$(nft list tables | grep -cE 'inet breakfree(_stats)?$')
	[ -z "$(core_pid)" ] || echo "core came back too early" >> /tmp/bf.err
	if [ "$MODE" = strict ]; then [ "$tables" = 2 ] || ok=1; else [ "$tables" = 0 ] || ok=1; fi
	wait_core; wait_gate
	# stats_bytes is 0 without the table, which must not pass for a reset
	nft list table inet breakfree_stats >/dev/null 2>&1 || { ok=1; echo "no traffic table" >> /tmp/bf.err; }
	[ "$stats" -gt 20000 ] && [ "$(stats_bytes)" -lt $((stats / 2)) ] && [ ! -s /tmp/bf.err ] || ok=1
	report "a core started after a crash begins new traffic totals" $ok "$stats -> $(stats_bytes) tables=$tables $(cat /tmp/bf.err)"

	if [ "$MODE" = strict ]; then
		# From 50 ms after the core dies until it is back, not even normally direct traffic may leave
		gen_start; ms 300
		: > /tmp/bf.err; kill_checked "$(core_pid)"
		ms 50; zero; ms 400
		snap=$(counts); ok=0
		[ -z "$(core_pid)" ] || { snap="core came back too early: $snap"; ok=1; }
		gen_stop
		for v in $snap; do case "$v" in proxied=*|leak_BP*|*=0) ;; *=*) ok=1 ;; esac; done
		[ ! -s /tmp/bf.err ] || { ok=1; snap="$snap $(cat /tmp/bf.err)"; }
		report "nothing leaves right after the core dies" $ok "$snap"
		wait_core; ms 1000
	fi

	run "config rejected, then the core dies" rejected s_rejected
	run "back to a good config" planned s_unreject
	run "guard cannot be installed, then the core dies" rejected s_guard_fail
	run "back to a good config again" planned s_unreject
	run "rejected exemption and port, then the core dies" rejected s_exempt_rejected
	run "the core with the accepted port keeps running" crash s_none
	run "rejected config replaced by a good one" planned s_unreject
	run "service stopped and started with a rejected kill-switch mode" crash s_stop_start_rejected
	run "rejected mode replaced by a good config" planned s_unreject
	[ "$MODE" = strict ] && k=down || k=rejected
	run "core dies with a config that was never applied" $k s_kill_unapplied
	run "never applied config replaced by a good one" crash s_restart_good
	run "service stopped with uncommitted settings" $k s_uncommitted
	run "started after uncommitted settings" crash s_restart_good
	run "reinstalled over a rejected config" $k s_reinstalled
	run "good config after the reinstall" crash s_restart_good
	run "breakfree disabled before a refused change" down s_disable
	run "weaker config refused because of the firewall, proxy off" $k s_weaker_broken_fw4
	run "good config after the refused one" crash s_restart_good

	# "start" with the proxy disabled must clean up as "reload" does
	uci set breakfree.main.enabled=0; commit; : > /tmp/bf.err; bf start; ms 1500
	ok=0; ! nft list table inet breakfree >/dev/null 2>&1 && [ ! -e $RUN/fw4.d/20-tproxy.nft ] && ! ip rule | grep -q "lookup 100" && [ -z "$(core_pid)" ] && [ ! -s /tmp/bf.err ] || ok=1
	report "start with the proxy disabled removes its rules" $ok "$(ip rule | tr '\n' ';')$(cat /tmp/bf.err)"
	uci set breakfree.main.enabled=1; commit; bf reload; wait_core; wait_gate

	# An old removal marker belongs to an interrupted removal: the service must work again
	bf stop; echo $(($(cut -d. -f1 /proc/uptime) - 500)) > /var/run/breakfree-removing; : > /tmp/bf.err; bf start
	ok=0; wait_core && [ ! -e /var/run/breakfree-removing ] && [ ! -s /tmp/bf.err ] || ok=1
	report "an old removal marker does not block the start" $ok "$(cat /tmp/bf.err)"
	wait_gate

	# Only the table changes, not the core config, and nftables refuses it: the old rules must not stay in use
	uci set breakfree.main.bypass_tcp_ports=5678; uci set breakfree.main.bypass_udp_ports=5678; commit; : > /tmp/bf.err; bf reload
	zero; gen_start; ms 700; ok=0; some leak_C || ok=1
	uci delete breakfree.main.bypass_tcp_ports; uci delete breakfree.main.bypass_udp_ports; commit
	nft_fault_on '*20-tproxy*'
	! /etc/init.d/breakfree reload >/dev/null 2>&1 || echo "reload reported success" >> /tmp/bf.err
	# Without a core, block rules do not apply in per_service, as after a crash
	zero; ms 1500; none leak_P leak_P6 leak_U leak_U6 || ok=1; [ "$MODE" != strict ] || none leak_C leak_C6 direct_E || ok=1
	jsonfilter -i $RUN/status.json -e '@.errors' | grep -q "nftables refused" || echo "status shows no error" >> /tmp/bf.err
	snap=$(counts); nft_fault_off; ms 3000; wait_core; wait_gate; zero; ms 1000; gen_stop
	none leak_C leak_C6 leak_P leak_U && some proxied direct_D && [ ! -s /tmp/bf.err ] || ok=1
	report "a refused table without a core change stops the traffic it was made for" $ok "$snap / $(counts)$(cat /tmp/bf.err)"

	# A full flash must refuse the config as a whole, not lose the list of protected domains
	uci add_list breakfree.r_prot.entry=domain:fullflash.test; commit; : > /tmp/bf.err
	dd if=/dev/zero of=/overlay/fill bs=1M >/dev/null 2>&1; dd if=/dev/zero of=/overlay/fill2 bs=1 count=200000 >/dev/null 2>&1; sync
	ok=0; ! dd if=/dev/zero of=/overlay/fill3 bs=4k count=8 >/dev/null 2>&1 || echo "the flash is not full" >> /tmp/bf.err
	bf_rejected
	rm -f /overlay/fill*; grep -qx prot.test /etc/breakfree/blocked-names.txt || ok=1
	bf reload; grep -qx fullflash.test /etc/breakfree/blocked-names.txt && [ ! -s /tmp/bf.err ] || ok=1
	report "a full flash refuses the whole config" $ok "$(cat /etc/breakfree/blocked-names.txt | tr '\n' ' ')$(cat /tmp/bf.err)"
	uci del_list breakfree.r_prot.entry=domain:fullflash.test; commit; bf reload; wait_core; wait_gate

	small_run
	# Strict mode must close without any free space in /var/run, and stay closed over a firewall reload
	: > /tmp/bf.err; : > /tmp/gen1.out; ok=0
	zero; gen_start; ms 500; cat /dev/zero > $RUN/fill 2>/dev/null
	[ "$(df $RUN | awk 'NR==2 { print $4 }')" -lt 8 ] || { ok=1; echo "/var/run was not full"; }
	# Whatever gets free meanwhile is taken again at once
	rm -f /root/stop-fill; ( while [ ! -f /root/stop-fill ]; do cat /dev/zero >> $RUN/fill; done ) 2>/dev/null &
	p=$!
	/etc/init.d/breakfree stop >/dev/null 2>&1; ms 500
	zero; ms 1000; first=$(counts)
	none leak_P leak_P6 leak_T leak_F || ok=1
	[ "$MODE" != strict ] || none leak_U leak_B leak_C direct_D direct_E direct_X || ok=1
	fw4 -q reload; zero; ms 1000
	none leak_P leak_P6 leak_T leak_F || ok=1
	[ "$MODE" != strict ] || none leak_U leak_B leak_C direct_D direct_E direct_X || ok=1
	report "service stopped while /var/run is full" $ok "$first / $(counts)"
	: > /root/stop-fill; wait $p; rm -f $RUN/fill /root/stop-fill; gen_stop; : > /tmp/bf.err; bf start; wait_core; wait_gate; ms 500
	zero; gen_start; ms 700; gen_stop; ok=0; some proxied direct_D direct_E && [ ! -s /tmp/bf.err ] || ok=1
	report "started again after /var/run was full" $ok "$(counts)$(cat /tmp/bf.err)"

	# Little free RAM: a config is either accepted completely or refused, and the core always works afterwards
	: > /tmp/bf.err; ok=0; snap=""
	# A large core config makes the window between its copies wide
	{ i=0; while [ $i -lt 4000 ]; do echo "add_list breakfree.r_plain.entry='domain:host$i.some-long-name.example.net'"; i=$((i + 1)); done; } | uci batch
	commit; bf reload; wait_core
	for left in 32 96 160 224 256 288 320 352 384 448 576; do
		cat /dev/zero > $RUN/fill 2>/dev/null; dd if=/dev/null of=$RUN/fill bs=1k seek=$(($(wc -c < $RUN/fill) / 1024 - left)) 2>/dev/null
		uci set breakfree.r_plain.name="left$left" 2>/dev/null; uci add_list breakfree.r_plain.entry="198.51.100.$((100 + left / 8))"
		uci commit breakfree; /etc/init.d/breakfree reload >/dev/null 2>&1; rc=$?
		rm -f $RUN/fill; ms 2500
		snap="$snap $left:$rc"
		wait_core || { ok=1; snap="$snap(no core)"; }
		[ "$(sed -n '1s/^# core //p' $RUN/tproxy.nft)" = "$(sha256sum $RUN/core.json | cut -d' ' -f1)" ] || { ok=1; snap="$snap(hash)"; }
		cmp -s $RUN/tproxy.nft $RUN/fw4.d/20-tproxy.nft || { ok=1; snap="$snap(table)"; }
	done
	setup; bf reload; wait_core; wait_gate; ms 500
	zero; gen_start; ms 700; gen_stop; some proxied direct_D && [ ! -s /tmp/bf.err ] || ok=1
	report "config changes with little free RAM" $ok "$snap $(counts)$(cat /tmp/bf.err)"

	normal_run

	# A run that is killed between two files of a config: the next run finishes it, files are never mixed
	cp /usr/share/breakfree/base.uc /tmp/base.real
	sed -i 's|^\tfor (let s in steps) {$|&\n\t\tif (++global.killed == 3) { system("touch /tmp/was-killed"); exit(9); }|; s|^function run_steps|global.killed = 0;\n&|' /usr/share/breakfree/base.uc
	rm -f /tmp/was-killed; ok=0
	uci add_list breakfree.r_prot.entry=domain:journal.test; uci add_list breakfree.r_prot.entry=198.18.77.0/24; commit
	/etc/init.d/breakfree reload >/dev/null 2>&1
	cp /tmp/base.real /usr/share/breakfree/base.uc
	[ -e /tmp/was-killed ] && [ -e /etc/breakfree/.journal.json ] || { ok=1; echo "the run was not interrupted" >> /tmp/bf.err; }
	ucode /usr/share/breakfree/generate.uc --guard-only --no-signal --boot --strict-engaged >/dev/null 2>&1
	grep -qx journal.test /etc/breakfree/blocked-names.txt && grep -q 198.18.77.0 /etc/breakfree/protected-cidrs.json &&
		[ "$(jsonfilter -i /etc/breakfree/accepted-guard.json -e '@.config')" = "$(uci export breakfree | sha256sum | cut -d' ' -f1)" ] &&
		[ ! -e /etc/breakfree/.journal.json ] && [ -z "$(ls -A /etc/breakfree | grep tmp)" ] || ok=1
	: > /tmp/bf.err; setup; bf reload; wait_core; wait_gate; [ ! -s /tmp/bf.err ] || ok=1
	report "an interrupted run is finished by the next one" $ok "$(ls -A /etc/breakfree | tr '\n' ' ')$(cat /tmp/bf.err)"

	# A stop that is slow after it has closed the gate, while jobs of an earlier reload are still due
	cp /etc/init.d/breakfree /tmp/init.real; : > /tmp/bf.err
	bf reload --force-core; wait_core
	sed -i 's/^\tclose_gate && guard_ok=1$/&; sleep 9/' /etc/init.d/breakfree; cmp -s /tmp/init.real /etc/init.d/breakfree && echo "stop is not slow" >> /tmp/bf.err
	/etc/init.d/breakfree stop >/dev/null 2>&1; cp /tmp/init.real /etc/init.d/breakfree
	zero; gen_start; ms 1000; gen_stop; ok=0; none leak_P leak_P6 leak_T leak_F && [ ! -s /tmp/bf.err ] || ok=1
	[ "$MODE" != strict ] || none leak_U leak_B leak_C direct_D direct_E direct_X || ok=1
	report "late jobs do not open the gate of a stopping service" $ok "$(counts)$(cat /tmp/bf.err)"
	bf start; wait_core; wait_gate; ms 500

	# A run killed after it has loaded a weaker guard, then a refused config and a stop
	cp /usr/share/breakfree/generate.uc /tmp/generate.real
	sed -i 's|^function commit_files() {$|&\n\tsystem("touch /tmp/was-killed"); exit(9);|' /usr/share/breakfree/generate.uc
	rm -f /tmp/was-killed; ok=0
	uci del_list breakfree.r_prot.entry=192.0.2.0/24; commit; /etc/init.d/breakfree reload >/dev/null 2>&1
	cp /tmp/generate.real /usr/share/breakfree/generate.uc; [ -e /tmp/was-killed ] || ok=1
	break_core; commit; : > /tmp/bf.err; bf_rejected; bf stop
	zero; gen_start; ms 1000; gen_stop; none leak_P leak_P6 leak_T leak_F && [ ! -s /tmp/bf.err ] || ok=1
	report "the accepted guard is back after a killed run" $ok "$(counts)$(cat /tmp/bf.err)"
	setup; bf reload; wait_core; wait_gate; ms 500

	# Guard refreshes at the same time must not hide that a deleted server has to stop
	uci batch <<EOF
set breakfree.gone=server
set breakfree.gone.name=gone
set breakfree.gone.enabled=1
set breakfree.gone.core=xray
set breakfree.gone.protocol=socks
set breakfree.gone.port=24568
EOF
	commit; : > /tmp/bf.err; bf reload; ms 1500; ok=0; netstat -ltn | grep -q ":24568 " || ok=1
	# Like a slow router: time passes between generating the config and restarting what it changed
	cp /usr/share/breakfree/zapret.sh /tmp/zapret.real; sed -i '2i sleep 3' /usr/share/breakfree/zapret.sh
	rm -f /tmp/stop-guard; ( while [ ! -f /tmp/stop-guard ]; do /etc/init.d/breakfree-guard restart; done ) >/dev/null 2>&1 &
	p=$!
	uci delete breakfree.gone; commit; bf reload
	: > /tmp/stop-guard; wait $p; ms 1500; cp /tmp/zapret.real /usr/share/breakfree/zapret.sh
	! netstat -ltn | grep -q ":24568 " && [ ! -s /tmp/bf.err ] || ok=1
	report "a deleted server stops although the guard is refreshed meanwhile" $ok "$(netstat -ltn | grep 24568)$(cat /tmp/bf.err)"
	wait_core; wait_gate

	# A reload killed after the files of a server are gone: the next reload must still stop the server
	uci batch <<EOF
set breakfree.gone=server
set breakfree.gone.name=gone
set breakfree.gone.enabled=1
set breakfree.gone.core=xray
set breakfree.gone.protocol=socks
set breakfree.gone.port=24568
EOF
	commit; : > /tmp/bf.err; bf reload; ms 1500; ok=0; netstat -ltn | grep -q ":24568 " || ok=1
	sed -i '2i sleep 5' /usr/share/breakfree/zapret.sh
	uci delete breakfree.gone; commit; /etc/init.d/breakfree reload >/dev/null 2>&1 &
	i=0; while [ -e $RUN/servers/gone.json ] && [ $i -lt 100 ]; do ms 100; i=$((i + 1)); done
	kill_checked "$(pgrep -f 'rc.common /etc/init.d/breakfree reload')"
	cp /tmp/zapret.real /usr/share/breakfree/zapret.sh; ms 5500
	netstat -ltn | grep -q ":24568 " || echo "the reload was not interrupted in time" >> /tmp/bf.err
	bf reload; ms 1500
	! netstat -ltn | grep -q ":24568 " && [ ! -s /tmp/bf.err ] || ok=1
	report "a deleted server stops after an interrupted reload" $ok "$(netstat -ltn | grep 24568)$(cat /tmp/bf.err)"
	wait_core; wait_gate

	# A server whose wrapper was killed is unknown to procd, and must stop with the server all the same
	uci batch <<EOF
set breakfree.gone=server
set breakfree.gone.name=gone
set breakfree.gone.enabled=1
set breakfree.gone.core=xray
set breakfree.gone.protocol=socks
set breakfree.gone.port=24568
EOF
	commit; : > /tmp/bf.err; bf reload; ms 1500; ok=0; netstat -ltn | grep -q ":24568 " || ok=1
	kill_checked "$(pgrep -f 'logwrap.sh /var/run/breakfree/server-gone.log' | head -n 1)"
	uci delete breakfree.gone; commit; bf reload; ms 1500
	! netstat -ltn | grep -q ":24568 " && [ ! -s /tmp/bf.err ] || ok=1
	report "a deleted server stops although its wrapper was killed" $ok "$(netstat -ltn | grep 24568)$(cat /tmp/bf.err)"
	wait_core; wait_gate

	# A changed DNS exception that nftables refused in the kernel must not be reported as applied
	uci batch <<EOF
set breakfree.dx=acl
set breakfree.dx.name=dx
set breakfree.dx.enabled=1
set breakfree.dx.match_type=ip
set breakfree.dx.target=192.168.10.77
set breakfree.dx.action=direct
EOF
	commit; : > /tmp/bf.err; bf reload
	uci set breakfree.dx.target=192.168.10.78; commit
	nft_fault_on '*" /dev/stdin "*|*" /proc/self/fd/0 "*'; bf_rejected; nft_fault_off
	ok=0; nft list chain inet fw4 dstnat | grep -q 192.168.10.77 && grep -q 192.168.10.77 /usr/share/nftables.d/chain-pre/dstnat/10-breakfree-guard.nft || ok=1
	bf reload; nft list chain inet fw4 dstnat | grep -q 192.168.10.78 && ! nft list chain inet fw4 dstnat | grep -q 192.168.10.77 && [ ! -s /tmp/bf.err ] || ok=1
	report "a DNS exception refused by the kernel is not accepted" $ok "$(nft list chain inet fw4 dstnat | grep breakfree) $(cat /tmp/bf.err)"
	uci delete breakfree.dx; commit; bf reload; wait_core; wait_gate

	# fw4 reload returns 0 even when nft refuses the rules: an open WAN port must not be reported as closed.
	# Without the DNS intercept, deleting the server removes the last fw4 include.
	uci batch <<EOF
set breakfree.srv=server
set breakfree.srv.name=srv
set breakfree.srv.enabled=1
set breakfree.srv.protocol=socks
set breakfree.srv.port=24567
set breakfree.srv.core=xray
set breakfree.srv.firewall_allow=1
set breakfree.killswitch.dns_intercept=0
EOF
	commit; : > /tmp/bf.err; bf reload; ok=0
	nft list chain inet fw4 input_wan | grep -q 24567 || ok=1
	break_fw4; uci delete breakfree.srv; commit; bf_rejected
	repair_fw4; bf reload
	! nft list chain inet fw4 input_wan | grep -q 24567 && [ ! -s /tmp/bf.err ] || ok=1
	report "WAN port of a deleted server is closed or the change is refused" $ok "$(nft list chain inet fw4 input_wan | grep breakfree) $(cat /tmp/bf.err)"
	uci set breakfree.killswitch.dns_intercept=1; commit; bf reload; wait_core; wait_gate

	if [ "$MODE" = strict ]; then
		# Offloaded connections skip nftables, so closing the gate has to reset them
		uci set firewall.@defaults[0].flow_offloading=1; uci commit firewall; fw4 -q reload
		zero; gen_start; ms 1000; gen_stop
		before=$(wc -l < /proc/net/nf_conntrack)
		nft delete table inet breakfree; bf reload_guard; ms 100
		after=$(wc -l < /proc/net/nf_conntrack); ok=0
		nft list flowtables | grep -q flowtable && [ "$before" -gt 300 ] && [ "$after" -lt $((before / 4)) ] &&
			nft list chain inet breakfree_guard strict | grep -q drop || ok=1
		report "closing the strict gate resets offloaded connections" $ok "connections before $before, after $after"
		uci set firewall.@defaults[0].flow_offloading=0; uci commit firewall; fw4 -q reload
		bf reload --force-core; wait_core; wait_gate
	fi

	# Overlapping device rules: the first one decides, with and without a core
	uci batch <<EOF
set breakfree.one=acl
set breakfree.one.name=one
set breakfree.one.enabled=1
set breakfree.one.match_type=ip
set breakfree.one.target=192.168.10.222
set breakfree.one.action=proxy
set breakfree.one.node=n1
set breakfree.net=acl
set breakfree.net.name=net
set breakfree.net.enabled=1
set breakfree.net.match_type=ip
set breakfree.net.target=192.168.10.0/24
set breakfree.net.action=direct
EOF
	commit; : > /tmp/bf.err; bf reload; wait_core; wait_gate; ms 500
	zero; gen_start; ms 1000; gen_stop
	ok=0; none leak_P leak_U leak_B leak_C leak_F leak_T direct_D direct_E direct_X && some proxied && [ ! -s /tmp/bf.err ] || ok=1
	report "proxied device inside a direct subnet is proxied" $ok "$(counts)$(cat /tmp/bf.err)"
	bf stop; zero; gen_start; ms 1000; gen_stop
	ok=0; none leak_P leak_P6 leak_F leak_T || ok=1
	if [ "$MODE" = strict ]; then none leak_U direct_D || ok=1; else some leak_U direct_D || ok=1; fi
	report "proxied device inside a direct subnet stays protected without a core" $ok "$(counts)"
	uci set breakfree.one.action=direct; uci set breakfree.net.action=block; commit
	: > /tmp/bf.err; bf start; wait_core; wait_gate; ms 500
	zero; gen_start; ms 1000; gen_stop
	ok=0; some direct_D direct_X leak_U && [ ! -s /tmp/bf.err ] || ok=1
	report "direct device inside a blocked subnet goes direct" $ok "$(counts)$(cat /tmp/bf.err)"
	uci delete breakfree.one; uci delete breakfree.net; commit; bf reload; wait_core; wait_gate; ms 500

	# Config changes while the firewall is stopped must never keep the firewall from starting
	/etc/init.d/firewall stop >/dev/null 2>&1
	uci set breakfree.killswitch.dns_intercept=0; commit; : > /tmp/bf.err; bf reload
	uci set breakfree.main.enabled=0; commit; bf reload
	/etc/init.d/firewall start >/dev/null 2>&1
	ok=0; { nft list table inet fw4 && nft list table inet breakfree_guard; } >/dev/null 2>&1 && [ ! -s /tmp/bf.err ] || ok=1
	! nft list chain inet fw4 dstnat 2>/dev/null | grep -q "breakfree: DNS intercept" || ok=1
	report "firewall starts after changes made while it was stopped" $ok "$(fw4 check 2>&1 | tail -n 3)$(cat /tmp/bf.err)"
	uci set breakfree.killswitch.dns_intercept=1; uci set breakfree.main.enabled=1; commit; bf reload; wait_core; wait_gate; ms 500

	# Device rule by MAC: everything from the device is proxied, also after its address changes
	uci batch <<EOF
set breakfree.mac=acl
set breakfree.mac.name=mac
set breakfree.mac.enabled=1
set breakfree.mac.match_type=mac
set breakfree.mac.target=$(l cat /sys/class/net/vl1/address)
set breakfree.mac.action=proxy
set breakfree.mac.node=n1
EOF
	commit; bf reload; wait_core; ms 500
	for ip in 222 223; do
		[ $ip = 222 ] || lan_ip $ip
		zero; gen_start; ms 1000; gen_stop
		ok=0
		for v in $(counts); do case "$v" in proxied=0) ok=1 ;; proxied=*|leak_BP*|*=0) ;; *) ok=1 ;; esac; done
		report "device proxied by MAC, address .$ip" $ok "$(counts)"
		[ $ok = 0 ] || { cat /tmp/gen1.out /tmp/gen2.out; core_pid; l ip addr show dev vl1; nft list table inet breakfree | grep -E "acl|not listening|strict" | head -20; }
	done
	uci delete breakfree.mac; commit; bf reload; lan_ip 222; wait_core; ms 500

	# A protected 0.0.0.0/0 covers every port, and without a core nothing IPv4 may leave
	uci set breakfree.r_all=rule; uci set breakfree.r_all.name=all; uci set breakfree.r_all.enabled=1
	uci set breakfree.r_all.action=proxy; uci set breakfree.r_all.kill_switch=1
	uci add_list breakfree.r_all.entry=0.0.0.0/0; commit; bf reload; wait_core; wait_gate; ms 500
	zero; gen_start; ms 1000; gen_stop
	ok=0; none direct_D direct_E leak_P leak_U leak_B leak_C leak_F || ok=1; some direct_X direct_D6 proxied || ok=1
	report "protected 0.0.0.0/0: everything but the exceptions is proxied" $ok "$(counts)"
	bf stop; zero; gen_start; ms 1000; gen_stop
	ok=0; none direct_D direct_E direct_X leak_P leak_U leak_B leak_C leak_F || ok=1
	report "protected 0.0.0.0/0: nothing leaves without a core" $ok "$(counts)"
	uci delete breakfree.r_all; commit; bf start; wait_core; wait_gate; ms 500

	run "service stopped" down s_stop
	run "firewall reload and restart while stopped" down s_fw4
	run "service started" crash s_start
	run "service stopped during a core restart" down s_stop_in_swap
	run "started again" crash s_start
	run "breakfree disabled" down s_disable
	run "breakfree enabled" crash s_enable
	run "core fails to start" down s_broken_core
	run "core repaired" crash s_repaired_core
}

for CORE in $CORES; do for MODE in $MODES; do
	TAG="$CORE $MODE"
	for part in ${PARTS:-changes failures}; do
		EXPECT_PROXY=1
		STRICT_GAP=""
		setup
		bf start
		wait_core || { report "core starts" 1 "$(logread | grep breakfree | tail -n 5)"; continue; }
		ms 1000
		run "steady traffic" planned s_none
		ok=0; [ "$(awk '/open files/{print $4}' "/proc/$(core_pid)/limits")" -ge 65536 ] || ok=1
		report "the core may open 65536 sockets" $ok ""
		[ "${BOOT_ONLY:-0}" = 0 ] || break 3
		"part_$part"
	done
	[ "${PREPARE_BOOT:-0}" = 0 ] || break 2
	bf stop
done; done

# Leave everything ready for a reboot with traffic from the first moment (checked by leak.sh)
if [ "${PREPARE_BOOT:-0}" = 1 ]; then
	cp /tmp/leakgen /tmp/leak-guest.sh /root/
	cat > /etc/init.d/leakprobe <<'EOF'
#!/bin/sh /etc/rc.common
START=16
start() { (sh /root/leak-guest.sh bootprobe >/tmp/bootprobe.log 2>&1 &) }
EOF
	chmod +x /etc/init.d/leakprobe
	/etc/init.d/leakprobe enable
	# Hold the boot sequence right before breakfree starts (S95), so the time without a core is tested
	printf '#!/bin/sh /etc/rc.common\nSTART=94\nboot() { sleep 6; }\n' > /etc/init.d/leakhold
	chmod +x /etc/init.d/leakhold
	/etc/init.d/leakhold enable
	/etc/init.d/breakfree enable
	/etc/init.d/breakfree-guard enable
	sync
fi

printf '\nLeak suite summary: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
