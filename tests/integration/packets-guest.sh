#!/bin/sh
# Guest part of packets.sh. Uses the topology of leak-guest.sh: bf_lan (client), the router, bf_wan (internet).
#
# shellcheck shell=sh disable=SC3043,SC1091,SC2154,SC2015,SC2034
set -- helpers
. /tmp/leak-guest.sh
export NODE_BIN=/tmp/node-xray
LISTS=/etc/breakfree/lists
bad() { ok=1; why="$why $*;"; }
begin() { ok=0; why=; }

[ ! -f /tmp/xray.new ] || { cp /tmp/xray.new /usr/bin/xray; chmod 755 /usr/bin/xray; }
mkdir -p /usr/share/nfqws2
cp -r /tmp/lua /tmp/fake /usr/share/nfqws2/
cp /tmp/nfqws2 /usr/bin/nfqws2
chmod 755 /usr/bin/nfqws2 /tmp/leakgen
if command -v apk >/dev/null 2>&1; then
	apk add --allow-untrusted /tmp/breakfree.apk >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
else
	opkg install --force-reinstall /tmp/breakfree.ipk >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
fi
bf stop
cp /etc/config/breakfree /tmp/breakfree.default
cp /usr/bin/xray "$NODE_BIN"
TAG="$(. /etc/openwrt_release; echo "$DISTRIB_RELEASE") xray $(xray version | sed -n '1s/^Xray \([^ ]*\).*/\1/p')"
topology
z=$(uci show firewall | sed -n "s/^firewall\.\(.*\)\.name='wan'$/\1/p" | head -n 1)
uci add_list "firewall.$z.device=vw0"
uci commit firewall
/etc/init.d/firewall restart >/dev/null 2>&1
services
for p in 443 5222; do
	w uhttpd -f -h /tmp/www -p "$D4:$p" -p "[$D6]:$p" >/dev/null 2>&1 &
done
ip netns exec bf_wan /tmp/leakgen echo 3479 $D4 $D6 >/dev/null 2>&1 &
ip netns exec bf_wan /tmp/leakgen echo 443 $D4 $D6 >/dev/null 2>&1 &
i=0; while [ $i -lt 40 ] && ! l ping -6 -c 1 -W 1 $D6 >/dev/null 2>&1; do ms 250; i=$((i + 1)); done

# "sent": nfqws2 gave the packet to the kernel. "left": it passed fw4 and every other chain on its way out.
count_on() {
	nft delete table inet probe 2>/dev/null
	w nft delete table inet probe 2>/dev/null
	{
		echo 'table inet probe {'
		for c in 'sent output -450' 'left postrouting 300'; do
			set -- $c
			echo "chain $1 { type filter hook $2 priority $3; policy accept;"
			for f in ipv4 ipv6; do for p in tcp udp; do
				echo "meta mark & 0x40000000 != 0 meta nfproto $f meta l4proto $p counter comment \"$1-$f-$p\""
			done; done
			echo "meta mark & 0x400000ff == 0x400000fe counter comment \"$1-direct\""
			echo '}'
		done
		echo '}'
	} | nft -f -
	w nft -f - <<EOF
table inet probe {
	chain in { type filter hook prerouting priority -450; policy accept;
		iifname "vw1" ip saddr 192.168.10.0/24 counter comment "private"
		iifname "vw1" ip frag-off & 0x3fff != 0 counter comment "frag4"
		iifname "vw1" exthdr frag exists counter comment "frag6"
	}
}
EOF
	logread | grep -c 'rawsend.*not permitted' > /tmp/eperm.before
}
n() { { nft list table inet probe; w nft list table inet probe; } | sed -n "s/.*packets \([0-9]*\) .*comment \"$1\".*/\1/p"; }
eperm() { echo $(($(logread | grep -c 'rawsend.*not permitted') - $(cat /tmp/eperm.before))); }
summary() { echo "tcp4 $(n sent-ipv4-tcp)/$(n left-ipv4-tcp) udp4 $(n sent-ipv4-udp)/$(n left-ipv4-udp) tcp6 $(n sent-ipv6-tcp)/$(n left-ipv6-tcp) udp6 $(n sent-ipv6-udp)/$(n left-ipv6-udp) direct $(n sent-direct)/$(n left-direct) frag $(n frag4)/$(n frag6) private $(n private) EPERM $(eperm)"; }
get() { l curl -sS -m 6 -o /dev/null -w '%{http_code}' "http://$1/ok" 2>&1; }
traffic() {
	T4=$(get "$D4:5222") T6=$(get "[$D6]:5222")          # forwarded by the kernel, masquerade
	X4_=$(get "$D4:443") X6_=$(get "[$D6]:443")          # through Xray direct, mark 0xfe
	A4=$(l /tmp/leakgen ask $D4 3479 5) A6=$(l /tmp/leakgen ask $D6 3479 5)
	ms 300
}

setup
uci set breakfree.zapret.enabled=1
uci set breakfree.zapret.strategy_preset=tls_quic_messengers
commit; bf start; wait_core; ms 1500
begin
pidof nfqws2 >/dev/null || bad "nfqws2 does not run: $(cat $RUN/zapret.err 2>/dev/null; logread | grep -i nfqws | tail -n 3)"
count_on; traffic
for k in ipv4-tcp ipv4-udp ipv6-tcp ipv6-udp direct; do
	[ "$(n sent-$k)" -gt 0 ] || bad "nfqws2 sent no $k"
	[ "$(n sent-$k)" = "$(n left-$k)" ] || bad "$k packets were dropped"
done
[ "$(eperm)" = 0 ] || bad EPERM
report "every packet of nfqws2 leaves the router: IPv4, IPv6, LAN clients and Xray direct" $ok "$why $(summary)"
begin
[ "$T4$T6$X4_$X6_" = 200200200200 ] || bad "tcp $T4 $T6 $X4_ $X6_"
# Later packets are not split, so only an answer to the first one shows that the fragments arrived
[ "$A4" = 1 ] && [ "$A6" = 1 ] || bad "udp $A4 $A6"
[ "$(n frag4)" -ge 2 ] && [ "$(n frag6)" -ge 2 ] || bad "no fragments on the wire"
[ "$(n private)" = 0 ] || bad "LAN addresses on the wire"
report "connections work, fragments stay fragments, no LAN address on the wire" $ok "$why $(summary)"

# The same traffic with the rules of 1.0.0 must fail, otherwise the checks above prove nothing
sed -e '/chain predefrag/,/^  }/d' -e 's/priority srcnat + 1/priority mangle + 5/' $RUN/zapret.nft > /tmp/old.nft
# A WAN event of the boot (wan6 comes up late) can load the right rules again meanwhile: then measure once more
for _ in 1 2 3 4 5; do
	nft -f /tmp/old.nft
	count_on; traffic
	nft list chain inet breakfree_zapret predefrag >/dev/null 2>&1 || break
	ms 1000
done
begin
[ "$(n left-ipv4-tcp)" -lt "$(n sent-ipv4-tcp)" ] && [ "$(eperm)" -gt 0 ] || bad "nothing dropped"
report "control: with the old rules fw4 drops packets of nfqws2" $ok "$why $(summary)"
nft -f $RUN/zapret.nft

# A managed list limits one profile
mkdir -p $LISTS
echo "ip:203.0.113.77" > $LISTS/l_inc.txt
uci batch <<EOF
set breakfree.l_inc=rule_list
set breakfree.l_inc.name=Included
set breakfree.l_inc.enabled=1
set breakfree.l_inc.format=ips
set breakfree.zapret.strategy_preset=custom
set breakfree.zapret.custom_args='--filter-tcp=5222 --ipset=list:l_inc --payload=all --lua-desync=multisplit:pos=3'
set breakfree.zapret.ports_tcp=443,5222
EOF
commit; bf reload; ms 1500
sent() { count_on; get "$D4:5222" >/dev/null; ms 200; n sent-ipv4-tcp; }
begin
grep -q -- "--ipset=$RUN/zapret-list-l_inc.txt" $RUN/zapret.args || bad "args: $(cat $RUN/zapret.args)"
[ "$(sent)" = 0 ] || bad "used for an address outside the list"
echo "ip:$D4" >> $LISTS/l_inc.txt; bf reload; ms 1500
[ "$(sent)" -gt 0 ] || bad "not used for an address added to the list"
: > $LISTS/l_inc.txt; bf reload; ms 1500
[ "$(sent)" = 0 ] || bad "an empty list matches every address"
grep -q zapret_list_empty $RUN/status.json || bad "no warning about the empty list"
report "--ipset=list:ID follows the managed list, an empty list matches nothing" $ok "$why"
uci set breakfree.zapret.custom_args='--filter-tcp=5222 --ipset=list:l_inc --lua-desync=multisplit:pos=3 --new --ipset=list:nolist --lua-desync=multisplit:pos=3'
before=$(cat $RUN/zapret-list-l_inc.txt); echo "ip:$D4" > $LISTS/l_inc.txt; commit; bf reload
begin
[ "$(cat $RUN/zapret-list-l_inc.txt)" = "$before" ] || bad "a refused strategy changed the list of the running one"
grep -q 'no IP list with the ID' $RUN/status.json || bad "no error"
[ "$(jsonfilter -i $RUN/status.json -e '@.core_rejected')" = false ] || bad "routing was refused too"
report "an unknown list ID is an error of zapret only" $ok "$why"
uci set breakfree.zapret.enabled=0; commit; bf reload; wait_core

# UDP bursts: while the core is stopped the kernel must keep the packets
port=$(printf '%04X' 12345)
drops() { cat /proc/net/udp /proc/net/udp6 | awk -v p=":$port" 'index($2, p) { s += $NF } END { print s + 0 }'; }
burst() { # packets
	local before pid
	pid=$(core_pid); before=$(drops)
	kill -STOP $pid; l /tmp/leakgen burst $D4 443 "$1" 1200 >/dev/null; ms 200
	echo $(($(drops) - before)); kill -CONT $pid; ms 500
}
begin
b=$(burst 400)
# Xray before 26.9.9 ignores the option for UDP and must not get it: it would change its TCP listener instead
if grep -q customSockopt $RUN/core.json; then
	[ "$b" = 0 ] || bad "$b of 400 packets lost"
	what="keeps a burst of 400 UDP packets"
else
	v=$(xray version | sed -n '1s/^Xray \([0-9]*\)\.\([0-9]*\)\.\([0-9]*\).*/\1 \2 \3/p')
	[ "$(printf '%02d%02d%02d' $v)" -lt 260909 ] || bad "no larger buffer although this Xray supports it"
	what="has the default buffer with this old Xray"
fi
b=$(burst 6000); [ "$b" -gt 0 ] || bad "control: the loss counter does not work"
a=$(l /tmp/leakgen ask $D4 443 10) || bad "UDP through the listener does not work"
[ "$(cat /proc/sys/net/core/rmem_default)" -le 212992 ] || bad "rmem_default was changed"
report "the core listener $what and still takes foreign addresses" $ok "$why"

# Numbers of the Status page: 8 MB through the core must be counted once, in the right direction
dd if=/dev/zero of=/tmp/www/big bs=1M count=8 2>/dev/null
live() { ubus call luci.breakfree status_live > /tmp/live.json 2>/dev/null || ucode -e "printf('%J', { live: loadfile('/usr/share/breakfree/status.uc')().live({ slim: true }) })" > /tmp/live.json; }
v() { jsonfilter -i /tmp/live.json -e "@.live.$1"; }
telemetry() { # core
	begin
	live; d0=$(v counters.tproxy_down_bytes) u0=$(v counters.tproxy_up_bytes) t0=$(v counters.tproxy_tcp_bytes) q0=$(v counters.tproxy_udp.bytes) r0=$(v counters.reply_udp.bytes)
	for a in "$D4" "[$D6]"; do
		[ "$(l curl -sS -m 30 -o /dev/null -w '%{size_download}' "http://$a:443/big" 2>&1)" = 8388608 ] || bad "download from $a"
	done
	l /tmp/leakgen ask $D4 443 10 >/dev/null || bad "no UDP answer"
	live; d=$(($(v counters.tproxy_down_bytes) - d0)) u=$(($(v counters.tproxy_up_bytes) - u0))
	t=$(($(v counters.tproxy_tcp_bytes) - t0)) q=$(($(v counters.tproxy_udp.bytes) - q0)) r=$(($(v counters.reply_udp.bytes) - r0))
	[ $d -ge 16777216 ] && [ $d -le 18500000 ] || bad "down $d"
	[ $u -gt 500 ] && [ $u -lt 3000000 ] || bad "up $u"
	[ $t -ge 16777216 ] || bad "tcp $t"
	# A request of 100 bytes and an answer of 1 byte, each with 28 bytes of headers
	[ $q -ge 128 ] && [ $q -lt 2500 ] || bad "udp requests $q"
	[ $r -ge 29 ] && [ $r -lt 2500 ] || bad "udp answers $r"
	[ "$(v counters.active_devices)" = 1 ] || bad "$(v counters.active_devices) devices instead of 1 with two addresses"
	ad_rc=0
	ucode -e '
		let st = loadfile("/usr/share/breakfree/load.uc")()("status");
		let r = st.active_devices();
		if (!r?.ok || length(r.devices) != 1 || r.devices[0].age_s == null || r.devices[0].age_s > 60) exit(1);
	' || ad_rc=1
	[ "$ad_rc" = 0 ] || bad "active_devices detail mismatch"
	[ "$(v memory.rss_kb)" -gt 10000 ] && [ "$(v memory.available_kb)" -gt 10000 ] && [ "$(v memory.total_kb)" -gt "$(v memory.available_kb)" ] || bad "memory $(v memory)"
	report "$1: traffic is counted in both directions, one device, memory" $ok "$why down=$d up=$u tcp=$t udp=$q/$r"
}
telemetry xray
begin
# A long download opens no new connection: it alone must keep the device in the list
(l curl -sS -m 30 --limit-rate 1M -o /dev/null "http://$D4:443/big") & ms 1500
nft flush set inet breakfree active_devices; ms 1500; live
[ "$(v counters.active_devices)" = 1 ] || bad "a running download does not count"
wait $!
report "a running download keeps the device active" $ok "$why"

# Traffic totals live as long as the core: the period (counters.table) and the numbers must agree on that
mark() { live; P=$(v counters.table) D=$(v counters.tproxy_down_bytes) U=$(v counters.tproxy_up_bytes) PID=$(core_pid); }
kept() { # what: same core, same period, nothing lost
	local p="$P" d="$D" u="$U" pid="$PID"
	mark
	[ -n "$P" ] && [ "$P" = "$p" ] && [ "$PID" = "$pid" ] && [ "$D" -ge "$d" ] && [ "$U" -ge "$u" ] || bad "$1: $p $d/$u -> $P $D/$U"
}
new_core() { # old PID: a reload returns before procd has replaced the core, and the old one still listens
	local i=0 p
	while [ $i -lt 100 ]; do
		p=$(core_pid)
		[ -n "$p" ] && [ "$p" != "$1" ] && { wait_core; return; }
		ms 200; i=$((i + 1))
	done
	bad "the core was not replaced"
	return 1
}
restarted() { # what: another period, the 8 MB of the last one are gone
	local p="$P"
	mark
	[ -n "$P" ] && [ "$P" != "$p" ] && [ "$D" -lt 1000000 ] || bad "$1: $p -> $P $D/$U"
}
big() { [ "$(l curl -sS -m 30 -o /dev/null -w '%{size_download}' "http://$D4:443/big" 2>&1)" = 8388608 ] || bad "download"; }
begin
big; mark; [ "$D" -ge 8388608 ] || bad "nothing counted: $D"; d0=$D
bf reload; kept "reload"; bf reload; kept "second reload"
old=$(sha256sum < $RUN/tproxy.nft)
uci set breakfree.main.bypass_tcp_ports=5678; commit; bf reload; kept "other rules, same core"
[ "$(sha256sum < $RUN/tproxy.nft)" != "$old" ] || bad "the rules did not change"
fw4 -q reload; kept "fw4 reload"
/etc/init.d/firewall restart >/dev/null 2>&1; kept "firewall restart"
big; mark; [ $((D - d0)) -ge 8388608 ] && [ $((D - d0)) -le 9250000 ] || bad "counted $((D - d0)) after the reloads"
report "traffic totals survive reloads of breakfree and the firewall, and count once afterwards" $ok "$why"
begin
/etc/init.d/firewall stop >/dev/null 2>&1; live
[ -z "$(v counters.tproxy_bytes)" ] || bad "totals without a table"
/etc/init.d/firewall start >/dev/null 2>&1; pid=$PID; restarted "firewall stop and start"
[ "$PID" = "$pid" ] || bad "the core was restarted"
big; mark; [ "$D" -ge 8388608 ] || bad "no counting after firewall start: $D"
core=$(sha256sum < $RUN/core.json); pid=$PID
bf reload --force-core; new_core "$pid"; restarted "forced restart"
[ "$PID" != "$pid" ] && [ "$(sha256sum < $RUN/core.json)" = "$core" ] || bad "not a restart with the same config"
big; mark; pid=$PID
uci add_list breakfree.r_plain.entry=domain:telemetry.test; commit; bf reload; new_core "$pid"; restarted "new core config"
[ "$PID" != "$pid" ] || bad "a new domain did not restart the core"
report "a new core and a full firewall stop start new totals" $ok "$why"
begin
# The guard drops nothing here: what the core never sees must not be in the totals, what it blocks itself must
total() { live; echo "$(v counters.tproxy_up_bytes) $(v counters.active_devices)"; }
nft flush set inet breakfree active_devices; a=$(total)
[ "$(get "$D4:5222")" = 200 ] || bad "bypassed port"
[ "$(total)" = "$a" ] || bad "bypassed traffic is counted: $a -> $(total)"
l /tmp/leakgen burst $B4 443 5 100 >/dev/null; ms 200; b=$(total)
[ "$b" = "$((${a% *} + 640)) 0" ] || bad "blocked UDP: $a -> $b"
report "bypassed traffic is not counted, blocked UDP is counted but does not make a device active" $ok "$why"
begin
# The totals of the last core must not pass for those of the new one
big; : > /tmp/bf.err; pid=$(core_pid); nft_fault_on '*"reset counters"*'; bf reload --force-core; new_core "$pid"; nft_fault_off; live
[ -z "$(v counters.tproxy_bytes)" ] && [ "$(v proxy.up)" = true ] && [ "$(get "$D4:443")" = 200 ] || bad "after a failed reset: $(v counters.tproxy_bytes) $(v proxy.up)"
logread | grep -q 'cannot reset the traffic counters' || bad "not in the log"
bf reload; big; mark; [ "$D" -ge 8388608 ] && [ "$D" -lt 9250000 ] && [ ! -s /tmp/bf.err ] || bad "not back: $D $(cat /tmp/bf.err)"
report "totals that cannot be reset are hidden until the rules are loaded again" $ok "$why"
begin
# The list of devices is only for show: when it is full, traffic must still reach the core
{ echo 'flush set inet breakfree active_devices'; i=0; while [ $i -lt 1024 ]; do printf 'add element inet breakfree active_devices { 02:00:00:00:%02x:%02x }\n' $((i / 256)) $((i % 256)); i=$((i + 1)); done; } | nft -f - || bad "cannot fill the set"
[ "$(get "$D4:443")$(get "[$D6]:443")" = 200200 ] || bad "TCP stopped"
l /tmp/leakgen ask $D4 443 10 >/dev/null || bad "UDP stopped"
report "a full device list does not stop traffic" $ok "$why"
if sing-box version 2>/dev/null | grep -Eq '^sing-box version 1\.(1[2-9]|[2-9][0-9])\.'; then
	uci set breakfree.main.core=sing-box; commit; bf reload; CORE=sing-box; new_core ""; ms 1000
	telemetry sing-box
fi

printf 'Packet suite summary: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
