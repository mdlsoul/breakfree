#!/bin/sh
# Guest part of awg.sh. Uses the topology and the counters of leak-guest.sh. Nodes: n1 is an AmneziaWG
# tunnel to a server in bf_wan, n2 a plain SOCKS node.
#
# shellcheck shell=sh disable=SC3043,SC1091,SC2154,SC2015,SC2034
set -- helpers
. /tmp/leak-guest.sh
TAG="$(. /etc/openwrt_release; echo "$DISTRIB_RELEASE") $CORE $MODE"
AWG=/usr/bin/breakfree-awg
LIB=/usr/share/breakfree
export NODE_BIN=/tmp/node-xray

check() { # name, command: passes if the command succeeds
	local name="$1"
	shift
	if "$@"; then report "$name" 0; else report "$name" 1 "${DETAIL:-}"; fi
	DETAIL=
}
retry() { # seconds, command
	local end
	end=$(($(date +%s) + $1)); shift
	until "$@"; do [ "$(date +%s)" -lt "$end" ] || return 1; ms 200; done
}
field() { jsonfilter -s "$1" -e "@.$2" 2>/dev/null; }
tunnel_pid() {
	local p
	for p in $(pidof breakfree-awg); do
		grep -q "awg/${1:-n1}\.json" "/proc/$p/cmdline" 2>/dev/null && echo "$p"
	done
}
state() { jsonfilter -i "$RUN/awg/${1:-n1}.status" -e '@.state' 2>/dev/null; }
connected() { [ "$(state "$1")" = connected ]; }
wait_tunnel() {
	retry "${2:-20}" connected "${1:-n1}" || echo "tunnel ${1:-n1}: $(cat "$RUN/awg/${1:-n1}.status" 2>&1), programs: $(pidof breakfree-awg)," \
		"server: $(ls -d "/proc/$(cat /tmp/peer.pid)" 2>&1) $(ip netns exec bf_wan netstat -lnup | grep testpeer) $(tail -c 300 /tmp/peer.log)" >> /tmp/bf.err
}
key() { "$AWG" genkey > "/tmp/key.$1"; }
priv() { jsonfilter -i "/tmp/key.$1" -e '@.private_key'; }
pub() { jsonfilter -i "/tmp/key.$1" -e '@.public_key'; }

peer_up() {
	ip netns exec bf_wan /tmp/testpeer "/tmp/$1.json" >"/tmp/$1.log" 2>&1 &
	echo $! > "/tmp/$1.pid"
}
peer_down() { kill_checked "$(cat "/tmp/$1.pid")"; }
probe() { ucode -e "global.BREAKFREE_PROBE_LIB = true; printf('%J', loadfile('$LIB/probe.uc')().$1)"; }

if command -v apk >/dev/null 2>&1; then
	apk add --allow-untrusted /tmp/breakfree.apk >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
else
	opkg install --force-reinstall /tmp/breakfree.ipk >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
fi
bf stop
cp /etc/config/breakfree /tmp/breakfree.default
cp /usr/bin/xray "$NODE_BIN"
topology
z=$(uci show firewall | sed -n "s/^firewall\.\(.*\)\.name='wan'$/\1/p" | head -n 1)
uci add_list "firewall.$z.device=vw0"
uci commit firewall
/etc/init.d/firewall restart >/dev/null 2>&1
services
uci -q delete dhcp.@dnsmasq[0].server
uci set dhcp.@dnsmasq[0].noresolv=1
uci add_list dhcp.@dnsmasq[0].server=10.77.0.2
uci add_list dhcp.@dnsmasq[0].address=/engage.cloudflareclient.com/10.77.0.2
uci add_list dhcp.@dnsmasq[0].address=/awg.test/10.77.0.2
uci set dhcp.@dnsmasq[0].rebind_protection=0
uci commit dhcp
/etc/init.d/dnsmasq restart >/dev/null 2>&1

# --- without the program ---
setup
cp /tmp/breakfree-awg /tmp/tool; chmod +x /tmp/tool /tmp/testpeer /tmp/leakgen
/tmp/tool genkey > /tmp/key.srv; /tmp/tool genkey > /tmp/key.cli
OBF='Jc = 4
Jmin = 20
Jmax = 60
S1 = 15
S2 = 25
S3 = 12
S4 = 14
H1 = 100-200
H2 = 300-400
H3 = 500
H4 = 600-700
I1 = <b 0xce00><r 20>'
UAPI=$(echo "$OBF" | sed 's/ = /=/' | tr 'A-Z' 'a-z' | grep -v '^i1' | sed 's/$/\\n/' | tr -d '\n')
cat > /tmp/peer.json <<END
{ "private_key": "$(priv srv)", "port": 51820, "uapi": "$UAPI", "clients": [ { "key": "$(pub cli)", "ip": "10.9.0.2" } ] }
END
cat > /tmp/client.conf <<END
[Interface]
PrivateKey = $(priv cli)
Address = 10.9.0.2/32
DNS = 10.77.0.2
MTU = 1280
$OBF

[Peer]
PublicKey = $(pub srv)
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = awg.test:51820
PersistentKeepalive = 25
END
use_awg() { # the node n1 from the imported config
	local k
	uci delete breakfree.n1; uci set breakfree.n1=node; uci set breakfree.n1.name=n1; uci set breakfree.n1.enabled=1
	for k in protocol address port wg_private_key wg_public_key wg_address wg_mtu wg_dns wg_keepalive awg_params; do
		uci set "breakfree.n1.$k=$(field "$IMPORTED" "node.$k")"
	done
	commit
}
bf start; wait_core
import_conf() { ucode -e "let fs = require('fs'); printf('%J', loadfile('$LIB/status.uc')().awg.import_text(fs.readfile('$1')))"; }
check "import says that the program is missing" test "$(field "$(import_conf /tmp/client.conf)" missing)" = true
uci set breakfree.n1.protocol=amneziawg; uci set breakfree.n1.address=awg.test; commit
: > /tmp/bf.err; bf_rejected
check "a config with a tunnel is refused without the program, the old one stays" test ! -s /tmp/bf.err
check "status names the missing program" grep -q missing_awg $RUN/status.json

# --- with it ---
cp /tmp/tool "$AWG"
IMPORTED=$(import_conf /tmp/client.conf)
check "a config file is imported" test "$(field "$IMPORTED" node.address)" = awg.test
sed 's/^MTU.*/PostUp = reboot/' /tmp/client.conf > /tmp/bad.conf
BAD=$(import_conf /tmp/bad.conf)
check "a config with commands is refused" test "$(field "$BAD" ok)" = false
peer_up peer
use_awg
uci set breakfree.n1.wg_mtu=99999; commit; : > /tmp/bf.err; bf_rejected
check "a broken tunnel setting is refused" test ! -s /tmp/bf.err
uci set breakfree.n1.wg_mtu=1280; uci set breakfree.n1.awg_params="$(printf 'Jc = 0\nJmin = 55\nJmax = 12')"; commit; : > /tmp/bf.err; bf_rejected
check "parameters that the device would refuse are refused before" test ! -s /tmp/bf.err
use_awg

works() { zero; gen_start; ms 700; gen_stop; some proxied; }

EXPECT_PROXY=1
s_apply() { bf reload; wait_core; wait_tunnel; }
case_ "rules move from SOCKS to an AmneziaWG node" planned s_apply
PID=$(tunnel_pid)
check "one tunnel runs" test "$(echo "$PID" | wc -w)" = 1
check "live status shows it" test "$(field "$(ucode -e "printf('%J', loadfile('$LIB/status.uc')().live())")" proxy.awg.n1.state)" = connected
check "no network interface was made" sh -c '! ip -o link | grep -qE "awg|wg[0-9]|tun[0-9]"'
check "its SOCKS server listens on the loopback address only" sh -c "netstat -ltnp | grep breakfree-awg | grep -vq '127.0.0.1:' && exit 1 || netstat -ltnp | grep -q breakfree-awg"
check "its SOCKS server wants the password" sh -c "! curl -s --max-time 4 --socks5 127.0.0.1:18200 http://10.77.0.2:8080/ok"
check "secrets are only readable by root" sh -c "! ls -l $RUN/awg | grep -E 'json|running' | grep -v '^-rw-------'"
archive=$(jsonfilter -s "$(ucode $LIB/diag.uc bundle 2>/dev/null)" -e '@.path')
mkdir -p /tmp/unpacked; tar -xzf "$archive" -C /tmp/unpacked
check "the diagnostic bundle has the config" grep -rq amneziawg /tmp/unpacked
bundle=$(find /tmp/unpacked -type f -exec cat {} +; cat $RUN/status.json; logread)
for s in "$(priv cli)" "$(pub srv)" "$(jsonfilter -i $RUN/awg/n1.json -e '@.pass')"; do
	case "$bundle" in *"$s"*) echo "a secret is in the bundle or the log" >> /tmp/secrets.err ;; esac
done
check "no secrets in the diagnostic bundle and the log" test ! -e /tmp/secrets.err

case_ "reload" planned s_reload_same
case_ "rule changed" planned s_rule
s_force() { bf restart; }
case_ "restart of the core" planned s_force
check "none of this restarted the tunnel" test "$(tunnel_pid)" = "$PID"
s_mask() { uci set breakfree.n1.awg_params="$(echo "$OBF" | sed 's/Jc = 4/Jc = 6/')"; commit; bf reload; ms 500; wait_tunnel; export LEAKGEN_PORT_SHIFT=3000; }
CORE_BEFORE=$(core_pid)
case_ "masking changed" planned s_mask
check "the tunnel restarted, the core did not" test "$(tunnel_pid)" != "$PID" -a "$(core_pid)" = "$CORE_BEFORE"

# --- failures: nothing may go out directly ---
# Xray keeps a UDP session with the program that is gone for as long as the client uses the same source port.
# Nothing leaks, and new flows work, so only those are checked afterwards.
new_flows() { export LEAKGEN_PORT_SHIFT=1500; }
s_kill_tunnel() { kill_checked "$(tunnel_pid)"; rm -f $RUN/awg/n1.status; ms 1500; wait_tunnel; new_flows; }
case_ "tunnel killed" planned s_kill_tunnel
s_peer_restart() { peer_down peer; ms 2000; peer_up peer; ms 500; }
EXPECT_PROXY=0 # the client notices the restart only after a while
case_ "server restarted" planned s_peer_restart
EXPECT_PROXY=1
check "the tunnel works again after the restart of the server" retry 40 works
s_program_gone() { mv "$AWG" /tmp/gone; kill_checked "$(tunnel_pid)"; rm -f $RUN/awg/n1.status; ms 2000; mv /tmp/gone "$AWG"; bf restart; wait_core; wait_tunnel n1 30; }
case_ "program removed while it runs" planned s_program_gone
s_wan() { ip link set vw0 down; ms 1000; ip link set vw0 up; ip -6 addr add 2001:db8:77::1/64 dev vw0 nodad 2>/dev/null
	for n in 192.0.2.0/24 203.0.113.0/24 198.51.100.0/24 198.18.0.0/15; do ip route replace "$n" via 10.77.0.2; done
	for n in 2001:db8:a::/48 2001:db8:b::/48 2001:db8:d::/48; do ip -6 route replace "$n" via 2001:db8:77::2; done; ms 2000; }
case_ "WAN lost for a second" planned s_wan
case_ "core killed" crash s_kill
s_other_node() { uci set breakfree.selective.default_node=n2; commit; bf reload; }
case_ "rules move to the SOCKS node" planned s_other_node
check "the unused tunnel is stopped and its files are gone" sh -c "! pidof breakfree-awg && ! ls $RUN/awg/n1.json 2>/dev/null"

# --- tests of nodes ---
URL=http://10.77.0.2:8080/ok
r=$(probe "test_node('n1', 'urltest', loadfile('$LIB/status.uc')(), { test_url: '$URL' })")
DETAIL=$r; check "latency test of a node that is not in use" test "$(field "$r" ok)" = true
check "its temporary tunnel is gone" retry 3 sh -c "! pidof breakfree-awg && ! ls $RUN/awg | grep test-"
r=$(probe "batch_test_nodes([ 'n1', 'n2' ], 'urltest', loadfile('$LIB/status.uc')(), { test_url: '$URL' })")
DETAIL=$r; check "test of several nodes" test "$(field "$r" results.n1.ok)$(field "$r" results.n2.ok)" = truetrue
peer_down peer
r=$(probe "test_node('n1', 'urltest', loadfile('$LIB/status.uc')(), { test_url: '$URL' })")
DETAIL=$r; check "a silent server gives an error" test "$(field "$r" ok)" = false
peer_up peer
uci set breakfree.selective.default_node=bal:bal; commit; bf reload; wait_core; wait_tunnel n1 60
PID=$(tunnel_pid)
r=$(probe "test_node('n1', 'urltest', loadfile('$LIB/status.uc')(), { test_url: '$URL' })")
DETAIL=$r; check "test of a node in use" test "$(field "$r" ok)" = true
check "it used the running tunnel" test "$(tunnel_pid)" = "$PID"
s_balancer() { peer_down peer; kill_checked "$(tunnel_pid)"; ms 3000; }
EXPECT_PROXY=0
case_ "balancer: the tunnel dies" planned s_balancer
EXPECT_PROXY=1
DETAIL="$(counts)"; check "the balancer goes on with the other node" retry 90 works
peer_up peer
uci set breakfree.n2.detour=n1; uci set breakfree.selective.default_node=n2; commit
s_chain() { bf reload; wait_core; wait_tunnel n1 60; }
case_ "a SOCKS node through the tunnel" planned s_chain
check "the server of the second node is reached through the tunnel" sh -c "w() { ip netns exec bf_wan \"\$@\"; }; w netstat -tn | grep ':1081' | grep -v '10.77.0.1:' | grep -q ESTABLISHED"
s_parent_off() { uci set breakfree.n1.enabled=0; commit; bf reload; }
EXPECT_PROXY=0
case_ "the tunnel of the chain is switched off" planned s_parent_off
check "the second server is not reached directly" sh -c "! ip netns exec bf_wan netstat -tn | grep ':1081' | grep '10.77.0.1:' | grep -q ESTABLISHED"
check "status says why the node is blocked" grep -q detour_missing $RUN/status.json
EXPECT_PROXY=1
uci set breakfree.n1.enabled=1; uci delete breakfree.n2.detour; commit; bf reload; wait_core

# --- a config that was interrupted between its files and its processes, then the old one again ---
uci set breakfree.selective.default_node=n1; commit; bf reload; wait_core; wait_tunnel n1 60
uci set breakfree.n1.port=51821; commit
ucode $LIB/generate.uc >/dev/null 2>&1 # publishes the files, but procd does not hear of it
kill_checked "$(tunnel_pid)"; ms 2500
uci set breakfree.n1.port=51820; commit; bf reload; ms 3000
check "after going back to the old config the tunnel runs with it" sh -c "[ -n '$(tunnel_pid)' ] && cmp -s $RUN/awg/n1.json $RUN/awg/n1.running && grep -q 51820 $RUN/awg/n1.running"

# --- ports and keys ---
P=$(jsonfilter -i $RUN/awg/n1.json -e '@.listen' | sed 's/.*://')
uci set breakfree.main.tproxy_port="$P"; commit; bf reload; wait_core
check "the core gets a port that a tunnel had" sh -c "netstat -ltnp | grep ':$P ' | grep -q $CORE && ! grep -q ':$P\"' $RUN/awg/n1.json"
uci delete breakfree.main.tproxy_port; commit; bf reload; wait_core; wait_tunnel n1 60
uci set breakfree.n3=node; for k in name enabled protocol address wg_private_key wg_public_key wg_address awg_params; do uci set "breakfree.n3.$k=$(uci get breakfree.n1.$k)"; done
uci set breakfree.n3.port=51821; commit
r=$(probe "test_node('n3', 'urltest', loadfile('$LIB/status.uc')(), { test_url: '$URL' })")
DETAIL=$r; check "a copy of a connected node is not reported as working" test "$(field "$r" ok)" = false
uci delete breakfree.n3; uci set breakfree.selective.default_node=n2; commit; bf reload; wait_core

# --- WARP ---
/tmp/tool genkey > /tmp/key.warp
cat > /tmp/warp.json <<END
{ "private_key": "$(priv warp)", "public_key": "$(pub warp)", "port": 500, "clients": [], "api": "10.77.0.2:8090" }
END
w ip addr add 1.1.1.1/32 dev lo; w uhttpd -f -h /tmp/www -p 1.1.1.1:80 >/dev/null 2>&1 &
peer_up warp; ms 500
export BREAKFREE_WARP_API=http://10.77.0.2:8090/v0
warp_job() {
	local accept="$1" mask="${2:-auto}" extra="${3:-}"
	printf '{"id":"j_1_t","kind":"warp_add","started":%s,"params":{"accept_terms":%s,"mask":"%s"%s}}\n' "$(date +%s)" "$accept" "$mask" "$extra" > "$RUN/job-j_1_t.req.json"
	rm -f $RUN/job-j_1_t.json
	ucode $LIB/probe.uc run-job j_1_t
	cat $RUN/job-j_1_t.json
}
r=$(warp_job false)
DETAIL=$r; check "no registration without consent" sh -c "[ ! -s /tmp/warp.log ]"
r=$(warp_job true)
DETAIL=$r; check "WARP: registered and connected on the port that works" test "$(field "$r" result.connected)$(field "$r" result.port)" = true500
check "WARP: the private key was not sent" sh -c "! grep -q '$(field "$r" result.node.wg_private_key)' /tmp/warp.log"
check "WARP: one registration" test "$(grep -c ^POST /tmp/warp.log)" = 1
r=$(warp_job true custom ', "params": "  \n# comment\n"')
DETAIL=$r; check "WARP custom: empty params rejected before registration" test "$(field "$r" status)$(field "$r" result.code)$(grep -c ^POST /tmp/warp.log)" = failedmissing_params1
r=$(warp_job true custom ', "params": "Jc = 4\nJmin = 80\nJmax = 40"')
DETAIL=$r; check "WARP custom: invalid params rejected before registration" test "$(field "$r" status)$(field "$r" result.code)$(grep -c ^POST /tmp/warp.log)" = failedinvalid_params1
r=$(warp_job true custom ', "params": "Jc = 4\nJmin = 40\nJmax = 70\nI1 = <b 0xce00><r 16>"')
DETAIL=$r; check "WARP custom: registered and connected with custom params" test "$(field "$r" result.connected)$(field "$r" result.port)$(field "$r" result.node.awg_mask)" = true500custom
DETAIL=$r; check "WARP custom: custom params preserved on node" sh -c 'printf "%s" "$1" | grep -qF "I1 = <b 0xce00><r 16>"' _ "$(field "$r" result.node.awg_params)"
check "WARP custom: two registrations total" test "$(grep -c ^POST /tmp/warp.log)" = 2
check "nothing is left behind" sh -c "! ls $RUN/awg /tmp/.breakfree-* 2>/dev/null | grep -E 'test-|breakfree-'"
kill "$(cat /tmp/warp.pid)"; ms 300
r=$(warp_job true)
DETAIL=$r; check "WARP: Cloudflare not reachable" test "$(field "$r" result.code)$(field "$r" status)" = warp_unreachablefailed

uci delete breakfree.n1; uci del_list breakfree.bal.member=n1; commit; bf reload
check "a deleted node leaves nothing" sh -c "! ls /etc/breakfree/awg/n1.json $RUN/awg/n1.* 2>/dev/null"
[ "$FAIL" = 0 ] || { logread | tail -n 40; }
echo "AWG suite summary: $PASS passed, $FAIL failed"
