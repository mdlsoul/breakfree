#!/bin/sh
# Disposable guest only. Sourced helpers define the same LAN, WAN and counters
# as leak.sh. Failure of a prerequisite must never turn a negative probe green.
# SC2015: failure of either prerequisite is fatal. leak-guest.sh supplies
# helpers and initializes PASS, FAIL and the topology constants.
# shellcheck shell=sh disable=SC3043,SC1091,SC2154,SC2153,SC2015
set -- helpers
. /tmp/leak-guest.sh
TAG="$(. /etc/openwrt_release; echo "$DISTRIB_RELEASE") $CORE"
LIB=/usr/share/breakfree
DATA=/etc/breakfree
CFG=/etc/config/breakfree
TOML=/etc/dnscrypt-proxy2/dnscrypt-proxy.toml
DNS=/etc/init.d/dnscrypt-proxy
LAN=192.168.10.1
URL=http://10.77.0.2:8080
export NODE_BIN=/tmp/node-xray

die() { echo "ERROR [$TAG] $*" >&2; exit 2; }
check() {
	local name="$1"
	shift
	"$@"
	report "$name" "$?" "${DETAIL:-see preceding output}"
	DETAIL=
}
retry() {
	local deadline
	deadline=$(($(date +%s)+10))
	until "$@"; do
		[ "$(date +%s)" -lt "$deadline" ] || return 1
		ms 200
	done
}
hash() { sha256sum "$1" | cut -d' ' -f1; }
apply() { commit && bf reload && wait_core && wait_gate; }
dns() { l /tmp/peer dns "$@" 2>/dev/null; }
answer() {
	local actual
	actual=$(dns "$1" "$2" "$3" "$4")
	DETAIL="$1 $2 $3 $4 got ${actual:-no answer}, expected $5"
	[ "$actual" = "$5" ]
}
http() { l curl -fsS --max-time 2 "http://$1/" 2>/dev/null; }
route() {
	local addr="$1" path="$2" reply
	reply=$(http "$addr")
	DETAIL="$addr expected $path, peer saw ${reply:-no connection}"
	case "$path" in
		proxy) [ "$reply" = "$addr" ] ;;
		direct) [ "$reply" = 10.77.0.1 ] ;;
		blocked) [ -z "$reply" ] ;;
	esac
}

network() {
	# No connections to the QEMU user-mode internet after provisioning.
	nft -f - <<EOF || die isolation
table inet isolated {
	chain output { type filter hook output priority -300; oifname "eth1" drop; }
	chain forward { type filter hook forward priority -300; oifname "eth1" drop; }
}
EOF
	# The local installer always refreshes package indices.
	rm -f /etc/apk/repositories.d/distfeeds.list /etc/opkg/distfeeds.conf
	topology
	local zone
	zone=$(uci show firewall | sed -n "s/^firewall\.\(.*\)\.name='wan'$/\1/p" | head -n 1)
	[ "${1:-}" = restore ] || uci add_list "firewall.$zone.device=vw0"
	uci commit firewall
	/etc/init.d/firewall restart >/dev/null 2>&1 || die firewall
	cp /usr/bin/xray "$NODE_BIN" || die node
	services
	ip netns exec bf_wan /tmp/peer wan >/tmp/doh.log 2>&1 </dev/null &
	cat /tmp/ca.pem >> /etc/ssl/certs/ca-certificates.crt
	# The hard-coded external resolver has a different answer and log.
	w dnsmasq --conf-file=/dev/null --no-resolv --no-hosts --user=root --bind-interfaces \
		--listen-address="$D4,$D6" --address="/#/$D4" --address="/#/$D6" \
		--pid-file=/tmp/external.pid --log-queries --log-facility=/tmp/external.log || die resolver
	echo 'nameserver 10.77.0.2' >/tmp/resolv.conf.d/stock
	if [ "${1:-}" != restore ]; then
		uci set dhcp.@dnsmasq[0].resolvfile=/tmp/resolv.conf.d/stock
		uci set dhcp.@dnsmasq[0].rebind_protection=0
		uci commit dhcp
	fi
	/etc/init.d/dnsmasq restart >/dev/null 2>&1
	retry answer udp "$LAN" ip4 stock.example.org "$U4" || die "$DETAIL"
	retry route "$P4" direct || die "$DETAIL"
}

external() {
	local phase="$1" net fam addr result label
	for net in udp tcp; do
		for fam in ip4 ip6; do
			if [ "$fam" = ip4 ]; then addr=$D4; else addr=$D6; fi
			label="$phase-$net-$fam"
			if [ "$phase" = control ]; then
				answer "$net" "$addr" "$fam" "$label.example.org" "$addr" &&
					grep -q "$label" /tmp/external.log || return 1
			else
				if [ "$phase" = down ]; then
					if [ "$fam" = ip4 ]; then result=0.0.0.0; else result=::; fi
				else
					if [ "$fam" = ip4 ]; then result=$U4; else result=$U6; fi
				fi
				if [ "$phase" = down ]; then label="$label.protected"; fi
				answer "$net" "$addr" "$fam" "$label.example.org" "$result" || return 1
				! grep -q "$label" /tmp/external.log || return 1
			fi
		done
	done
}

failed_setup() {
	# An actual failed probe, after TOML validation. The DoH origin is
	# temporarily unreachable. The existing stock resolver must still work.
	local dhcp toml rc installer attempted=0
	dhcp=$(hash /etc/config/dhcp)
	toml=$(hash "$TOML")
	w nft -f - <<EOF || return 1
table inet outage {
	chain input { type filter hook input priority 0; ip daddr 10.77.0.2 tcp dport 443 reject with tcp reset; }
}
EOF
	sh /tmp/install.sh --dir /tmp/initial --setup-dns >/tmp/setup.log 2>&1 &
	installer=$!
	if [ "$1" = reload ]; then
		# A WAN or UCI reload can arrive while the candidate resolver
		# listens but has not passed the pre-cutover probe.
		if retry listen 5353 && kill -0 "$installer"; then
			attempted=1
			bf reload
		fi
	else
		attempted=1
	fi
	wait "$installer"
	rc=$?
	w nft delete table inet outage || return 1
	local bad=""
	[ "$attempted" = 1 ] || bad="$bad reload-not-attempted"
	[ "$rc" -ne 0 ] || bad="$bad installer-succeeded"
	grep -q '"stage": "dnscrypt_probe"' /tmp/setup.log || bad="$bad other-stage"
	grep -q '"rolled_back": true' /tmp/setup.log || bad="$bad not-rolled-back"
	[ "$dhcp" = "$(hash /etc/config/dhcp)" ] || bad="$bad dhcp-changed"
	[ "$toml" = "$(hash "$TOML")" ] || bad="$bad toml-changed"
	! "$DNS" enabled || bad="$bad dnscrypt-enabled"
	! pidof dnscrypt-proxy >/dev/null || bad="$bad dnscrypt-running"
	[ "$(/tmp/peer dns udp 127.0.0.1 ip4 "$1-router.example.org")" = "$U4" ] || bad="$bad router-dns"
	answer udp "$LAN" ip4 "$1-restored.example.org" "$U4" || bad="$bad lan-dns:$DETAIL"
	grep -q "$1-restored.example.org" /tmp/wandns.log || bad="$bad upstream-not-asked"
	DETAIL="problems:$bad; $(tail -n 12 /tmp/setup.log | tr '\n' ' ')"
	[ -z "$bad" ]
}

dns_kill() {
	local old
	old=$(pidof dnscrypt-proxy) && kill -9 "$old" || return 1
	ms 100
	[ ! -d "/proc/$old" ] && ! pidof dnscrypt-proxy >/dev/null || return 1
	[ -z "$(dns udp "$D4" ip4 killed.protected.example.org)" ] &&
		! grep -q killed.protected /tmp/external.log &&
		retry answer udp "$LAN" ip4 recovery.example.org "$U4" &&
		[ "$(pidof dnscrypt-proxy)" != "$old" ] &&
		answer udp "$LAN" ip4 recovered.protected.example.org 0.0.0.0
}

dns_killed_run() { # a run killed between changing the name lists and telling dnscrypt-proxy about them
	local rc=0
	bf start && wait_core || return 1
	cp /usr/share/breakfree/base.uc /tmp/base.real
	sed -i 's|^\tfor (let s in steps) {$|&\n\t\tif (++global.killed == 2) { system("touch /tmp/was-killed"); exit(9); }|; s|^function run_steps|global.killed = 0;\n&|' /usr/share/breakfree/base.uc
	rm -f /tmp/was-killed
	uci add_list breakfree.r_prot.entry=domain:killedrun.example.org; commit
	/etc/init.d/breakfree reload >/dev/null 2>&1
	cp /tmp/base.real /usr/share/breakfree/base.uc
	[ -e /tmp/was-killed ] && bf reload && wait_core && bf stop &&
		answer udp "$LAN" ip4 killedrun.example.org 0.0.0.0 || rc=1
	return $rc
}

dns_cases() {
	export MODE=per_service
	setup
	uci delete breakfree.r_plain
	uci delete breakfree.r_exc
	uci delete breakfree.r_block
	uci set breakfree.r_prot.fakedns=1
	uci add_list breakfree.r_prot.entry=domain:protected.example.org
	uci set breakfree.main.remote_dns=10.77.0.2
	uci add_list breakfree.main.dnscrypt_custom_stamps="sdns://$(cat /tmp/stamp)"
	commit
	# Avoid an unrelated default geodata fetch in install.sh.
	mkdir -p /usr/share/v2ray
	cp /tmp/geoip-a.dat /usr/share/v2ray/geoip.dat
	cp /tmp/geosite.dat /usr/share/v2ray/geosite.dat
	uci set breakfree.main.enabled=0
	commit
	check dns.failed-setup failed_setup stopped
	uci set breakfree.main.enabled=1
	apply && retry answer udp "$LAN" ip4 before-reload.example.org "$U4" || die "DNS reload control $DETAIL"
	check dns.failed-setup-reload failed_setup reload
	# Recover independently so a regression doesn't skip the remaining cases.
	bf stop
	ucode "$LIB/dns.uc" setup --no-reload >/tmp/dns-setup.log || {
		head -n 6 /tmp/dns-setup.log; tail /tmp/doh.log; logread | grep dnscrypt | tail -12; die 'managed DNS control'
	}
	/etc/init.d/breakfree-guard start >/dev/null 2>&1
	bf restart && wait_core || die 'start main core'
	check dns.intercept-up external up
	local a aaaa
	a=$(dns udp "$LAN" ip4 active.protected.example.org)
	aaaa=$(dns tcp "$LAN" ip6 active6.protected.example.org)
	case "$a,$aaaa" in 198.18.*,2001:2:*) report dns.fake 0 ;; *) report dns.fake 1 "$a $aaaa" ;; esac
	bf stop || die stop
	check dns.null-A answer udp "$LAN" ip4 stopped.protected.example.org 0.0.0.0
	check dns.null-AAAA answer tcp "$LAN" ip6 stopped6.protected.example.org ::
	check dns.intercept-down external down
	check dns.allowed-A answer udp "$LAN" ip4 permitted.example.org "$U4"
	check dns.allowed-AAAA answer tcp "$LAN" ip6 permitted6.example.org "$U6"
	check dns.local-DoH grep -q '^permitted.example.org ' /tmp/doh.log
	check dns.killed dns_kill
	check dns.killed-run dns_killed_run
	check dns.no-plain sh -c 'grep -q stock.example.org /tmp/wandns.log &&
		! grep -F ".protected.example.org" /tmp/wandns.log /tmp/external.log /tmp/doh.log'
	bf start && wait_core && retry route "$P4" proxy || die "core recovery $DETAIL"
}

# Continuous TCP SYN and UDP probes to the unchanged protected address.
# A completed request establishes the path separately from the packet counts.
traffic_start() {
	zero || die counters
	rm -f /tmp/stop
	LEAKGEN_INTERVAL_MS=60 ip netns exec bf_lan /tmp/leakgen /tmp/stop 120 "new:$P4:443" >/tmp/rounds &
	TRAFFIC=$!
	ms 400
	kill -0 "$TRAFFIC" || die generator
}
traffic_stop() {
	local alive=0
	kill -0 "$TRAFFIC" || alive=1
	: >/tmp/stop
	wait "$TRAFFIC" || alive=1
	DETAIL="rounds=$(cat /tmp/rounds) $(counts)"
	[ "$alive" = 0 ] && [ "$(cat /tmp/rounds)" -ge 5 ] && none leak_P
}
traffic_control() {
	traffic_start
	traffic_stop
	some leak_P && [ "$(cat /tmp/rounds)" -ge 5 ]
}

listen() { /tmp/peer connect "127.0.0.1:$1" 2>/dev/null; }
frames() { tail -1 /tmp/frames; }
next_frame() { kill -0 "$STREAM" 2>/dev/null && [ "$(frames)" -gt "$1" ] 2>/dev/null; }
stream_reload() {
	local before
	before=$(frames)
	apply || return 1
	if [ "${1:-}" = zapret ]; then
		bf reload_zapret || return 1
	fi
	# Require an acknowledgement after the reload has returned.
	[ "$(frames)" -ge "$before" ] && retry next_frame "$(frames)"
}
continuity() {
	retry route "$P4" proxy || die "stream control: $DETAIL"
	ip netns exec bf_lan /tmp/peer stream "$P4:443" >/tmp/frames 2>/tmp/stream.err &
	STREAM=$!
	retry next_frame 2 || die 'no stream'
	check stream.no-op stream_reload
	uci batch <<EOF
set breakfree.guest=user
set breakfree.guest.name=guest
set breakfree.guest.password=$(cat /proc/sys/kernel/random/uuid)
set breakfree.srv=server
set breakfree.srv.name=inbound
set breakfree.srv.core=$CORE
set breakfree.srv.protocol=socks
set breakfree.srv.port=20101
set breakfree.srv.enabled=1
add_list breakfree.srv.users=guest
EOF
	check stream.server-only stream_reload
	check stream.new-listener retry listen 20101
	uci set breakfree.zapret.strategy_preset=tls_quic_split
	check stream.zapret-only stream_reload zapret
	# A forced restart must really interrupt this very socket.
	local ok=0
	next_frame 2 && bf reload --force-core || ok=1
	ms 500
	! kill -0 "$STREAM" 2>/dev/null || ok=1
	kill "$STREAM" 2>/dev/null
	wait "$STREAM" 2>/dev/null
	wait_core && retry route "$P4" proxy || ok=1
	report stream.forced-restart "$ok" "$(tail -1 /tmp/stream.err)"
}

good_config() {
	local i=0
	until cmp -s "$CFG" "$RUN/rollback/good.config"; do
		i=$((i+1)); [ "$i" -lt 36 ] || return 1
		sleep 1
	done
}
manual() {
	local saved
	saved=$(hash "$CFG")
	uci add_list breakfree.r_prot.entry="$U4"
	apply && retry route "$U4" proxy &&
		ucode "$LIB/rollback.uc" restore >/tmp/manual.log &&
		wait_core && retry route "$U4" direct && [ "$saved" = "$(hash "$CFG")" ]
}
automatic() {
	local i=0 ok=0 conflict
	# Accepted by both config validators, but fails at bind(2) in the real core.
	uhttpd -f -h /tmp/www -p 127.0.0.1:20102 >/dev/null 2>&1 &
	conflict=$!
	retry listen 20102 && kill -0 "$conflict" || die 'no port conflict'
	uci set breakfree.killswitch.mode=strict
	uci set breakfree.main.socks_port=20102
	uci add_list breakfree.r_prot.entry="$U4"
	commit
	traffic_start
	bf reload || ok=1
	until grep -qs auto_rollback "$RUN/rollback/notice.json"; do
		i=$((i+1)); [ "$i" -lt 35 ] || { ok=1; break; }
		sleep 1
	done
	wait_core && retry route "$P4" proxy || ok=1
	traffic_stop || ok=1
	kill "$conflict"
	[ "$(uci get breakfree.main.socks_port)" = 1080 ] &&
		[ "$(uci get breakfree.killswitch.mode)" = strict ] &&
		grep -q '"strict_preserved": true' "$RUN/rollback/notice.json" &&
		route "$U4" direct && [ "$ok" = 0 ]
}
rollback_cases() {
	good_config && route "$U4" direct || die 'known good control'
	check rollback.manual manual
	good_config || die 'manual recovery'
	check rollback.automatic automatic
	# Exercise strict after recovery, including a normally direct address.
	bf stop
	check rollback.strict route "$U4" blocked
	uci set breakfree.main.socks_port=1080
	uci set breakfree.killswitch.mode=per_service
	uci -q del_list breakfree.r_prot.entry="$U4"
	commit
	bf start && wait_core && retry route "$U4" direct || die 'rollback recovery'
}

update() {
	local module="$1"
	shift
	ucode "$LIB/$module.uc" "$@" --apply >/tmp/result.json &&
		[ "$(jsonfilter -i /tmp/result.json -e '@.ok')" = true ]
}
changed() {
	local ok=0
	route "$U4" proxy && route "$D4" direct || return 1
	traffic_start
	update "$@" && wait_core || ok=1
	ms 400
	traffic_stop && [ "$ok" = 0 ] && retry route "$D4" proxy && route "$U4" direct && route "$P4" proxy
}
retained() {
	local file="$1" old ok=0
	shift
	old=$(hash "$file")
	traffic_start
	if update "$@"; then ok=1; fi
	traffic_stop && [ "$ok" = 0 ] && [ -n "$old" ] && [ "$old" = "$(hash "$file")" ] &&
		[ "$(jsonfilter -i /tmp/result.json -e '@.ok')" = false ] &&
		route "$U4" direct && route "$D4" proxy
}
lists() {
	uci batch <<EOF
set breakfree.feed=rule_list
set breakfree.feed.name=fixture
set breakfree.feed.url=$URL/list
set breakfree.feed.enabled=1
set breakfree.feed.format=auto
set breakfree.feed.auto_update=1
set breakfree.feed.update_interval_hours=1
add_list breakfree.r_prot.remote_list=feed
EOF
	commit
	# Move P4 into the remote list. It must stay protected across A -> B.
	printf '%s\n' "$P4" "$U4" 'list-a.example.org' >/tmp/www/list
	update rulelist update feed || die 'list A'
	uci del_list breakfree.r_prot.entry=192.0.2.0/24
	apply && retry route "$P4" proxy || die "list control $DETAIL"
	printf '%s\n' "$P4" "$D4" 'list-b.example.org' >/tmp/www/list
	rm -f "$DATA/lists/feed.meta.json"
	check list.update-due changed rulelist update-due
	check list.dns grep -q list-b.example.org "$DATA/blocked-names.txt"
	check list.cron grep -q 'rulelist.uc update-due --apply' /etc/crontabs/root
	echo '<html>invalid</html>' >/tmp/www/list
	check list.html retained "$DATA/lists/feed.txt" rulelist update feed
	rm /tmp/www/list
	check list.http-404 retained "$DATA/lists/feed.txt" rulelist update feed
	check list.warning grep -q '"last_error": "' "$DATA/lists/feed.meta.json"
	uci add_list breakfree.r_prot.entry=192.0.2.0/24
	uci delete breakfree.r_prot.remote_list
	uci set breakfree.feed.enabled=0
	apply && retry route "$D4" direct || die 'list recovery'
}
geo() {
	cp /tmp/geosite.dat /tmp/www/geosite
	cp /tmp/geoip-a.dat /tmp/www/geoip
	uci batch <<EOF
set breakfree.main.geodata_source=custom
set breakfree.main.geosite_url=$URL/geosite
set breakfree.main.geoip_url=$URL/geoip
add_list breakfree.r_prot.entry=geoip:fixture
EOF
	commit
	update geodata update && wait_core && retry route "$U4" proxy || die "geo A $DETAIL"
	cp /tmp/geoip-b.dat /tmp/www/geoip
	check geo.replace changed geodata update
	{ echo '<!DOCTYPE html>'; cat /tmp/geoip-a.dat; } >/tmp/www/geoip
	check geo.html retained /usr/share/v2ray/geoip.dat geodata update
	uci del_list breakfree.r_prot.entry=geoip:fixture
	apply && retry route "$U4" direct || die 'geo recovery'
}
sub_removed() {
	local ok=0
	traffic_start
	update subscribe update-due && wait_core || ok=1
	grep -q '"removed": 1' /tmp/result.json || ok=1
	route "$U4" blocked || ok=1
	traffic_stop && none leak_U && [ "$ok" = 0 ] && route "$P4" proxy
}
subscriptions() {
	local id
	uci batch <<EOF
set breakfree.sub=subscription
set breakfree.sub.enabled=1
set breakfree.sub.name=local
set breakfree.sub.url=$URL/sub
set breakfree.sub.update_interval_hours=1
EOF
	commit
	printf 'socks5://10.77.0.2:1080#First\nsocks5://10.77.0.2:1081#Second\n' >/tmp/www/sub
	update subscribe update sub || die 'subscription A'
	id=$(jsonfilter -i /tmp/result.json -e '@.nodes[0].id')
	[ -n "$id" ] || die 'subscription ID'
	uci batch <<EOF
set breakfree.fromsub=rule
set breakfree.fromsub.enabled=1
set breakfree.fromsub.name=subscriber
set breakfree.fromsub.action=proxy
set breakfree.fromsub.node=$id
set breakfree.fromsub.kill_switch=1
add_list breakfree.fromsub.entry=$U4
EOF
	apply && retry route "$U4" proxy || die "subscription control $DETAIL"
	echo 'socks5://10.77.0.2:1081#Second' >/tmp/www/sub
	rm -f "$DATA/subs/sub.meta.json"
	check sub.removed sub_removed
	echo 'socks5://10.77.0.2:1080#First' >>/tmp/www/sub
	update subscribe update sub && wait_core || die 'subscription restore'
	# Removal is permanent for some providers. Explicitly select a valid node again.
	uci set breakfree.fromsub.node="$(jsonfilter -i /tmp/result.json -e '@.nodes[1].id')"
	apply && retry route "$U4" proxy || die 'subscription recovery'
	check sub.cron grep -q 'subscribe.uc update-due --apply' /etc/crontabs/root
}

bridge_death() {
	local p bridge ok=0
	for p in $(pidof "$OTHER"); do
		if grep -q "$RUN/bridge.json" "/proc/$p/cmdline" 2>/dev/null; then bridge=$p; fi
	done
	[ -n "$bridge" ] && route "$P4" proxy || return 1
	traffic_start
	kill -9 "$bridge" || ok=1
	ms 100
	[ ! -d "/proc/$bridge" ] && ! listen 18100 || ok=1
	retry listen 18100 && retry route "$P4" proxy || ok=1
	traffic_stop && [ "$ok" = 0 ]
}
inbound() {
	w curl -fsS --max-time 2 --proxy "socks5h://10.77.0.1:20101" \
		--proxy-user "guest:$1" "http://$2/" 2>/dev/null
}
access() {
	local pass="$1" ok=0
	[ "$(inbound "$pass" "$D4")" = 10.77.0.1 ] || return 1
	if inbound invalid "$D4" >/dev/null; then ok=1; fi
	if inbound "$pass" 192.168.10.222 >/dev/null; then ok=1; fi
	[ "$ok" = 0 ]
}
closed() { ! w /tmp/peer connect 10.77.0.1:20101 2>/dev/null; }
boundaries() {
	local pass
	if [ "$CORE" = xray ]; then OTHER=sing-box; else OTHER=xray; fi
	uci set breakfree.n1.core="$OTHER"
	apply && retry listen 18100 || die 'no mixed-engine bridge'
	check bridge.death bridge_death
	uci delete breakfree.n1.core
	apply && retry route "$P4" proxy || die 'bridge recovery'
	check bridge.removed test ! -e "$RUN/bridge.json"

	mkdir -p /tmp/lan
	echo private >/tmp/lan/index.html
	ip netns exec bf_lan uhttpd -f -p 192.168.10.222:80 -h /tmp/lan >/dev/null 2>&1 &
	pass=$(uci get breakfree.guest.password)
	[ -n "$pass" ] && listen 20101 || die 'server control'
	check inbound.closed closed
	uci set breakfree.srv.firewall_allow=1
	apply && retry w /tmp/peer connect 10.77.0.1:20101 || die 'WAN positive control'
	check inbound.deny-lan access "$pass"
	uci set breakfree.srv.accept_lan=1
	apply && retry listen 20101 || die 'enable LAN'
	check inbound.allow-lan test "$(inbound "$pass" 192.168.10.222)" = private
	uci delete breakfree.srv
	apply || die 'remove server'
	check inbound.revoke closed
}

pkg() {
	ucode -e '
		let st = loadfile("/usr/share/breakfree/status.uc")();
		let p = loadfile("/usr/share/breakfree/packages.uc")();
		let r = ARGV[0] == "refresh" ? p.refresh_index(st) : p.apply_component(ARGV[0], "update", st);
		if (!r.ok) print(r.error, "\n");
		exit(r.ok ? 0 : 1);
	' -- "$1"
}
feed() {
	local path=/tmp/www/feed
	if command -v apk >/dev/null; then
		KEY=/etc/apk/keys/breakfree.pem
		cp "$path/breakfree.pem" "$KEY"
		echo "$URL/feed/$1/packages/amd64/packages.adb" >/etc/apk/repositories.d/breakfree.list
	else
		local id
		id=$(usign -F -p "$path/breakfree.pub") || return 1
		KEY=/etc/opkg/keys/$id
		cp "$path/breakfree.pub" "$KEY"
		echo "$id" >"$DATA/feed-keyid"
		echo "src/gz breakfree $URL/feed/$1/opkg/amd64" >/etc/opkg/customfeeds.conf
	fi
	pkg refresh
}
version() {
	if command -v apk >/dev/null; then
		apk list -I "$1" | awk -v p="$1-" 'index($1,p)==1{print substr($1,length(p)+1)}'
	else
		opkg status "$1" | awk '/^Version:/ {print $2}'
	fi
}
versions() {
	local name
	for name in breakfree luci-app-breakfree luci-i18n-breakfree-ru; do
		[ "$(version "$name")" = "$1" ] || return 1
	done
}
corrupt() {
	local file before pid rc
	file=$(find /tmp/www/feed/1 -name 'breakfree*900*' | head -1)
	[ -s "$file" ] || return 1
	before=$(version breakfree)
	pid=$(core_pid)
	mv "$file" /tmp/original.pkg
	echo corrupt >"$file"
	pkg breakfree >/tmp/rejection.log
	rc=$?
	mv /tmp/original.pkg "$file"
	cat /tmp/rejection.log
	[ "$rc" -ne 0 ] && grep -Eiq 'download|checksum|package check|signature|hash' /tmp/rejection.log &&
		versions "$before" && [ "$(core_pid)" = "$pid" ]
}
upgrade() {
	local old ok=0
	old=$(hash "/usr/bin/$CORE")
	pkg "$ENGINE" && wait_core || return 1
	[ "$(version "$ENGINE")" = 900-r1 ] && [ "$old" != "$(hash "/usr/bin/$CORE")" ] || ok=1
	[ "$(hash "/proc/$(core_pid)/exe")" = "$(hash "/usr/bin/$CORE")" ] && [ "$ok" = 0 ]
}
maintain() {
	local saved ok=0
	saved=$(hash "$CFG")
	route "$P4" proxy || return 1
	traffic_start
	"$@" || ok=1
	ms 400
	traffic_stop && [ "$ok" = 0 ] && [ "$saved" = "$(hash "$CFG")" ] &&
		[ ! -e "$RUN/pkg-maintenance" ] && retry route "$P4" proxy
}
self_update() { pkg breakfree && versions "900-r$1"; }
disabled_update() {
	local saved
	saved=$(hash "$CFG")
	bf stop && bf disable && ! bf enabled && [ -z "$(core_pid)" ] || return 1
	maintain_down=0
	traffic_start
	self_update 2 || maintain_down=1
	traffic_stop && [ "$maintain_down" = 0 ] && [ "$saved" = "$(hash "$CFG")" ] &&
		! bf enabled && [ -z "$(core_pid)" ] && route "$P4" blocked && route "$D4" direct
}
dist_feed() {
	if command -v apk >/dev/null; then
		echo "$URL/feed/dist/packages/amd64/packages.adb" >/etc/apk/repositories.d/distfeeds.list
	else
		echo "src/gz openwrt_packages $URL/feed/dist/opkg/amd64" >/etc/opkg/distfeeds.conf
	fi
	pkg refresh
}
dist_feed_clear() {
	rm -f /etc/apk/repositories.d/distfeeds.list /etc/opkg/distfeeds.conf
}
pkg_sizes() {
	ucode -e '
		let st = loadfile("/usr/share/breakfree/status.uc")();
		let p = loadfile("/usr/share/breakfree/packages.uc")();
		let s = p.status(st);
		if (!s.ok) { print("status failed\n"); exit(1); }
		let map = {};
		for (let c in s.components) map[c.id] = c;
		for (let id in [ "breakfree", ARGV[0], "dnscrypt-proxy2" ]) {
			let r = map[id];
			if (!r || !(r.current_installed_size > 0) || !((r.installed_size || r.file_size) > 0)) {
				print("bad sizes for ", id, ": ", sprintf("%J", r), "\n");
				exit(1);
			}
		}
		exit(0);
	' -- "$ENGINE"
}
dnscrypt_upgrade() {
	local old_pid old_hash new_pid new_hash exe
	old_pid=$(pidof dnscrypt-proxy)
	old_hash=$(hash /usr/sbin/dnscrypt-proxy)
	[ -n "$old_pid" ] || { DETAIL="dnscrypt-proxy not running before update"; return 1; }
	pkg dnscrypt-proxy2 || { DETAIL="pkg dnscrypt-proxy2 failed"; return 1; }
	new_pid=$(pidof dnscrypt-proxy)
	new_hash=$(hash /usr/sbin/dnscrypt-proxy)
	exe=$(readlink "/proc/$new_pid/exe" 2>/dev/null || true)
	DETAIL="old_pid=$old_pid new_pid=$new_pid exe=$exe ver=$(version dnscrypt-proxy2)"
	[ "$(version dnscrypt-proxy2)" = 900-r1 ] &&
		[ "$old_hash" != "$new_hash" ] &&
		[ -n "$new_pid" ] && [ "$new_pid" != "$old_pid" ] &&
		case "$exe" in *deleted*) false ;; *) true ;; esac &&
		[ "$(hash "/proc/$new_pid/exe")" = "$new_hash" ] &&
		answer udp "$LAN" ip4 after-dc-upgrade.example.org "$U4"
}
socket_install() {
	local before after
	[ ! -e /usr/lib/ucode/socket.so ] || { DETAIL="socket.so already present"; return 1; }
	before=$(ucode -e 'printf("%s", loadfile("/usr/share/breakfree/status.uc")().live({ slim: true }).logging.socket_module)')
	[ "$before" = false ] || { DETAIL="expected socket_module=false before, got $before"; return 1; }
	ucode -e '
		let st = loadfile("/usr/share/breakfree/status.uc")();
		let p = loadfile("/usr/share/breakfree/packages.uc")();
		let r = p.install_socket_module(st);
		if (!r.ok) { print(r.error, "\n"); exit(1); }
	' || { DETAIL="install_socket_module failed"; return 1; }
	after=$(ucode -e 'printf("%s", loadfile("/usr/share/breakfree/status.uc")().live({ slim: true }).logging.socket_module)')
	DETAIL="before=$before after=$after stat=$(ls -l /usr/lib/ucode/socket.so 2>&1)"
	[ -f /usr/lib/ucode/socket.so ] && [ "$after" = true ]
}
partial_rpcd_reload() {
	local rpcd_before rpcd_after rev_before rev_after rc=0
	/etc/init.d/rpcd running || /etc/init.d/rpcd start
	retry sh -c 'ubus call luci.breakfree action_status >/dev/null 2>&1' || { DETAIL="rpcd not ready"; return 1; }
	rpcd_before=$(pidof rpcd)
	rev_before=$(ubus call luci.breakfree action_status 2>/dev/null | jsonfilter -e '@.fixture_rev' 2>/dev/null || true)
	cp -p "$CFG" /tmp/cfg.before-partial
	# Force Phase 4 breakfree reload to fail validation while keeping live core intact (guard-only passes).
	uci set breakfree.n1.json_mode=custom
	uci set breakfree.n1.custom_json='{invalid'
	commit
	ucode -e '
		let st = loadfile("/usr/share/breakfree/status.uc")();
		let p = loadfile("/usr/share/breakfree/packages.uc")();
		let r = p.apply_component("breakfree", "update", st);
		printf("%.J\n", { ok: r.ok, rpcd_reload: r.rpcd_reload, reload_required: r.reload_required, error: r.error });
	' >/tmp/partial-self.json
	cp -p /tmp/cfg.before-partial "$CFG"
	rm -f /tmp/cfg.before-partial
	bf reload && wait_core || rc=1
	retry sh -c 'ubus call luci.breakfree action_status >/dev/null 2>&1' || rc=1
	rpcd_after=$(pidof rpcd)
	rev_after=$(ubus call luci.breakfree action_status 2>/dev/null | jsonfilter -e '@.fixture_rev' 2>/dev/null || true)
	DETAIL="before=$rpcd_before($rev_before) after=$rpcd_after($rev_after) json=$(tr '\n' ' ' </tmp/partial-self.json)"
	[ "$rc" = 0 ] &&
		[ "$(jsonfilter -i /tmp/partial-self.json -e '@.ok')" = false ] &&
		[ "$(jsonfilter -i /tmp/partial-self.json -e '@.rpcd_reload')" = true ] &&
		[ "$(jsonfilter -i /tmp/partial-self.json -e '@.reload_required')" = true ] &&
		versions "900-r3" &&
		[ "$rev_before" != 3 ] &&
		[ "$rev_after" = 3 ]
}
packages() {
	ENGINE=$CORE
	[ "$CORE" != xray ] || ENGINE=xray-core
	feed 1 || die 'signed package index'
	dist_feed || die 'dist package index'
	check package.sizes pkg_sizes
	check package.corrupt maintain corrupt
	check package.self maintain self_update 1
	check package.engine maintain upgrade
	check package.dnscrypt maintain dnscrypt_upgrade
	check package.socket-module socket_install
	dist_feed_clear
	feed 2 || die 'second package index'
	check package.disabled disabled_update
	bf enable && bf start && wait_core && retry route "$P4" proxy || die 'package recovery'
	feed 3 || die 'third package index'
	check package.partial-rpcd maintain partial_rpcd_reload
}

backup() {
	# Use the real migration to leave a private backup for the purge check.
	uci delete breakfree.main.config_version
	commit
	ucode "$LIB/migrate.uc" >/dev/null || return 1
	ls "$CFG".pre-migrate-* >/dev/null && [ -n "$(uci get breakfree.guest.password)" ] || return 1
	cat /proc/sys/kernel/random/uuid >"$DATA/hwid"
	cp /tmp/key.pem "$DATA/server.key"
	cp /tmp/ca.pem "$DATA/server.pem"
	chmod 600 "$DATA/server.key"
	sha256sum "$CFG" "$DATA"/server.* "$DATA/hwid" "$DATA/lists/feed.txt" "$DATA/subs/sub.json" > /tmp/saved || return 1
	sha256sum "$TOML" "$DATA/dns-pre-setup.json" "$KEY" /etc/uci-defaults/99-breakfree-dns > /tmp/managed || return 1
	sysupgrade -b /tmp/settings.tar.gz && [ -s /tmp/settings.tar.gz ]
}
policy_absent() {
	local bad=""
	DETAIL=""
	nft list tables | grep -q breakfree && bad="$bad tables:$(nft list tables | tr '\n' ' ')"
	nft list table inet fw4 | grep -q breakfree && bad="$bad fw4:$(nft list table inet fw4 | grep breakfree | head -n 2)"
	{ ip rule; ip -6 rule; } | grep -q 'lookup 100' && bad="$bad ip-rule"
	[ -z "$(ip route show table 100 2>/dev/null)$(ip -6 route show table 100 2>/dev/null)" ] || bad="$bad route"
	grep -q breakfree /etc/crontabs/root && bad="$bad cron"
	grep -q fixture-marker /etc/crontabs/root || bad="$bad foreign-cron-lost"
	bad="$bad$(ls /etc/rc.d/*breakfree* /usr/share/nftables.d/chain-pre/*/*breakfree* 2>/dev/null)"
	pidof xray sing-box nfqws2 dnscrypt-proxy >/dev/null && bad="$bad engines:$(pidof xray sing-box nfqws2 dnscrypt-proxy)"
	for f in $(grep -l '/var/run/[b]reakfree/' /proc/[0-9]*/cmdline 2>/dev/null); do bad="$bad process:$(tr '\0' ' ' <"$f")"; done
	[ ! -e /etc/apk/repositories.d/breakfree.list ] || bad="$bad apk-feed"
	grep -qs '^src/gz breakfree ' /etc/opkg/customfeeds.conf && bad="$bad opkg-feed"
	[ ! -e /etc/init.d/breakfree ] && [ ! -e /etc/uci-defaults/99-breakfree-dns ] || bad="$bad files"
	DETAIL="left behind:$bad"
	[ -z "$bad" ]
}
dns_restored() {
	# Compare effective options, ignoring UCI order and explicit default values.
	uci show dhcp | sort | grep -v "\.noresolv='0'" >/tmp/current-dhcp
	cmp -s /tmp/stock-dhcp /tmp/current-dhcp &&
		cmp -s /tmp/original.toml "$TOML" &&
		retry answer udp "$LAN" ip4 removed.example.org "$U4" &&
		grep -q removed.example.org /tmp/wandns.log
}
purged() {
	sh /tmp/install.sh --uninstall --purge >/tmp/purge.log 2>&1 &&
		[ ! -e "$DATA" ] && ! ls "$CFG"* 2>/dev/null && policy_absent && route "$P4" direct
}
remove_cases() {
	backup || die 'sysupgrade backup'
	echo '# fixture-marker' >> /etc/crontabs/root
	grep -q breakfree /etc/crontabs/root && [ -s "$KEY" ] &&
		ip rule | grep -q 'lookup 100' && ip -6 rule | grep -q 'lookup 100' &&
		nft list table inet breakfree_guard >/dev/null &&
		route "$P4" proxy && [ -n "$(core_pid)" ] || die 'uninstall control'
	# An open WAN port must be closed even if somebody else's include keeps the firewall from reloading
	uci batch <<EOF
set breakfree.wansrv=server
set breakfree.wansrv.name=wansrv
set breakfree.wansrv.enabled=1
set breakfree.wansrv.core=$CORE
set breakfree.wansrv.protocol=socks
set breakfree.wansrv.port=24567
set breakfree.wansrv.firewall_allow=1
set breakfree.killswitch.mode=strict
EOF
	apply && nft list chain inet fw4 input_wan | grep -q 24567 || die 'WAN server control'
	# Settings that UCI cannot read must not keep the rules of the service alive either
	echo 'this is not uci {' >> "$CFG"
	sha256sum $(sed 's/^[0-9a-f]*  //' /tmp/saved) >/tmp/saved.uninstall
	echo 'this is not nft' > /etc/nftables.d/99-broken.nft
	# Reloads that arrive during the removal (WAN hotplug, UCI triggers) must not bring anything back
	( for i in $(seq 1 40); do [ -x /etc/init.d/breakfree ] || break; /etc/init.d/breakfree reload >/dev/null 2>&1 & ms 150; done; wait ) &
	local reloads=$!
	sh /tmp/install.sh --uninstall >/tmp/uninstall.log 2>&1 || die 'uninstall failed'
	wait $reloads
	ms 500
	check uninstall.policy retry policy_absent # wrappers need up to a second to end
	rm -f /etc/nftables.d/99-broken.nft; fw4 -q reload
	check uninstall.wan-port policy_absent
	check uninstall.key test ! -e "$KEY"
	check uninstall.preserve sha256sum -c /tmp/saved.uninstall
	check uninstall.dns dns_restored
	check uninstall.direct route "$P4" direct
	check uninstall.purge purged
}
restore() {
	# New snapshot. No breakfree or dnscrypt-proxy binaries. Run the restored
	# uci-defaults script exactly once, as /etc/init.d/boot would on first boot.
	[ ! -e "$CFG" ] && ! command -v dnscrypt-proxy >/dev/null || die 'not a clean snapshot'
	sysupgrade -r /tmp/settings.tar.gz || die restore
	check restore.settings sha256sum -c /tmp/saved
	check restore.dns-and-key sha256sum -c /tmp/managed
	uci get dhcp.@dnsmasq[0].server | grep -q '127.0.0.1#' || die 'missing managed forwarder'
	sh /etc/uci-defaults/99-breakfree-dns && rm /etc/uci-defaults/99-breakfree-dns || die 'DNS repair'
	network restore
	check restore.missing-dnscrypt answer udp "$LAN" ip4 missing.example.org "$U4"
	check restore.plain grep -q missing.example.org /tmp/wandns.log
	if command -v apk >/dev/null; then
		apk add --allow-untrusted /tmp/dnscrypt-proxy2*.apk >/tmp/install.log 2>&1
	else
		opkg install /tmp/dnscrypt-proxy2*.ipk >/tmp/install.log 2>&1
	fi || { cat /tmp/install.log; die 'reinstall dnscrypt'; }
	sh /tmp/install.sh --dir /tmp/initial >/tmp/restore.log 2>&1 || {
		tail -n 4 /tmp/restore.log; die 'reinstall'
	}
	check restore.preserved sha256sum -c /tmp/saved
	check restore.proxy retry route "$P4" proxy
	check restore.subscription retry route "$U4" proxy
	bf stop
	check restore.protected answer udp "$LAN" ip4 restored.protected.example.org 0.0.0.0
	check restore.direct answer udp "$LAN" ip4 restored-allowed.example.org "$U4"
	check restore.DoH grep -q restored-allowed.example.org /tmp/doh.log
	# Unlike preserve followed by purge, this removes a live installation
	# after sysupgrade. The saved public key must be identifiable and removed.
	KEY=$(awk '$2 ~ /^\/etc\/(apk|opkg)\/keys\// {print $2}' /tmp/managed)
	[ -s "$KEY" ] && grep -q breakfree /etc/crontabs/root || die 'restored purge control'
	echo '# fixture-marker' >> /etc/crontabs/root
	bf start && wait_core && retry route "$P4" proxy || die 'restored purge traffic control'
	check restore.purge purged
	check restore.remove-key test ! -e "$KEY"
	check restore.stock-DNS answer udp "$LAN" ip4 final.example.org "$U4"
	check restore.stock-upstream grep -q final.example.org /tmp/wandns.log
}

main() {
	network
	retry l ping -6 -c 1 -W 1 "$D6" >/dev/null || die 'IPv6 control'
	check dns.external-control external control
	check traffic.control traffic_control
	# Keep the pre-install TOML entirely offline, including -check at postinst.
	cat > "$TOML" <<EOF
listen_addresses = ['127.0.0.1:5353']
server_names = ['local']
[static.local]
stamp = 'sdns://$(cat /tmp/stamp)'
EOF
	cp "$TOML" /tmp/original.toml
	uci show dhcp | sort | grep -v "\.noresolv='0'" >/tmp/stock-dhcp
	if command -v apk >/dev/null; then
		apk add --allow-untrusted /tmp/initial/*.apk >/tmp/install.log 2>&1
	else
		opkg install /tmp/initial/*.ipk >/tmp/install.log 2>&1
	fi || { cat /tmp/install.log; die installation; }
	bf stop
	bf disable
	cp "$CFG" /tmp/breakfree.default
	dns_cases
	bf enable
	continuity
	rollback_cases
	lists
	geo
	subscriptions
	boundaries
	packages
	remove_cases
}

if [ "${RESTORE:-0}" = 1 ]; then restore; else main; fi
printf '\nLifecycle suite summary: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
