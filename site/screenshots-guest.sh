#!/bin/sh
# Guest part of screenshots.sh: a disposable OpenWrt VM with a demo configuration. Every address is a
# documentation address. The demo nodes are servers inside the VM, so tests in the UI really work.
#
# shellcheck shell=sh

set -eu

if [ "${1:-}" = tunnels ]; then
	# Register only against the local test peer. Keep its keys inside the disposable guest.
	umask 077
	mv /tmp/breakfree-awg /usr/bin/
	ip addr add 192.0.2.50/32 dev lo
	echo '192.0.2.50 engage.cloudflareclient.com' >> /etc/hosts
	breakfree-awg genkey > /tmp/peer-key.json
	cat > /tmp/peer.json <<EOF
{ "private_key": "$(jsonfilter -i /tmp/peer-key.json -e '@.private_key')",
  "public_key": "$(jsonfilter -i /tmp/peer-key.json -e '@.public_key')",
  "port": 2408, "api": "127.0.0.1:8090" }
EOF
	/tmp/testpeer /tmp/peer.json >/tmp/peer.log 2>&1 &
	sleep 1
	BREAKFREE_WARP_API=http://127.0.0.1:8090/v0 ucode -e '
		let awg = loadfile("/usr/share/breakfree/status.uc")().awg;
		let r = awg.warp_add({ accept_terms: true, mask: "auto" }, { host: "127.0.0.1", port: 53 }, () => {}, () => false);
		if (!r.connected) die("Demo WARP did not connect");
		let c = require("uci").cursor();
		c.set("breakfree", "demo_warp", "node");
		for (let k, v in { ...r.node, name: "WARP", enabled: "1" }) c.set("breakfree", "demo_warp", k, v);
		c.commit("breakfree");
	'
	exit 0
fi

apk update >/dev/null 2>&1
apk add --allow-untrusted /tmp/pkg/*.apk luci-i18n-base-ru dnscrypt-proxy2 >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
/etc/init.d/breakfree stop >/dev/null 2>&1 || true

mkdir -p /usr/bin /etc/breakfree/lists

# Another name than the engine of breakfree, which cleans up processes left from it
cp /usr/bin/xray /tmp/demo-node
i=0
uuid=00000000-0000-4000-8000-000000000001
keys=$(xray vlessenc)
for name in "FI:Helsinki" "DE:Frankfurt" "NL:Amsterdam"; do
	i=$((i + 1))
	cc=${name%%:*}
	city=${name#*:}
	case "$cc" in
		FI) flag=🇫🇮; proto=vless; server='"clients": [ { "id": "'$uuid'" } ], "decryption": "'$(echo "$keys" | sed -n 's/^"decryption": "\(.*\)"/\1/p' | head -n 1)'"' ;;
		DE) flag=🇩🇪; proto=shadowsocks; server='"method": "aes-256-gcm", "password": "demo", "network": "tcp,udp"' ;;
		NL) flag=🇳🇱; proto=vmess; server='"clients": [ { "id": "'$uuid'" } ]' ;;
	esac
	# The region check would show where this computer is: answer it with the city from the name
	mkdir -p "/tmp/region/demo$i"
	printf 'ip=198.51.100.1%s\nloc=%s\n' "$i" "$cc" > "/tmp/region/demo$i/cf.txt"
	printf '{ "ip": "198.51.100.1%s", "country_code": "%s", "city": "%s" }' "$i" "$cc" "$city" > "/tmp/region/demo$i/geo.json"
	printf '{ "ip": "198.51.100.1%s", "country": "%s", "city": "%s" }' "$i" "$cc" "$city" > "/tmp/region/demo$i/ipinfo.json"
	printf '"GL":"%s"' "$cc" > "/tmp/region/demo$i/yt.html"
	ip addr add "198.51.100.1$i/32" dev lo 2>/dev/null || true
	cat > "/tmp/node$i.json" <<EOF
{ "log": { "loglevel": "none" }, "inbounds": [ { "listen": "198.51.100.1$i", "port": 8443, "protocol": "$proto", "settings": { $server } } ],
  "outbounds": [ { "protocol": "freedom" } ] }
EOF
	/tmp/demo-node run -config "/tmp/node$i.json" >/dev/null 2>&1 &
	case "$proto" in
		vless) options="set breakfree.demo$i.uuid=$uuid
set breakfree.demo$i.security=none
set breakfree.demo$i.vless_encryption=$(echo "$keys" | sed -n 's/^"encryption": "\(.*\)"/\1/p' | head -n 1)" ;;
		vmess) options="set breakfree.demo$i.uuid=$uuid
set breakfree.demo$i.security=none" ;;
		shadowsocks) options="set breakfree.demo$i.method=aes-256-gcm
set breakfree.demo$i.password=demo" ;;
	esac
	uci batch <<EOF
set breakfree.demo$i=node
set breakfree.demo$i.name='$flag $city'
set breakfree.demo$i.enabled=1
set breakfree.demo$i.protocol=$proto
set breakfree.demo$i.address=198.51.100.1$i
set breakfree.demo$i.port=8443
$options
EOF
done

uci batch <<EOF
set breakfree.main.core=xray
set breakfree.main.geodata_auto_update=0
set breakfree.main.block_quic=0
set breakfree.main.ipv6=0
set breakfree.selective.default_node=demo1
set breakfree.global_proxy.default_node=demo1
set breakfree.zapret.enabled=1
set breakfree.zapret.strategy_preset=tls_quic_messengers
set breakfree.backup=balancer
set breakfree.backup.name=Backup
set breakfree.backup.enabled=1
set breakfree.backup.strategy=failover
add_list breakfree.backup.member=demo1
add_list breakfree.backup.member=demo2
set breakfree.r_ai=rule
set breakfree.r_ai.name=ChatGPT
set breakfree.r_ai.enabled=1
set breakfree.r_ai.action=proxy
set breakfree.r_ai.kill_switch=1
add_list breakfree.r_ai.entry=domain:chatgpt.com
add_list breakfree.r_ai.entry=domain:openai.com
set breakfree.r_local=rule
set breakfree.r_local.name="Local sites"
set breakfree.r_local.enabled=1
set breakfree.r_local.action=direct
add_list breakfree.r_local.entry=domain:local.example
set breakfree.srv_home=server
set breakfree.srv_home.name=Home
set breakfree.srv_home.enabled=1
set breakfree.srv_home.protocol=shadowsocks
set breakfree.srv_home.port=52023
set breakfree.srv_home.method=2022-blake3-aes-256-gcm
set breakfree.srv_home.password=$(ucode -e 'print(b64enc(require("fs").open("/dev/urandom").read(32)))')
EOF
uci commit breakfree
uci set luci.main.lang="${UI_LANG:-ru}"
uci set luci.main.mediaurlbase=/luci-static/bootstrap-dark
uci commit luci
sed -i "s#opts.mock_dir || null#opts.mock_dir || (want_region \&\& match(target, /^demo/) ? '/tmp/region/' + target : null)#" /usr/share/breakfree/probe.uc
/etc/init.d/rpcd restart
/etc/init.d/uhttpd restart
printf 'demo\ndemo\n' | passwd root >/dev/null 2>&1 # LuCI shows a warning without a password
/etc/init.d/breakfree start
ucode /usr/share/breakfree/dns.uc setup >/tmp/dns.log 2>&1 || tail -n 5 /tmp/dns.log
/etc/init.d/breakfree reload
sleep 3
/etc/init.d/breakfree status || true
