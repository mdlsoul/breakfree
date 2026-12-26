// Inbound VPN & proxy server config generation (Hysteria2, VLESS, Trojan,
// Shadowsocks, VMess, TUIC v5, SOCKS5, HTTP, Mixed) for Xray-core and sing-box,
// with 3-level JSON overrides, optional proxy-node outbound routing, and REALITY safety.

'use strict';

import * as fs from 'fs';

const DEFAULT_CERT = '/etc/breakfree/server.pem';

const PRIVATE_CIDRS = [
	'0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
	'169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
	'224.0.0.0/4', '240.0.0.0/4',
	'::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8'
];

const LAN_BLOCK_DOMAINS_XRAY = [
	'full:localhost', 'domain:localhost', 'domain:lan', 'domain:home.arpa', 'domain:local',
	'regexp:^[^.]+\\.?$'
];

function blocked_lan_cidrs(opts) {
	let list = [ ...PRIVATE_CIDRS ];
	let seen = {};
	for (let c in list) seen[c] = true;
	for (let ip in (opts?.router_ips || [])) {
		let s = trim(ip || '');
		if (s == '') continue;
		let cidr = (index(s, '/') >= 0) ? s : (index(s, ':') >= 0 ? `${s}/128` : `${s}/32`);
		if (!seen[cidr]) {
			seen[cidr] = true;
			push(list, cidr);
		}
	}
	return list;
}

function arr(v) {
	if (type(v) == 'array')
		return filter(map(v, (x) => trim(x)), (x) => x != '');
	if (type(v) == 'string' && trim(v) != '')
		return [ trim(v) ];
	return [];
}

function split_csv(v) {
	if (type(v) == 'array')
		return filter(map(v, (x) => trim(x)), (x) => x != '');
	if (type(v) != 'string' || trim(v) == '')
		return [];
	return filter(map(split(v, /[ \t\r\n,]+/), (x) => trim(x)), (x) => x != '');
}

function dest_host(dest) {
	if (type(dest) != 'string' || dest == '')
		return '';
	let m = match(dest, /^([^:]+):[0-9]+$/);
	return lc(m ? m[1] : dest);
}

// Check if a VLESS REALITY dest host matches any active FakeDNS rule.
function check_reality_dest(srv, fakedns_prep, match_mod) {
	if (srv.protocol != 'vless' || (srv.security || 'reality') != 'reality')
		return null;
	let host = dest_host(srv.reality_dest);
	if (!host || !match_mod.is_domain(host))
		return null;
	let res = match_mod.match_prepared(host, fakedns_prep);
	let faked = filter(res.rules, (r) => r.fakedns);
	if (length(faked)) {
		return {
			code: 'reality_dest_fakedns',
			server: srv.id,
			host,
			rules: map(faked, (r) => r.name),
			message: `Server "${srv.name}" REALITY dest "${host}" matches FakeDNS rule (${join(', ', map(faked, (r) => r.name))}); REALITY relay will silently fail. Choose a direct/non-shunted domain.`
		};
	}
	return null;
}

function server_users(srv, users_map) {
	let list = [];
	for (let uid in arr(srv.users))
		if (users_map[uid])
			push(list, users_map[uid]);
	return list;
}

function xray_stream_for(srv, default_sec) {
	let transport = srv.transport || 'tcp';
	let sec = srv.security || default_sec || 'tls';
	let alpn = split_csv(srv.alpn);
	let stream = {
		network: transport == 'tcp' ? 'raw' : transport,
		security: sec
	};
	if (sec == 'reality') {
		let dest = trim(srv.reality_dest || '') != '' ? trim(srv.reality_dest) : 'www.apple.com:443';
		let snames = arr(srv.reality_server_names);
		if (!length(snames)) {
			let dh = dest_host(dest);
			if (dh != '') snames = [ dh ];
		}
		stream.realitySettings = {
			dest,
			serverNames: snames,
			privateKey: srv.reality_private_key || '',
			shortIds: arr(srv.reality_short_ids)
		};
		if (trim(srv.reality_mldsa65_seed || '') != '')
			stream.realitySettings.mldsa65Seed = trim(srv.reality_mldsa65_seed);
	}
	else if (sec == 'tls') {
		stream.tlsSettings = {
			certificates: [ {
				certificateFile: srv.tls_cert || DEFAULT_CERT,
				keyFile: srv.tls_key || '/etc/breakfree/server.key'
			} ]
		};
		if (length(alpn))
			stream.tlsSettings.alpn = alpn;
	}
	if (transport == 'ws') {
		stream.wsSettings = { path: srv.ws_path || '/' };
		if (srv.ws_host)
			stream.wsSettings.host = srv.ws_host;
	}
	else if (transport == 'httpupgrade') {
		stream.httpupgradeSettings = { path: srv.ws_path || '/' };
		if (srv.ws_host)
			stream.httpupgradeSettings.host = srv.ws_host;
	}
	else if (transport == 'grpc') {
		stream.grpcSettings = { serviceName: srv.grpc_service || 'grpc' };
	}
	else if (transport == 'xhttp') {
		stream.xhttpSettings = {
			host: srv.xhttp_host || '',
			path: srv.xhttp_path || '/api/v1/update',
			mode: srv.xhttp_mode || 'packet-up'
		};
		if (trim(srv.xhttp_extra || '') != '') {
			try {
				let ex = json(srv.xhttp_extra);
				if (type(ex) == 'object' && ex != null)
					stream.xhttpSettings.extra = ex;
			}
			catch (e) {}
		}
	}
	return stream;
}

function singbox_transport_for(srv) {
	let transport = srv.transport || 'tcp';
	if (transport == 'ws') {
		let tr = { type: 'ws', path: srv.ws_path || '/' };
		if (srv.ws_host)
			tr.headers = { Host: srv.ws_host };
		return tr;
	}
	if (transport == 'httpupgrade') {
		let tr = { type: 'httpupgrade', path: srv.ws_path || '/' };
		if (srv.ws_host)
			tr.host = srv.ws_host;
		return tr;
	}
	if (transport == 'grpc')
		return { type: 'grpc', service_name: srv.grpc_service || 'grpc' };
	return null;
}

function singbox_tls_for(srv, default_sec) {
	let sec = srv.security || default_sec || 'tls';
	if (sec == 'none')
		return null;
	let alpn = split_csv(srv.alpn);
	if (sec == 'reality') {
		let snames = arr(srv.reality_server_names);
		let dest = srv.reality_dest || 'www.apple.com:443';
		let dm = match(dest, /^([^:]+):([0-9]+)$/);
		let tls = {
			enabled: true,
			server_name: snames[0] || (dm ? dm[1] : dest),
			reality: {
				enabled: true,
				handshake: { server: dm ? dm[1] : dest, server_port: dm ? +dm[2] : 443 },
				private_key: srv.reality_private_key || '',
				short_id: arr(srv.reality_short_ids)
			}
		};
		if (length(alpn)) tls.alpn = alpn;
		return tls;
	}
	let tls = {
		enabled: true,
		certificate_path: srv.tls_cert || DEFAULT_CERT,
		key_path: srv.tls_key || '/etc/breakfree/server.key'
	};
	if (length(alpn)) tls.alpn = alpn;
	return tls;
}

function generate_xray_server(srv, users, opts) {
	opts ??= {};
	let core_mod = opts.core_mod;
	let warnings = [];
	let loglevel = (srv.log_level in [ 'none', 'error', 'warning', 'info', 'debug' ]) ? srv.log_level : 'none';
	let listen = srv.listen || '::';
	let port = +srv.port;
	let tag = `srv_${srv.id}`;
	let inbound = null;

	if (srv.json_mode == 'custom' && trim(srv.custom_json || '') != '' && core_mod) {
		inbound = core_mod.apply_json_override({ tag }, srv, false, 'inbound', warnings);
	}
	else if (srv.protocol == 'hysteria2') {
		let auth = length(users) ? (users[0].password || '') : (srv.password || '');
		let alpn = split_csv(srv.alpn);
		let stream = {
			network: 'hysteria',
			security: 'tls',
			tlsSettings: {
				certificates: [ {
					certificateFile: srv.tls_cert || DEFAULT_CERT,
					keyFile: srv.tls_key || '/etc/breakfree/server.key'
				} ]
			},
			hysteriaSettings: { version: 2, auth }
		};
		if (length(alpn))
			stream.tlsSettings.alpn = alpn;
		let qparams = {};
		if (+(srv.up_mbps || 0) > 0)
			qparams.brutalUp = `${+srv.up_mbps} mbps`;
		if (+(srv.down_mbps || 0) > 0)
			qparams.brutalDown = `${+srv.down_mbps} mbps`;
		let finalmask = {};
		if (length(keys(qparams)))
			finalmask.quicParams = qparams;
		if (srv.obfs_type == 'salamander' && srv.obfs_password)
			finalmask.udp = [ { type: 'salamander', settings: { password: srv.obfs_password } } ];
		if (length(keys(finalmask)))
			stream.finalmask = finalmask;

		inbound = { tag, listen, port, protocol: 'hysteria', settings: { version: 2 }, streamSettings: stream };
	}
	else if (srv.protocol == 'vless') {
		let clients = map(users, (u) => {
			let c = { id: u.uuid || '' };
			if (srv.flow && (srv.transport || 'tcp') == 'tcp')
				c.flow = srv.flow;
			return c;
		});
		inbound = {
			tag, listen, port, protocol: 'vless',
			settings: {
				clients,
				decryption: trim(srv.vless_decryption || '') != '' ? trim(srv.vless_decryption) : 'none'
			},
			streamSettings: xray_stream_for(srv, 'reality')
		};
	}
	else if (srv.protocol == 'vmess') {
		let clients = map(users, (u) => ({ id: u.uuid || '' }));
		inbound = {
			tag, listen, port, protocol: 'vmess',
			settings: { clients },
			streamSettings: xray_stream_for(srv, 'tls')
		};
	}
	else if (srv.protocol == 'trojan') {
		let clients = map(users, (u) => ({ password: u.password || '' }));
		inbound = {
			tag, listen, port, protocol: 'trojan',
			settings: { clients },
			streamSettings: xray_stream_for(srv, 'tls')
		};
	}
	else if (srv.protocol == 'shadowsocks') {
		let method = srv.method || '2022-blake3-aes-128-gcm';
		if (method == '2022-blake3-chacha20-poly1305' && length(users) > 0 && trim(srv.password || '') != '')
			return { error: 'Shadowsocks 2022 multi-user mode only supports 2022-blake3-aes-128-gcm and 2022-blake3-aes-256-gcm; clear assigned clients or select an AES-GCM cipher' };
		let pass = trim(srv.password || '') != '' ? srv.password : (length(users) ? (users[0].password || '') : '');
		inbound = {
			tag, listen, port, protocol: 'shadowsocks',
			settings: {
				method,
				password: pass,
				network: 'tcp,udp'
			}
		};
	}
	else if (srv.protocol == 'socks' || srv.protocol == 'mixed') {
		let assigned = filter(arr(srv.users), (id) => trim(id || '') != '');
		let accounts = filter(map(users, (u) => (u.name && u.password) ? { user: u.name, pass: u.password } : null), (x) => x != null);
		if (length(assigned) > 0 && length(accounts) == 0)
			return { error: `${uc(srv.protocol)} server has assigned client(s) that are missing or lack passwords; fix client assignment or clear clients` };
		inbound = {
			tag, listen, port, protocol: 'socks',
			settings: {
				auth: length(accounts) ? 'password' : 'noauth',
				accounts: length(accounts) ? accounts : null,
				udp: true
			}
		};
		if (!length(accounts)) delete inbound.settings.accounts;
	}
	else if (srv.protocol == 'http') {
		let assigned = filter(arr(srv.users), (id) => trim(id || '') != '');
		let accounts = filter(map(users, (u) => (u.name && u.password) ? { user: u.name, pass: u.password } : null), (x) => x != null);
		if (length(assigned) > 0 && length(accounts) == 0)
			return { error: 'HTTP server has assigned client(s) that are missing or lack passwords; fix client assignment or clear clients' };
		inbound = {
			tag, listen, port, protocol: 'http',
			settings: length(accounts) ? { accounts } : {}
		};
	}
	else {
		return { error: `protocol "${srv.protocol}" is not supported by xray-core; select sing-box` };
	}

	if (inbound && srv.json_mode == 'extra' && core_mod)
		inbound = core_mod.apply_json_override(inbound, srv, false, 'inbound', warnings);

	let block_lan = (srv.accept_lan != '1');
	let outbounds = [
		block_lan
			? { tag: 'direct', protocol: 'freedom', settings: {}, streamSettings: { sockopt: { domainStrategy: 'UseIPv4v6' } } }
			: { tag: 'direct', protocol: 'freedom', settings: {} },
		{ tag: 'block', protocol: 'blackhole', settings: {} }
	];
	let default_out = 'direct';
	let default_balancer = null;
	let xray_balancers = null;
	let observatory = null;
	let added_tags = { direct: true, block: true };
	let node_hosts = [];
	let node_host_seen = {};
	let collect_xray_host = (node_obj) => {
		let nh = lc(trim(core_mod.effective_node_host(node_obj) || ''));
		if (nh != '' && !match(nh, /^[0-9.]+$/) && index(nh, ':') < 0 && !node_host_seen[nh]) {
			node_host_seen[nh] = true;
			push(node_hosts, `full:${nh}`);
		}
	};
	let add_xray_node_with_detour = (target_node) => {
		collect_xray_host(target_node);
		let out_obj = core_mod.xray_outbound(target_node, opts.node_map, warnings, opts.caps);
		if (!added_tags[out_obj.tag]) {
			added_tags[out_obj.tag] = true;
			unshift(outbounds, out_obj);
		}
		if (target_node.detour && target_node.detour != target_node.id && opts.node_map?.[target_node.detour]) {
			collect_xray_host(opts.node_map[target_node.detour]);
			let par = core_mod.xray_outbound(opts.node_map[target_node.detour], opts.node_map, warnings, opts.caps);
			if (!added_tags[par.tag]) {
				added_tags[par.tag] = true;
				push(outbounds, par);
			}
		}
		if (target_node.tls_fragment == '1' && !target_node.detour && !added_tags['breakfree-frag']) {
			added_tags['breakfree-frag'] = true;
			push(outbounds, {
				tag: 'breakfree-frag',
				protocol: 'freedom',
				settings: { fragment: { packets: 'tlshello', length: '100-200', interval: '10-20' } },
				streamSettings: { sockopt: { mark: core_mod.CORE_MARK } }
			});
		}
		return out_obj.tag;
	};

	if (srv.outbound_mode == 'breakfree') {
		let sport = +(opts.socks_port || 1080);
		let sset = core_mod?.xray_socks_outbound_settings
			? core_mod.xray_socks_outbound_settings('127.0.0.1', sport, null, null, opts.caps)
			: { address: '127.0.0.1', port: sport };
		unshift(outbounds, {
			tag: 'breakfree-local',
			protocol: 'socks',
			settings: sset
		});
		default_out = 'breakfree-local';
	}
	else if (srv.outbound_mode == 'node') {
		let ifn = (core_mod && srv.outbound_node) ? core_mod.parse_iface_dest(srv.outbound_node) : null;
		let bid = (core_mod && srv.outbound_node) ? core_mod.parse_bal_dest(srv.outbound_node) : null;
		if (ifn) {
			let itag = core_mod.iface_tag(ifn);
			unshift(outbounds, {
				tag: itag,
				protocol: 'freedom',
				settings: {},
				streamSettings: { sockopt: { interface: ifn, mark: core_mod.CORE_MARK, domainStrategy: block_lan ? 'UseIPv4v6' : 'AsIs' } }
			});
			default_out = itag;
		}
		else if (bid && opts.bal_map?.[bid]) {
			let bal = opts.bal_map[bid];
			let raw_m = (type(bal.member) == 'array') ? bal.member : (bal.member ? [ bal.member ] : []);
			let members = [];
			for (let m in raw_m) {
				let mif = core_mod.parse_iface_dest(m);
				if (mif) {
					let itag = core_mod.iface_tag(mif);
					if (!added_tags[itag]) {
						added_tags[itag] = true;
						unshift(outbounds, {
							tag: itag,
							protocol: 'freedom',
							settings: {},
							streamSettings: { sockopt: { interface: mif, mark: core_mod.CORE_MARK, domainStrategy: block_lan ? 'UseIPv4v6' : 'AsIs' } }
						});
					}
					push(members, itag);
				}
				else if (opts.node_map?.[m] && core_mod.node_required_core(opts.node_map[m]) != 'sing-box') {
					push(members, add_xray_node_with_detour(opts.node_map[m]));
				}
			}
			if (!length(members))
				return { error: `balancer "${bal.name || bid}" has no compatible enabled members for xray-core` };
			let btag = `bal_${bid}`;
			let strat_obj;
			if (bal.strategy == 'load_balance') {
				strat_obj = { type: 'roundRobin' };
			}
			else if (bal.strategy == 'failover') {
				let costs = [];
				let w = 1.0;
				for (let idx = 0; idx < length(members); idx++) {
					push(costs, { regexp: false, match: members[idx], value: w });
					w = (w < 1e13) ? (w * 900.0) : 1e16;
				}
				strat_obj = { type: 'leastLoad', settings: { expected: 1, costs } };
			}
			else {
				strat_obj = { type: 'leastPing' };
			}
			let interval = +(bal.interval || 180);
			if (interval < 30) interval = 30;
			xray_balancers = [ { tag: btag, selector: members, fallbackTag: 'block', strategy: strat_obj } ];
			observatory = {
				subjectSelector: members,
				probeURL: trim(bal.test_url || '') != '' ? trim(bal.test_url) : 'https://www.gstatic.com/generate_204',
				probeInterval: `${interval}s`,
				enableConcurrency: true
			};
			default_balancer = btag;
		}
		else {
			let target_node = srv.outbound_node ? opts.node_map?.[srv.outbound_node] : null;
			if (!target_node || !core_mod)
				return { error: `configured outbound destination "${srv.outbound_node || ''}" is missing or disabled` };
			default_out = add_xray_node_with_detour(target_node);
		}
	}

	let rules = [];
	let use_doh = (block_lan && (default_balancer != null || default_out != 'direct'));
	if (block_lan) {
		push(rules, { type: 'field', inboundTag: [ 'dns-srv-lan', 'dns-srv-local', 'dns-srv-bootstrap' ], outboundTag: 'direct' });
		if (use_doh) {
			if (default_balancer)
				push(rules, { type: 'field', inboundTag: [ 'dns-srv-doh-1', 'dns-srv-doh-2' ], balancerTag: default_balancer });
			else
				push(rules, { type: 'field', inboundTag: [ 'dns-srv-doh-1', 'dns-srv-doh-2' ], outboundTag: default_out });
		}
		push(rules, { type: 'field', domain: LAN_BLOCK_DOMAINS_XRAY, outboundTag: 'block' });
		push(rules, { type: 'field', ip: blocked_lan_cidrs(opts), outboundTag: 'block' });
		// Fail closed on DNS timeout / NXDOMAIN: only resolved non-LAN IPs reach the outbound;
		// unresolved hostnames never fall back to Go's OS resolver (/etc/hosts / dnsmasq).
		if (default_balancer)
			push(rules, { type: 'field', ip: [ '0.0.0.0/0', '::/0' ], balancerTag: default_balancer });
		else
			push(rules, { type: 'field', ip: [ '0.0.0.0/0', '::/0' ], outboundTag: default_out });
		push(rules, { type: 'field', network: 'tcp,udp', outboundTag: 'block' });
	}
	else if (default_balancer)
		push(rules, { type: 'field', network: 'tcp,udp', balancerTag: default_balancer });
	else if (default_out != 'direct')
		push(rules, { type: 'field', network: 'tcp,udp', outboundTag: default_out });

	let doc = {
		log: { loglevel },
		inbounds: inbound ? [ inbound ] : [],
		outbounds,
		routing: {
			domainStrategy: block_lan ? 'IPOnDemand' : 'AsIs',
			rules
		}
	};
	if (block_lan) {
		let lh = opts.dnscrypt_listen?.host || '127.0.0.1';
		let lp = +(opts.dnscrypt_listen?.port || 5353);
		// In breakfree/node outbound modes, use encrypted DoH routed through the configured outbound
		// so breakfree's kill_switch=1 domains aren't self-blocked by dnscrypt-proxy2 AND no
		// plaintext DNS leaks to WAN UDP 53.
		let pub_dns = use_doh
			? [ { address: 'https://1.1.1.1/dns-query', tag: 'dns-srv-doh-1' }, { address: 'https://8.8.8.8/dns-query', tag: 'dns-srv-doh-2' } ]
			: [ { address: lh, port: lp, tag: 'dns-srv-local' } ];
		let xray_dns_srvs = [
			{ address: '127.0.0.1', port: 53, domains: [ 'full:localhost', 'domain:localhost', 'domain:lan', 'domain:home.arpa', 'domain:local' ], skipFallback: true, tag: 'dns-srv-lan' }
		];
		if (use_doh && length(node_hosts)) {
			// Resolve outbound node/balancer/detour hostnames locally (exempted in allowed-names.txt)
			// so DoH detoured through the node never deadlocks resolving the node's own domain.
			push(xray_dns_srvs, { address: lh, port: lp, domains: node_hosts, skipFallback: true, finalQuery: true, tag: 'dns-srv-bootstrap' });
		}
		for (let ps in pub_dns)
			push(xray_dns_srvs, ps);
		doc.dns = { servers: xray_dns_srvs };
	}
	if (xray_balancers) {
		doc.routing.balancers = xray_balancers;
		doc.observatory = observatory;
	}

	return {
		core: 'xray',
		warnings,
		effective: inbound,
		config: doc
	};
}

function generate_singbox_server(srv, users, opts) {
	opts ??= {};
	let core_mod = opts.core_mod;
	let warnings = [];
	let level = (srv.log_level == 'none') ? 'fatal' : (srv.log_level || 'warn');
	if (level == 'warning')
		level = 'warn';
	let listen = srv.listen || '::';
	let listen_port = +srv.port;
	let tag = `srv_${srv.id}`;
	let inbound = null;

	if (srv.json_mode == 'custom' && trim(srv.custom_json || '') != '' && core_mod) {
		inbound = core_mod.apply_json_override({ tag }, srv, true, 'inbound', warnings);
	}
	else if (srv.protocol == 'hysteria2') {
		let alpn = split_csv(srv.alpn);
		let tls = {
			enabled: true,
			certificate_path: srv.tls_cert || DEFAULT_CERT,
			key_path: srv.tls_key || '/etc/breakfree/server.key'
		};
		if (length(alpn)) tls.alpn = alpn;
		let hy2_users = length(users)
			? map(users, (u) => ({ name: u.name || u.id, password: u.password || '' }))
			: (trim(srv.password || '') != '' ? [ { name: 'default', password: trim(srv.password) } ] : []);
		inbound = {
			type: 'hysteria2', tag, listen, listen_port,
			ignore_client_bandwidth: srv.ignore_client_bandwidth == '1',
			users: hy2_users,
			tls
		};
		if (+(srv.up_mbps || 0) > 0) inbound.up_mbps = +srv.up_mbps;
		if (+(srv.down_mbps || 0) > 0) inbound.down_mbps = +srv.down_mbps;
		if (srv.obfs_type == 'salamander' && srv.obfs_password)
			inbound.obfs = { type: 'salamander', password: srv.obfs_password };
		if (trim(srv.masquerade || '') != '')
			inbound.masquerade = trim(srv.masquerade);
	}
	else if (srv.protocol == 'vless') {
		inbound = {
			type: 'vless', tag, listen, listen_port,
			users: map(users, (u) => {
				let c = { name: u.name || u.id, uuid: u.uuid || '' };
				if (srv.flow && (srv.transport || 'tcp') == 'tcp')
					c.flow = srv.flow;
				return c;
			})
		};
		let tls = singbox_tls_for(srv, 'reality');
		if (tls) inbound.tls = tls;
		let tr = singbox_transport_for(srv);
		if (tr) inbound.transport = tr;
	}
	else if (srv.protocol == 'vmess') {
		inbound = {
			type: 'vmess', tag, listen, listen_port,
			users: map(users, (u) => ({ name: u.name || u.id, uuid: u.uuid || '', alterId: 0 }))
		};
		let tls = singbox_tls_for(srv, 'tls');
		if (tls) inbound.tls = tls;
		let tr = singbox_transport_for(srv);
		if (tr) inbound.transport = tr;
	}
	else if (srv.protocol == 'trojan') {
		inbound = {
			type: 'trojan', tag, listen, listen_port,
			users: map(users, (u) => ({ name: u.name || u.id, password: u.password || '' })),
			tls: singbox_tls_for(srv, 'tls')
		};
		let tr = singbox_transport_for(srv);
		if (tr) inbound.transport = tr;
	}
	else if (srv.protocol == 'shadowsocks') {
		let method = srv.method || '2022-blake3-aes-128-gcm';
		let is_multi = (length(users) > 0 && trim(srv.password || '') != '') || length(users) > 1;
		if (method == '2022-blake3-chacha20-poly1305' && is_multi)
			return { error: 'Shadowsocks 2022 multi-user mode only supports 2022-blake3-aes-128-gcm and 2022-blake3-aes-256-gcm; clear assigned clients or select an AES-GCM cipher' };
		let pass = trim(srv.password || '') != '' ? srv.password : (length(users) ? (users[0].password || '') : '');
		inbound = {
			type: 'shadowsocks', tag, listen, listen_port,
			method,
			password: pass
		};
		if (length(users) > 0 && match(method, /^2022-/) && trim(srv.password || '') != '') {
			inbound.users = map(users, (u) => ({ name: u.name || u.id, password: u.password || '' }));
		}
		else if (length(users) > 1 && match(method, /^2022-/)) {
			inbound.users = map(users, (u) => ({ name: u.name || u.id, password: u.password || '' }));
		}
	}
	else if (srv.protocol == 'tuic') {
		let alpn = split_csv(srv.alpn);
		inbound = {
			type: 'tuic', tag, listen, listen_port,
			users: map(users, (u) => ({ name: u.name || u.id, uuid: u.uuid || '', password: u.password || '' })),
			congestion_control: srv.congestion_control || 'bbr',
			tls: {
				enabled: true,
				alpn: length(alpn) ? alpn : [ 'h3' ],
				certificate_path: srv.tls_cert || DEFAULT_CERT,
				key_path: srv.tls_key || '/etc/breakfree/server.key'
			}
		};
		if (srv.tuic_zero_rtt == '1')
			inbound.zero_rtt_handshake = true;
		if (trim(srv.tuic_heartbeat || '') != '')
			inbound.heartbeat = match(trim(srv.tuic_heartbeat), /^[0-9]+$/) ? `${trim(srv.tuic_heartbeat)}s` : trim(srv.tuic_heartbeat);
	}
	else if (srv.protocol == 'socks' || srv.protocol == 'http' || srv.protocol == 'mixed') {
		let assigned = filter(arr(srv.users), (id) => trim(id || '') != '');
		let auth_users = filter(map(users, (u) => (u.name && u.password) ? { username: u.name, password: u.password } : null), (x) => x != null);
		if (length(assigned) > 0 && length(auth_users) == 0)
			return { error: `${uc(srv.protocol)} server has assigned client(s) that are missing or lack passwords; fix client assignment or clear clients` };
		inbound = { type: srv.protocol, tag, listen, listen_port };
		if (length(auth_users))
			inbound.users = auth_users;
	}
	else {
		return { error: `unsupported inbound protocol "${srv.protocol}"` };
	}

	if (inbound && srv.json_mode == 'extra' && core_mod)
		inbound = core_mod.apply_json_override(inbound, srv, true, 'inbound', warnings);

	let outbounds = [ { type: 'direct', tag: 'direct' } ];
	let endpoints = [];
	let final_out = 'direct';
	let need_dns = false;
	let added_tags = { direct: true };
	let sb_node_hosts = [];
	let sb_node_host_seen = {};
	let collect_sb_host = (node_obj) => {
		let nh = lc(trim(core_mod.effective_node_host(node_obj) || ''));
		if (nh != '' && !match(nh, /^[0-9.]+$/) && index(nh, ':') < 0 && !sb_node_host_seen[nh]) {
			sb_node_host_seen[nh] = true;
			push(sb_node_hosts, nh);
		}
	};
	let add_sb_node_with_detour = (target_node) => {
		collect_sb_host(target_node);
		let obj = core_mod.singbox_outbound(target_node, opts.caps, warnings, opts.node_map);
		if (!added_tags[obj.tag]) {
			added_tags[obj.tag] = true;
			if (obj.type == 'wireguard') push(endpoints, obj);
			else unshift(outbounds, obj);
		}
		if (target_node.detour && target_node.detour != target_node.id && opts.node_map?.[target_node.detour]) {
			collect_sb_host(opts.node_map[target_node.detour]);
			let par = core_mod.singbox_outbound(opts.node_map[target_node.detour], opts.caps, warnings, opts.node_map);
			if (!added_tags[par.tag]) {
				added_tags[par.tag] = true;
				if (par.type == 'wireguard') push(endpoints, par);
				else push(outbounds, par);
			}
		}
		need_dns = true;
		return obj.tag;
	};

	if (srv.outbound_mode == 'breakfree') {
		let sport = +(opts.socks_port || 1080);
		unshift(outbounds, { type: 'socks', tag: 'breakfree-local', server: '127.0.0.1', server_port: sport, version: '5' });
		final_out = 'breakfree-local';
	}
	else if (srv.outbound_mode == 'node') {
		let ifn = (core_mod && srv.outbound_node) ? core_mod.parse_iface_dest(srv.outbound_node) : null;
		let bid = (core_mod && srv.outbound_node) ? core_mod.parse_bal_dest(srv.outbound_node) : null;
		if (ifn) {
			let itag = core_mod.iface_tag(ifn);
			unshift(outbounds, { type: 'direct', tag: itag, bind_interface: ifn, routing_mark: core_mod.CORE_MARK });
			final_out = itag;
		}
		else if (bid && opts.bal_map?.[bid]) {
			let bal = opts.bal_map[bid];
			let raw_m = (type(bal.member) == 'array') ? bal.member : (bal.member ? [ bal.member ] : []);
			let members = [];
			for (let m in raw_m) {
				let mif = core_mod.parse_iface_dest(m);
				if (mif) {
					let itag = core_mod.iface_tag(mif);
					if (!added_tags[itag]) {
						added_tags[itag] = true;
						unshift(outbounds, { type: 'direct', tag: itag, bind_interface: mif, routing_mark: core_mod.CORE_MARK });
					}
					push(members, itag);
				}
				else if (opts.node_map?.[m] && core_mod.node_required_core(opts.node_map[m]) != 'xray') {
					push(members, add_sb_node_with_detour(opts.node_map[m]));
				}
			}
			if (!length(members))
				return { error: `balancer "${bal.name || bid}" has no compatible enabled members for sing-box` };
			let btag = `bal_${bid}`;
			let interval = +(bal.interval || 180);
			if (interval < 30) interval = 30;
			let tolerance = (bal.strategy == 'failover') ? 10000 : +(bal.tolerance || 50);
			unshift(outbounds, {
				type: 'urltest',
				tag: btag,
				outbounds: members,
				url: trim(bal.test_url || '') != '' ? trim(bal.test_url) : 'https://www.gstatic.com/generate_204',
				interval: `${interval}s`,
				tolerance,
				interrupt_exist_connections: false
			});
			final_out = btag;
			need_dns = true;
		}
		else {
			let target_node = srv.outbound_node ? opts.node_map?.[srv.outbound_node] : null;
			if (!target_node || !core_mod)
				return { error: `configured outbound destination "${srv.outbound_node || ''}" is missing or disabled` };
			final_out = add_sb_node_with_detour(target_node);
		}
	}

	let rules = [];
	let block_lan = (srv.accept_lan != '1');
	if (block_lan) {
		push(rules, { domain: [ 'localhost' ], domain_suffix: [ 'localhost', 'lan', 'home.arpa', 'local' ], action: 'reject' });
		push(rules, { domain_regex: [ '^[^.]+\\.?$' ], action: 'reject' });
		push(rules, { action: 'resolve' });
		push(rules, { ip_is_private: true, action: 'reject' });
		push(rules, { ip_cidr: blocked_lan_cidrs(opts), action: 'reject' });
	}

	let doc = {
		log: { disabled: srv.log_level == 'none', level },
		inbounds: inbound ? [ inbound ] : [],
		outbounds,
		route: { rules, final: final_out }
	};
	if (need_dns || block_lan) {
		let lh = opts.dnscrypt_listen?.host || '127.0.0.1';
		let lp = +(opts.dnscrypt_listen?.port || 5353);
		// Keep tag "dns-local" as the non-detoured local bootstrap resolver (matching core.uc's
		// per-outbound domain_resolver: { server: "dns-local" }) so dialing domain-addressed nodes,
		// balancers, detour parents, and WireGuard endpoints never loops back through detoured DoH.
		// Route client destination lookups via "dns-doh" (DoH detoured through final_out).
		let use_doh = (block_lan && final_out != 'direct');
		let sb_dns_srvs = [
			{ tag: 'dns-lan', type: 'udp', server: '127.0.0.1', server_port: 53 },
			{ tag: 'dns-local', type: 'udp', server: lh, server_port: lp }
		];
		let sb_dns_rules = [
			{ domain: [ 'localhost' ], domain_suffix: [ 'localhost', 'lan', 'home.arpa', 'local' ], server: 'dns-lan' }
		];
		if (use_doh) {
			push(sb_dns_srvs, { tag: 'dns-doh', type: 'https', server: '1.1.1.1', server_port: 443, path: '/dns-query', detour: final_out });
			if (length(sb_node_hosts))
				push(sb_dns_rules, { domain: sb_node_hosts, server: 'dns-local' });
		}
		doc.dns = {
			servers: sb_dns_srvs,
			rules: sb_dns_rules,
			final: use_doh ? 'dns-doh' : 'dns-local'
		};
		doc.route.default_domain_resolver = 'dns-local';
	}
	if (length(endpoints))
		doc.endpoints = endpoints;

	return { core: 'sing-box', warnings, effective: inbound, config: doc };
}

function resolve_server_core(srv, caps) {
	let core = srv.core || 'auto';
	let has_sec_tr = (srv.protocol in [ 'vless', 'vmess', 'trojan' ]);
	let eff_sec = srv.security || (srv.protocol == 'vless' ? 'reality' : 'tls');
	let is_reality = ((srv.protocol in [ 'vless', 'trojan' ]) && eff_sec == 'reality');
	let needs_xray = (
		(has_sec_tr && srv.transport == 'xhttp') ||
		(srv.protocol == 'vless' && trim(srv.vless_decryption || '') != '') ||
		(is_reality && trim(srv.reality_mldsa65_seed || '') != '')
	);
	if (needs_xray && srv.json_mode != 'custom')
		core = 'xray';
	else if ((srv.protocol == 'tuic' || srv.protocol == 'mixed') && srv.json_mode != 'custom')
		core = 'sing-box';

	if (core == 'auto')
		core = caps?.['sing-box']?.installed ? 'sing-box' : (caps?.xray?.installed ? 'xray' : null);
	return core;
}

function generate_server(srv, users_map, caps, opts) {
	opts = { ...(opts || {}), caps: opts?.caps || caps };
	let users = server_users(srv, users_map);
	let core = resolve_server_core(srv, caps);
	if (!core || !caps[core]?.installed)
		return { error: `required proxy core (${core || 'xray/sing-box'}) is not installed` };

	let pass_opts = { ...opts, caps };
	let res = (core == 'xray')
		? generate_xray_server(srv, users, pass_opts)
		: generate_singbox_server(srv, users, pass_opts);
	let pass_users = filter(users, (u) => u.name && u.password);
	if (!res.error && srv.firewall_allow == '1' && (srv.protocol in [ 'socks', 'http', 'mixed' ]) && length(pass_users) == 0) {
		res.warnings ??= [];
		push(res.warnings, {
			code: 'server_open_wan_noauth',
			server: srv.id,
			message: `Server "${srv.name || srv.id}" (${uc(srv.protocol)}) is open to WAN without authentication users; add at least one user or disable Open WAN port.`
		});
	}
	return res;
}

// Pin of the first certificate in the file: in a chain file this is the server's own one.
function cert_pin_sha256(cert_path) {
	let pem = fs.readfile(cert_path || DEFAULT_CERT) || '';
	let head = '-----BEGIN CERTIFICATE-----';
	let from = index(pem, head);
	if (from < 0) return null;
	let body = substr(pem, from + length(head));
	let to = index(body, '-----END CERTIFICATE-----');
	if (to < 0) return null;
	let b64 = replace(substr(body, 0, to), /[ \t\r\n]/g, '');
	let der = b64dec(b64);
	if (!der) return null;
	let tmp = `/tmp/.breakfree-pin-${fs.readlink('/proc/self') || time()}.der`;
	fs.writefile(tmp, der);
	let p = fs.popen(`sha256sum '${tmp}' 2>/dev/null | awk '{print $1}'`, 'r');
	let out = p ? trim(p.read('all') ?? '') : '';
	if (p) p.close();
	fs.unlink(tmp);
	return match(out, /^[0-9a-f]{64}$/) ? out : null;
}

// Derive X25519 public key from a REALITY private key without exposing the private key.
function derive_reality_pubkey(priv_key, caps) {
	let pk = trim(priv_key || '');
	if (pk == '' || !match(pk, /^[A-Za-z0-9+/_=-]+$/))
		return null;
	if (caps?.xray?.installed) {
		let p = fs.popen(`${caps.xray.bin} x25519 -i '${pk}' 2>/dev/null`, 'r');
		let out = p ? (p.read('all') ?? '') : '';
		if (p) p.close();
		let m = match(out, /(Public[ \t]*key|Password([ \t]*\(PublicKey\))?):[ \t]*([^ \t\r\n]+)/i);
		if (m) return m[3];
	}
	return null;
}

return {
	check_reality_dest, resolve_server_core, generate_server, cert_pin_sha256, derive_reality_pubkey, dest_host
};
