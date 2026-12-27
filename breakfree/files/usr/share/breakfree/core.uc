// Proxy core capability detection, JSON config generation (xray-core & sing-box),
// deep-merge JSON overrides, Device ACL routing, and share-link parsing for breakfree.

'use strict';

import * as fs from 'fs';

const RUN = getenv('BREAKFREE_RUN') || '/var/run/breakfree';
const CORES_FILE = `${RUN}/cores.json`;
const CORE_MARK = 255;
const DIRECT_MARK = 254;
const DEFAULT_PROBE_URL = 'https://www.gstatic.com/generate_204';

function has_kernel_ipv6() {
	return fs.stat('/proc/net/if_inet6') != null;
}

function run_cmd(cmd) {
	let p = fs.popen(cmd, 'r');
	if (!p)
		return { code: -1, out: '' };
	let out = p.read('all') ?? '';
	let code = p.close();
	return { code, out };
}

function find_bin(candidates) {
	for (let b in candidates) {
		let st = fs.stat(b);
		if (st && st.type == 'file' && (st.perm.user_exec || st.perm.group_exec || st.perm.other_exec))
			return b;
	}
	return null;
}

let _cores_cache = { stamp: null, res: null };

function detect_cores() {
	let xray_bin = find_bin([ '/usr/bin/xray', '/usr/local/bin/xray' ]);
	let sb_bin = find_bin([ '/usr/bin/sing-box', '/usr/local/bin/sing-box' ]);
	let xst = xray_bin ? fs.stat(xray_bin) : null;
	let sbst = sb_bin ? fs.stat(sb_bin) : null;
	let key = (bin, st) => bin ? `${bin}:${st?.inode}:${st?.size}:${st?.mtime}:${st?.ctime}` : '';
	let stamp = `${key(xray_bin, xst)}|${key(sb_bin, sbst)}`;
	if (_cores_cache.stamp == stamp && _cores_cache.res)
		return _cores_cache.res;
	// Starting both engines only to ask for their versions takes longer than everything else in most runs
	let saved = null;
	try { saved = json(fs.readfile(CORES_FILE)); } catch (e) {}
	if (saved?.stamp == stamp && type(saved.res) == 'object') {
		_cores_cache = saved;
		return saved.res;
	}

	let res = {
		xray: { installed: false, bin: null, version: null },
		'sing-box': { installed: false, bin: null, version: null, naive_outbound: false, tags: [] }
	};

	if (xray_bin) {
		res.xray.installed = true;
		res.xray.bin = xray_bin;
		let r = run_cmd(`${xray_bin} version 2>/dev/null`);
		let m = match(r.out, /Xray[ \t]+([0-9]+\.[0-9]+\.[0-9]+[^ \t\r\n]*)/);
		res.xray.version = m ? m[1] : 'unknown';
	}

	if (sb_bin) {
		res['sing-box'].installed = true;
		res['sing-box'].bin = sb_bin;
		let r = run_cmd(`${sb_bin} version 2>/dev/null`);
		let mv = match(r.out, /sing-box version[ \t]+([^ \t\r\n]+)/);
		res['sing-box'].version = mv ? mv[1] : 'unknown';
		let mt = match(r.out, /Tags:[ \t]*([^\r\n]+)/);
		if (mt) {
			let tags = filter(map(split(mt[1], ','), (t) => trim(t)), (t) => t != '');
			res['sing-box'].tags = tags;
			res['sing-box'].naive_outbound = ('with_naive_outbound' in tags);
		}
	}

	// Not the answer of a program that could not run, or that was replaced a moment ago
	if (max(xst?.ctime || 0, sbst?.ctime || 0) > time() - 2 || res.xray.version == 'unknown' || res['sing-box'].version == 'unknown')
		return res;
	_cores_cache = { stamp, res };
	if (fs.stat(RUN)) {
		let tmp = `${CORES_FILE}.${fs.readlink('/proc/self')}.tmp`;
		if (!fs.writefile(tmp, sprintf('%J', _cores_cache)) || !fs.rename(tmp, CORES_FILE)) fs.unlink(tmp);
	}
	return res;
}

const BRIDGE_BASE_PORT = 18100;

function to_arr(v) {
	if (type(v) == 'array') return [ ...v ];
	if (type(v) == 'string' && trim(v) != '') return [ v ];
	return [];
}

function parse_iface_dest(dest) {
	if (type(dest) != 'string' || substr(dest, 0, 6) != 'iface:')
		return null;
	let name = trim(substr(dest, 6));
	return match(name, /^[A-Za-z0-9_.-]{1,15}$/) ? name : null;
}

function iface_tag(ifname) {
	return 'iface_' + replace(ifname, /[^A-Za-z0-9_]/g, '_');
}

function parse_bal_dest(dest) {
	if (type(dest) != 'string' || substr(dest, 0, 4) != 'bal:')
		return null;
	let id = trim(substr(dest, 4));
	return match(id, /^[A-Za-z0-9_]+$/) ? id : null;
}

function xray_ver_ge(caps, maj, min, pat) {
	let v = caps?.xray?.version || detect_cores().xray?.version || '';
	let m = match(v, /^([0-9]+)\.([0-9]+)\.([0-9]+)/);
	if (!m) return true;
	let a = +m[1], b = +m[2], c = +m[3];
	if (a != maj) return a > maj;
	if (b != min) return b > min;
	return c >= pat;
}

function xray_use_flat(caps) {
	return xray_ver_ge(caps, 25, 10, 15);
}

function xray_use_settings_multiplex(caps) {
	return xray_ver_ge(caps, 26, 12, 0);
}

// Older versions only log a failed SO_BINDTODEVICE and connect through the main routing table: when the
// tunnel is gone, its traffic would leave with the real address. An unreadable version counts as old.
function xray_binds_or_fails(caps) {
	let v = caps?.xray?.version || detect_cores().xray?.version || '';
	return match(v, /^[0-9]+\.[0-9]+\.[0-9]+/) != null && xray_ver_ge(caps, 26, 10, 21);
}

// Older versions apply customSockopt of a listener only to TCP, some of them even with network "udp"
function xray_udp_custom_sockopt(caps) {
	let v = caps?.xray?.version || detect_cores().xray?.version || '';
	return match(v, /^[0-9]+\.[0-9]+\.[0-9]+/) != null && xray_ver_ge(caps, 26, 9, 9);
}

function xray_socks_outbound_settings(addr, port, user, pass, caps) {
	if (xray_use_flat(caps)) {
		let s = { address: addr, port: +port };
		if (user) {
			s.user = user;
			s.pass = pass || '';
		}
		return s;
	}
	let srv = { address: addr, port: +port };
	if (user)
		srv.users = [ { user, pass: pass || '' } ];
	return { servers: [ srv ] };
}

// The local SOCKS5 server of an AmneziaWG tunnel (see awg.uc). Without a running tunnel it is a port where
// nothing listens: connections fail instead of going out some other way.
function awg_local(node) {
	return (node.protocol == 'amneziawg') ? (node.awg ?? { port: 9, user: '-', pass: '-' }) : null;
}

// A node that must go through another one, which is off, deleted, or needs an engine that is not there. It
// must not connect directly: its server would see the address of the router.
function detour_lost(node, node_map, warnings) {
	if (!node.detour || node.detour == node.id || node_map[node.detour] || (node.json_mode == 'custom' && trim(node.custom_json || '') != ''))
		return false;
	if (warnings)
		push(warnings, {
			code: 'detour_missing',
			node: node.id,
			params: { node: node.name || node.id },
			message: `Node "${node.name || node.id}" is blocked: the node it goes through is off or was deleted.`
		});
	return true;
}

function is_private_ip(host) {
	let h = lc(trim(host || ''));
	if (match(h, /^(10\.|127\.|192\.168\.|169\.254\.)/))
		return true;
	let m172 = match(h, /^172\.([0-9]+)\./);
	if (m172 && +m172[1] >= 16 && +m172[1] <= 31)
		return true;
	let m100 = match(h, /^100\.([0-9]+)\./);
	if (m100 && +m100[1] >= 64 && +m100[1] <= 127)
		return true;
	if (h == '::1' || match(h, /^(fc|fd|fe[89ab])[0-9a-f]{2}:/))
		return true;
	return false;
}

// Xray since 26.7.11 refuses its whole config because of one such node. Its own list of local names is longer:
// a name missing here only sends the node to sing-box.
function xray_refuses_plain(n, caps) {
	if (!(n.protocol in [ 'vless', 'trojan' ]) || n.security != 'none' || trim(n.vless_encryption || '') != '')
		return false;
	if (n.json_mode == 'custom' && trim(n.custom_json || '') != '')
		return false;
	let h = lc(trim(n.address || ''));
	if (is_private_ip(h) && !match(h, /^100\./))
		return false;
	if (match(h, /^[a-z0-9-]+$/) || match(h, /\.(lan|local|localhost|internal|home\.arpa)$/))
		return false;
	return xray_ver_ge(caps, 26, 7, 11);
}

function node_required_core(n, caps) {
	if (!n || n.protocol == 'amneziawg') return 'either';
	if (xray_refuses_plain(n, caps)) return 'sing-box';
	if (n.core == 'sing-box') return 'sing-box';
	if (n.core == 'xray') return 'xray';
	if (n.json_mode == 'custom' && trim(n.custom_json || '') != '') {
		try {
			let j = json(n.custom_json);
			if (type(j) == 'object') {
				if (type(j.protocol) == 'string' && j.protocol != '') return 'xray';
				if (type(j.type) == 'string' && j.type != '') return 'sing-box';
			}
		}
		catch (e) {}
		return 'either';
	}
	if (n.protocol in [ 'naive', 'tuic', 'anytls' ])
		return 'sing-box';
	if (n.protocol == 'hysteria2' && !xray_ver_ge(caps, 26, 2, 0))
		return 'sing-box';
	if (n.protocol == 'shadowsocks' && (n.udp_over_tcp == '1' || trim(n.ss_plugin || '') != '' || n.method == 'none'))
		return 'sing-box';
	if (n.transport == 'xhttp' || trim(n.vless_encryption || '') != '' || trim(n.reality_pqv || '') != '')
		return 'xray';
	if (trim(n.ech_config || '') != '' && match(trim(n.ech_config), /:\/\//))
		return 'xray';
	return 'either';
}

function active_node_ids(cfg) {
	let enabled_map = {};
	for (let n in (cfg.nodes || []))
		if (n.enabled == '1')
			enabled_map[n.id] = n;

	let bal_map = {};
	for (let b in (cfg.balancers || []))
		if (b.enabled != '0')
			bal_map[b.id] = b;

	let needed = {};
	let add_node = (id) => {
		if (!id || !enabled_map[id] || needed[id])
			return;
		needed[id] = true;
		let cur = enabled_map[id];
		let seen = { [id]: true };
		while (cur && cur.detour && cur.detour != '' && enabled_map[cur.detour] && !seen[cur.detour]) {
			seen[cur.detour] = true;
			needed[cur.detour] = true;
			cur = enabled_map[cur.detour];
		}
	};

	let add_dest = (dest) => {
		if (!dest || dest == '') return;
		if (parse_iface_dest(dest)) return;
		let bid = parse_bal_dest(dest);
		if (bid) {
			let b = bal_map[bid];
			if (!b) return;
			for (let m in to_arr(b.member)) {
				if (parse_iface_dest(m) || parse_bal_dest(m)) continue;
				add_node(m);
			}
			return;
		}
		add_node(dest);
	};

	let def_node = cfg.profile?.default_node || '';
	if (def_node != '')
		add_dest(def_node);

	for (let r in (cfg.rules || [])) {
		if (r.enabled != '1' || r.action != 'proxy') continue;
		if (r.profile && r.profile != '' && r.profile != cfg.profile?.id) continue;
		add_dest((r.node && r.node != '') ? r.node : def_node);
	}
	for (let a in (cfg.acls || [])) {
		if (a.enabled != '1' || a.action != 'proxy') continue;
		add_dest((a.node && a.node != '') ? a.node : def_node);
	}

	let ordered = [];
	for (let n in (cfg.nodes || []))
		if (needed[n.id])
			push(ordered, n.id);
	return ordered;
}

function active_balancer_set(cfg) {
	let needed = {};
	let add_dest = (dest) => {
		let bid = parse_bal_dest(dest);
		if (bid) needed[bid] = true;
	};
	let def_node = cfg.profile?.default_node || '';
	if (def_node != '')
		add_dest(def_node);
	for (let r in (cfg.rules || [])) {
		if (r.enabled != '1' || r.action != 'proxy') continue;
		if (r.profile && r.profile != '' && r.profile != cfg.profile?.id) continue;
		add_dest((r.node && r.node != '') ? r.node : def_node);
	}
	for (let a in (cfg.acls || [])) {
		if (a.enabled != '1' || a.action != 'proxy') continue;
		add_dest((a.node && a.node != '') ? a.node : def_node);
	}
	return needed;
}

function collect_referenced_ifaces(cfg) {
	let set = {};
	let list = [];
	let add = (dest) => {
		let ifn = parse_iface_dest(dest);
		if (ifn && !set[ifn]) {
			set[ifn] = true;
			push(list, ifn);
		}
	};
	add(cfg.profile?.default_node);
	for (let r in (cfg.rules || []))
		if (r.enabled == '1' && r.action == 'proxy')
			add(r.node);
	for (let a in (cfg.acls || []))
		if (a.enabled == '1' && a.action == 'proxy')
			add(a.node);
	for (let b in (cfg.balancers || []))
		if (b.enabled != '0')
			for (let m in to_arr(b.member))
				add(m);
	return list;
}

function plan_engines(preferred, cfg, caps) {
	let enabled_map = {};
	for (let n in (cfg.nodes || []))
		if (n.enabled == '1')
			enabled_map[n.id] = n;

	let act_ids = active_node_ids(cfg);
	let xray_only = [];
	let sb_only = [];
	for (let nid in act_ids) {
		let req = node_required_core(enabled_map[nid], caps);
		if (req == 'xray') push(xray_only, nid);
		else if (req == 'sing-box') push(sb_only, nid);
	}

	let main_core = null;
	if (preferred == 'xray') {
		main_core = caps.xray.installed ? 'xray' : null;
	}
	else if (preferred == 'sing-box') {
		main_core = caps['sing-box'].installed ? 'sing-box' : null;
	}
	else {
		if (length(sb_only) > 0 && length(xray_only) == 0)
			main_core = caps['sing-box'].installed ? 'sing-box' : (caps.xray.installed ? 'xray' : null);
		else if (length(xray_only) > 0 && length(sb_only) == 0)
			main_core = caps.xray.installed ? 'xray' : (caps['sing-box'].installed ? 'sing-box' : null);
		else if (caps.xray.installed)
			main_core = 'xray';
		else if (caps['sing-box'].installed)
			main_core = 'sing-box';
	}

	if (!main_core) {
		return {
			main_core: null,
			bridge_core: null,
			missing_bridge_core: false,
			active_nodes: act_ids,
			bridge_active_nodes: [],
			bridge_nodes: [],
			bridge_ports: {}
		};
	}

	let other_core = (main_core == 'xray') ? 'sing-box' : 'xray';
	let bridge_active = [];
	for (let nid in act_ids) {
		if (node_required_core(enabled_map[nid], caps) == other_core)
			push(bridge_active, nid);
	}

	let bridge_core = null;
	let missing_bridge_core = false;
	let bridge_nodes = [];
	let bridge_ports = {};

	if (length(bridge_active) > 0) {
		bridge_core = other_core;
		missing_bridge_core = !caps[other_core]?.installed;
		let bset = {};
		for (let i = 0; i < length(bridge_active); i++) {
			let nid = bridge_active[i];
			bridge_ports[nid] = BRIDGE_BASE_PORT + i;
			bset[nid] = true;
			let cur = enabled_map[nid];
			let seen = { [nid]: true };
			while (cur && cur.detour && cur.detour != '' && enabled_map[cur.detour] && !seen[cur.detour]) {
				seen[cur.detour] = true;
				bset[cur.detour] = true;
				cur = enabled_map[cur.detour];
			}
		}
		for (let n in (cfg.nodes || []))
			if (bset[n.id])
				push(bridge_nodes, n.id);
	}

	return {
		main_core,
		bridge_core,
		missing_bridge_core,
		active_nodes: act_ids,
		bridge_active_nodes: bridge_active,
		bridge_nodes,
		bridge_ports
	};
}

function effective_node_host(node) {
	let addr = trim(node?.address || '');
	if (addr != '')
		return addr;
	if (node?.json_mode == 'custom' && trim(node?.custom_json || '') != '') {
		try {
			let j = json(node.custom_json);
			if (type(j) == 'object') {
				let h = j.server || j.settings?.address || j.settings?.vnext?.[0]?.address || j.settings?.servers?.[0]?.address || j.peers?.[0]?.address || '';
				if (type(h) == 'string' && trim(h) != '')
					return trim(h);
			}
		}
		catch (e) {}
	}
	return '';
}

function split_csv(val) {
	if (type(val) == 'array')
		return filter(map(val, (x) => trim(x)), (x) => x != '');
	if (type(val) != 'string' || trim(val) == '')
		return [];
	return filter(map(split(val, /[ \t\r\n,]+/), (x) => trim(x)), (x) => x != '');
}

const SNIFF_PROTOS = [ 'http', 'tls', 'quic', 'bittorrent' ];

function parse_sniff_protocols(val) {
	let items = split_csv(val);
	let out = [];
	for (let p in items) {
		let l = lc(p);
		if ((l in SNIFF_PROTOS) && !(l in out))
			push(out, l);
	}
	return out;
}

// Recursive object deep merge; arrays and scalars replace target values.
function deep_merge(base, patch) {
	if (type(base) != 'object' || type(patch) != 'object')
		return patch;
	let out = { ...base };
	for (let k, v in patch) {
		if (type(v) == 'object' && type(out[k]) == 'object')
			out[k] = deep_merge(out[k], v);
		else
			out[k] = v;
	}
	return out;
}

// Apply Extra JSON (deep-merge) or Custom JSON (full replace) while keeping managed tag & bypass mark.
function apply_json_override(base_obj, item, is_singbox, kind, warnings) {
	let mode = item.json_mode || 'form';
	let raw = trim(item.custom_json || '');
	if (mode == 'form' || raw == '')
		return base_obj;

	let parsed = null;
	try {
		parsed = json(raw);
	}
	catch (e) {
		push(warnings, {
			code: 'invalid_custom_json',
			item: item.id,
			message: `${kind == 'inbound' ? 'Server' : 'Node'} "${item.name || item.id}" has invalid JSON configuration (${e}); falling back to form fields.`
		});
		return base_obj;
	}

	if (type(parsed) != 'object') {
		push(warnings, {
			code: 'invalid_custom_json',
			item: item.id,
			message: `${kind == 'inbound' ? 'Server' : 'Node'} "${item.name || item.id}" JSON configuration must be a JSON object.`
		});
		return base_obj;
	}

	let res = (mode == 'custom') ? { ...parsed } : deep_merge(base_obj, parsed);
	res.tag = base_obj.tag;

	if (kind == 'outbound') {
		if (is_singbox) {
			if (!res.detour)
				res.routing_mark = CORE_MARK;
			else
				delete res.routing_mark;
		}
		else {
			res.streamSettings ??= {};
			res.streamSettings.sockopt ??= {};
			if (!res.streamSettings.sockopt.dialerProxy)
				res.streamSettings.sockopt.mark = CORE_MARK;
		}
	}
	return res;
}

function parse_reserved_bytes(val) {
	let parts = split_csv(val);
	if (length(parts) != 3)
		return null;
	let nums = [];
	for (let p in parts) {
		if (!match(p, /^[0-9]+$/))
			return null;
		let n = +p;
		if (n < 0 || n > 255)
			return null;
		push(nums, n);
	}
	return nums;
}

function format_sb_port_ranges(spec) {
	let parts = split_csv(spec);
	let out = [];
	for (let p in parts) {
		let m = match(p, /^([0-9]+)([-:]([0-9]+))?$/);
		if (!m) continue;
		push(out, m[3] ? `${m[1]}:${m[3]}` : `${m[1]}:${m[1]}`);
	}
	return out;
}

function format_duration(val, fallback) {
	let s = trim(`${val ?? ''}`);
	if (s == '')
		return fallback;
	if (match(s, /^[0-9]+$/))
		return `${s}s`;
	return s;
}

function normalize_cidr(ip) {
	let s = trim(ip || '');
	if (s == '') return null;
	if (index(s, '/') >= 0) return s;
	return index(s, ':') >= 0 ? `${s}/128` : `${s}/32`;
}

function parse_source_ips(raw, match_mod, as_cidr) {
	let out = [];
	let seen = {};
	for (let item in to_arr(raw)) {
		for (let tok in split(sprintf('%s', item ?? ''), /[, \t\r\n]+/)) {
			let s = lc(trim(tok));
			if (s == '' || !match_mod.is_ip_or_cidr(s))
				continue;
			let val = s;
			if (as_cidr && index(val, '/') < 0)
				val = (index(val, ':') >= 0) ? `${val}/128` : `${val}/32`;
			if (!seen[val]) {
				seen[val] = true;
				push(out, val);
			}
		}
	}
	return out;
}

// Parse entries of a rule (including attached remote_list files) into core match lists.
function rule_matchers(rule, match_mod, list_entries_map, unknown_geosite_tags) {
	let out = {
		domains_xray: [],
		ips_xray: [],
		sb_domain: [],
		sb_domain_suffix: [],
		sb_domain_keyword: [],
		sb_geosite: [],
		sb_geoip: [],
		sb_ip_cidr: []
	};

	let entries = map(to_arr(rule.entry), (raw) => match_mod.classify(raw));
	for (let lid in to_arr(rule.remote_list)) {
		let extra = list_entries_map?.[lid];
		if (type(extra) == 'array')
			for (let e in extra)
				push(entries, match_mod.classify_list_line(e));
	}

	for (let c in entries) {
		if (c.kind == 'domain') {
			push(out.domains_xray, `domain:${c.value}`);
			push(out.sb_domain_suffix, c.value);
		}
		else if (c.kind == 'full') {
			push(out.domains_xray, `full:${c.value}`);
			push(out.sb_domain, c.value);
		}
		else if (c.kind == 'substr') {
			push(out.domains_xray, c.value);
			push(out.sb_domain_keyword, c.value);
		}
		else if (c.kind == 'geosite') {
			if (unknown_geosite_tags && unknown_geosite_tags[lc(c.tag)])
				continue;
			push(out.domains_xray, `geosite:${c.tag}`);
			push(out.sb_geosite, c.tag);
		}
		else if (c.kind == 'geoip') {
			push(out.ips_xray, `geoip:${c.tag}`);
			push(out.sb_geoip, c.tag);
		}
		else if (c.kind == 'cidr' || c.kind == 'ip') {
			push(out.ips_xray, c.value);
			push(out.sb_ip_cidr, normalize_cidr(c.value));
		}
		else if (c.kind == 'raw') {
			let mwild = match(lc(c.value || c.dnscrypt || ''), /^\*\.([a-z0-9._-]+)$/);
			if (mwild && match_mod.is_domain(mwild[1])) {
				push(out.domains_xray, `domain:${mwild[1]}`);
				push(out.sb_domain_suffix, mwild[1]);
			}
		}
	}
	return out;
}

// Xray leaves the receive buffer of its UDP listeners at rmem_default (208 KB), and a burst of game, call or
// QUIC packets overflows it. The kernel caps the value at rmem_max and then doubles it.
// The numbers are socket constants of the CPU family. A wrong one makes Xray skip the options after it,
// IP_TRANSPARENT too, and `xray run -test` does not notice: an unknown CPU gets no option at all.
function udp_rcvbuf_sockopt(machine, mem_kb) {
	let level, opt;
	if (match(machine || '', /^(x86_64|i[3-6]86|aarch64|arm|riscv64)/)) {
		level = '1'; opt = '8';
	}
	else if (match(machine || '', /^mips/)) {
		level = '65535'; opt = '4098';
	}
	else {
		return null;
	}
	return {
		system: 'linux', network: 'udp', type: 'int', level, opt,
		value: (mem_kb > 0 && mem_kb <= 196608) ? '524288' : '1048576'
	};
}

// --- UDP session separation ---
// Xray and sing-box key a TProxy UDP session by client source address:port only: the first packet
// picks the outbound and later packets to other destinations reuse it. An app that talks to a direct
// and a proxied address from one socket would send the proxied packets out direct, and a blocked
// address could reuse a proxied session. nftables therefore sends direct, proxied and blocked UDP and
// the FakeDNS pool to different listeners, each with its own session table.

function udp_steer_listeners(g) {
	let base = +(g.tproxy_port || 12345);
	return [
		{ tag: 'tproxy-udp-proxy', port: +(g.tproxy_udp_proxy_port || base + 1) },
		{ tag: 'tproxy-udp-block', port: +(g.tproxy_udp_block_port || base + 2) },
		{ tag: 'tproxy-udp-fake', port: +(g.tproxy_udp_fake_port || base + 3) }
	];
}

// A MAC-based proxy ACL has its own listener: nftables matches the MAC, but the cores see only source
// addresses, and an address learned earlier can be stale. Ports are assigned in generate.uc.
function acl_listener(g, acl) {
	let port = +(g.tproxy_acl_ports?.[acl.id] || 0);
	return (port && acl.match_type == 'mac') ? { tag: `tproxy-acl-${acl.id}`, port } : null;
}

// Rules written for tproxy-in apply to every TProxy listener.
function extend_tproxy_inbound(rules, key, inbounds) {
	let extra = map(filter(inbounds, (i) => match(i.tag, /^tproxy-(udp|acl)-/)), (i) => i.tag);
	if (!length(extra)) return;
	for (let r in rules)
		if (index(to_arr(r[key]), 'tproxy-in') >= 0)
			r[key] = [ ...to_arr(r[key]), ...extra ];
}

// Read the UDP routing decision back from the generated core config, so nftables cannot disagree with
// the rules the core really has. Returns { classes, final }, in rule order; each class is
// { kind: direct|proxy|block, v4, v6, any_v4, any_v6, ports, src }.
// Rules that need a domain or a sniffed protocol cannot be evaluated in nftables and are left out.
function udp_steer_classes(core_name, config, expand_geoip) {
	let xray = (core_name == 'xray');
	let k = xray
		? { inb: 'inboundTag', src: 'source', ip: 'ip' }
		: { inb: 'inbound', src: 'source_ip_cidr', ip: 'ip_cidr' };
	let known = xray
		? { type: 1, inboundTag: 1, source: 1, ip: 1, port: 1, network: 1, outboundTag: 1, balancerTag: 1 }
		: { inbound: 1, source_ip_cidr: 1, ip_cidr: 1, port: 1, port_range: 1, network: 1, outbound: 1, action: 1 };
	let kind_of = (tag) => (tag == 'direct') ? 'direct' : ((tag == 'block') ? 'block' : 'proxy');
	let classes = [];
	for (let r in ((xray ? config.routing?.rules : config.route?.rules) || [])) {
		let inb = to_arr(r[k.inb]);
		if (length(inb) && index(inb, 'tproxy-in') < 0) continue;
		if (r.network && index(xray ? split(r.network, ',') : to_arr(r.network), 'udp') < 0) continue;
		if (length(filter(keys(r), (x) => !known[x]))) continue;
		let kind = null;
		if (xray) kind = r.balancerTag ? 'proxy' : (r.outboundTag ? kind_of(r.outboundTag) : null);
		else if (r.action == 'reject') kind = 'block';
		else if ((!r.action || r.action == 'route') && r.outbound) kind = kind_of(r.outbound);
		if (!kind) continue;

		let c = { kind, v4: [], v6: [], any_v4: false, any_v6: false, src: map(to_arr(r[k.src]), lc) };
		c.ports = xray
			? replace(`${r.port ?? ''}`, /:/g, '-')
			: join(',', [ ...map(to_arr(r.port), (p) => `${p}`), ...map(to_arr(r.port_range), (p) => replace(p, /:/g, '-')) ]);
		let ips = to_arr(r[k.ip]);
		if (!length(ips)) {
			c.any_v4 = c.any_v6 = true;
		}
		for (let raw in ips) {
			let ip = lc(raw);
			if (substr(ip, 0, 6) == 'geoip:') {
				let e = expand_geoip ? expand_geoip(substr(ip, 6)) : null;
				if (!e || !e.found || e.too_large) continue;
				for (let x in (e.v4 || [])) push(c.v4, x);
				for (let x in (e.v6 || [])) push(c.v6, x);
			}
			else if (substr(ip, 0, 4) == '127.') continue;
			else if (index(ip, ':') >= 0) {
				if (substr(ip, -2) == '/0') c.any_v6 = true;
				else push(c.v6, ip);
			}
			else if (substr(ip, -2) == '/0') c.any_v4 = true;
			else push(c.v4, ip);
		}
		if (!length(c.v4) && !length(c.v6) && !c.any_v4 && !c.any_v6) continue;
		if (c.any_v4 && c.any_v6 && !c.ports && !length(c.src))
			return { classes, final: kind };
		push(classes, c);
	}
	return { classes, final: xray ? 'direct' : kind_of(config.route?.final || 'direct') };
}

// --- xray-core JSON generation ---

function xray_stream_common(node, default_sec, sockopt, warnings) {
	let transport = node.transport || 'tcp';
	let sec = node.security || default_sec || 'tls';
	let alpn = split_csv(node.alpn);
	let stream = {
		network: transport == 'tcp' ? 'raw' : transport,
		security: sec,
		sockopt
	};

	if (sec == 'reality') {
		stream.realitySettings = {
			serverName: node.sni || node.address,
			fingerprint: node.fingerprint || 'chrome',
			publicKey: node.reality_pbk || '',
			shortId: node.reality_sid || ''
		};
		if (trim(node.reality_spx || '') != '')
			stream.realitySettings.spiderX = trim(node.reality_spx);
		if (trim(node.reality_pqv || '') != '')
			stream.realitySettings.mldsa65Verify = trim(node.reality_pqv);
	}
	else if (sec == 'tls') {
		// xray-core 26.2.6+ removed `allowInsecure`; use `pinnedPeerCertSha256` instead
		stream.tlsSettings = {
			serverName: node.sni || node.address,
			fingerprint: node.fingerprint || 'chrome'
		};
		if (length(alpn))
			stream.tlsSettings.alpn = alpn;
		if (trim(node.tls_verify_name || '') != '')
			stream.tlsSettings.verifyPeerCertByName = trim(node.tls_verify_name);
		if (trim(node.ech_config || '') != '')
			stream.tlsSettings.echConfigList = trim(node.ech_config);
		if (node.pin_sha256)
			stream.tlsSettings.pinnedPeerCertSha256 = node.pin_sha256;
		else if (node.insecure == '1' && warnings)
			push(warnings, { code: 'xray_insecure_removed', node: node.id, message: `Node "${node.name || node.id}" has Allow insecure TLS enabled, but xray-core 26.2.6+ removed allowInsecure; set a certificate SHA-256 pin or use sing-box.` });
	}

	if (transport == 'tcp' && node.tcp_header_type == 'http') {
		let hreq = { path: split_csv(node.ws_path || '/') };
		if (trim(node.ws_host || '') != '')
			hreq.headers = { Host: split_csv(node.ws_host) };
		stream.rawSettings = { header: { type: 'http', request: hreq } };
	}
	else if (transport == 'xhttp') {
		stream.xhttpSettings = {
			host: node.xhttp_host || '',
			path: node.xhttp_path || '/',
			mode: node.xhttp_mode || 'auto'
		};
		if (trim(node.xhttp_extra || '') != '') {
			try {
				let ex = json(node.xhttp_extra);
				if (type(ex) == 'object' && ex != null)
					stream.xhttpSettings.extra = ex;
			}
			catch (e) {
				if (warnings) push(warnings, { code: 'invalid_xhttp_extra', node: node.id, message: `Node "${node.name || node.id}" has invalid XHTTP extra JSON; ignoring.` });
			}
		}
	}
	else if (transport == 'ws') {
		let wsp = node.ws_path || '/';
		if (+(node.ws_max_early_data || 0) > 0 && index(wsp, '?ed=') < 0)
			wsp += `${index(wsp, '?') >= 0 ? '&' : '?'}ed=${+node.ws_max_early_data}`;
		stream.wsSettings = {
			path: wsp,
			host: node.ws_host || node.sni || ''
		};
		if (+(node.ws_heartbeat || 0) > 0)
			stream.wsSettings.heartbeatPeriod = +node.ws_heartbeat;
	}
	else if (transport == 'grpc') {
		stream.grpcSettings = {
			serviceName: node.grpc_service || ''
		};
		if (node.grpc_multi_mode == '1')
			stream.grpcSettings.multiMode = true;
		if (trim(node.grpc_authority || '') != '')
			stream.grpcSettings.authority = trim(node.grpc_authority);
		if (+(node.grpc_idle_timeout || 0) > 0)
			stream.grpcSettings.idle_timeout = +node.grpc_idle_timeout;
		if (+(node.grpc_health_timeout || 0) > 0)
			stream.grpcSettings.health_check_timeout = +node.grpc_health_timeout;
		if (+(node.grpc_initial_window || 0) > 0)
			stream.grpcSettings.initial_windows_size = +node.grpc_initial_window;
	}
	else if (transport == 'httpupgrade') {
		stream.httpupgradeSettings = {
			host: node.ws_host || node.sni || '',
			path: node.ws_path || '/'
		};
	}

	return stream;
}

function xray_outbound(node, node_map, warnings, caps) {
	warnings ??= [];
	node_map ??= {};
	let flat = xray_use_flat(caps);
	let use_smux = xray_use_settings_multiplex(caps);
	let tag = `node_${node.id}`;
	let local = awg_local(node);
	if (!local && detour_lost(node, node_map, warnings))
		return { tag, protocol: 'blackhole', settings: {} };
	if (local)
		return { tag, protocol: 'socks', settings: xray_socks_outbound_settings('127.0.0.1', local.port, local.user, local.pass, caps) };
	let sockopt = { mark: CORE_MARK };
	let ds = node.domain_strategy || 'UseIPv4';
	if (ds in [ 'AsIs', 'UseIP', 'UseIPv4', 'UseIPv6', 'UseIPv4v6', 'UseIPv6v4', 'ForceIP', 'ForceIPv4', 'ForceIPv6', 'ForceIPv4v6', 'ForceIPv6v4' ])
		sockopt.domainStrategy = ds;
	if (node.tcp_fast_open == '1')
		sockopt.tcpFastOpen = true;
	if (node.tcp_mptcp == '1')
		sockopt.tcpMptcp = true;
	if (+(node.tcp_keepalive_interval || 0) > 0)
		sockopt.tcpKeepAliveInterval = +node.tcp_keepalive_interval;
	if (+(node.tcp_keepalive_idle || 0) > 0)
		sockopt.tcpKeepAliveIdle = +node.tcp_keepalive_idle;
	if (+(node.tcp_user_timeout || 0) > 0)
		sockopt.tcpUserTimeout = +node.tcp_user_timeout;
	if (trim(node.tcp_congestion || '') != '')
		sockopt.tcpCongestion = trim(node.tcp_congestion);
	if (node.happy_eyeballs == '1') {
		sockopt.happyEyeballs = {
			tryDelayMs: +(node.he_try_delay_ms || 250),
			prioritizeIPv6: node.he_prioritize_ipv6 == '1',
			interleave: +(node.he_interleave || 2),
			maxConcurrentTry: +(node.he_max_concurrent_try || 4)
		};
	}

	if (node.detour && node.detour != node.id && node_map[node.detour]) {
		sockopt.dialerProxy = `node_${node.detour}`;
		delete sockopt.mark;
	}
	else if (node.tls_fragment == '1') {
		sockopt.dialerProxy = 'breakfree-frag';
		delete sockopt.mark;
	}

	if (node.json_mode == 'custom' && trim(node.custom_json || '') != '')
		return apply_json_override({ tag }, node, false, 'outbound', warnings);

	let out = null;

	if (node.protocol == 'hysteria2') {
		let alpn = split_csv(node.alpn);
		let stream = {
			network: 'hysteria',
			security: 'tls',
			tlsSettings: {
				serverName: node.sni || node.address
			},
			hysteriaSettings: {
				version: 2,
				auth: node.password || ''
			},
			sockopt
		};
		if (length(alpn))
			stream.tlsSettings.alpn = alpn;
		if (trim(node.tls_verify_name || '') != '')
			stream.tlsSettings.verifyPeerCertByName = trim(node.tls_verify_name);
		if (trim(node.ech_config || '') != '')
			stream.tlsSettings.echConfigList = trim(node.ech_config);
		if (node.pin_sha256)
			stream.tlsSettings.pinnedPeerCertSha256 = node.pin_sha256;
		else if (node.insecure == '1' && warnings)
			push(warnings, { code: 'xray_insecure_removed', node: node.id, message: `Node "${node.name || node.id}" has Allow insecure TLS enabled, but xray-core 26.2.6+ removed allowInsecure; set a certificate SHA-256 pin or use sing-box.` });

		let finalmask = {};
		let qparams = {};
		if (+(node.up_mbps || 0) > 0)
			qparams.brutalUp = `${+node.up_mbps} mbps`;
		if (+(node.down_mbps || 0) > 0)
			qparams.brutalDown = `${+node.down_mbps} mbps`;
		if (trim(node.hy2_congestion || '') != '')
			qparams.congestion = trim(node.hy2_congestion);
		if (trim(node.hy2_bbr_profile || '') != '')
			qparams.bbrProfile = trim(node.hy2_bbr_profile);
		if (+(node.hy2_idle_timeout || 0) > 0)
			qparams.maxIdleTimeout = +node.hy2_idle_timeout;
		if (+(node.hy2_keepalive || 0) > 0)
			qparams.keepAlivePeriod = +node.hy2_keepalive;
		if (node.disable_mtu_discovery == '1')
			qparams.disablePathMTUDiscovery = true;
		if (length(keys(qparams)))
			finalmask.quicParams = qparams;

		let udp_masks = [];
		if (node.obfs_type == 'salamander' && node.obfs_password)
			push(udp_masks, { type: 'salamander', settings: { password: node.obfs_password } });
		if (node.hop_ports) {
			let raw_iv = trim(`${node.hop_interval ?? ''}`);
			let iv = 30;
			let hm_hms = match(raw_iv, /^(([0-9]+)h)?(([0-9]+)m)?(([0-9]+)s?)?$/i);
			if (hm_hms && (hm_hms[2] || hm_hms[4] || hm_hms[6]))
				iv = (+(hm_hms[2] || 0)) * 3600 + (+(hm_hms[4] || 0)) * 60 + (+(hm_hms[6] || 0));
			if (iv < 5) iv = 5;
			push(udp_masks, {
				type: 'udphop',
				settings: {
					mode: 'intervalRemote',
					remotePorts: replace(replace(node.hop_ports, /[ \t]+/g, ''), /:/g, '-'),
					interval: iv
				}
			});
		}
		if (length(udp_masks))
			finalmask.udp = udp_masks;
		if (length(keys(finalmask)))
			stream.finalmask = finalmask;

		out = {
			tag,
			protocol: 'hysteria',
			settings: {
				version: 2,
				address: node.address,
				port: +node.port
			},
			streamSettings: stream
		};
	}
	else if (node.protocol == 'vless') {
		let enc = trim(node.vless_encryption || '') != '' ? trim(node.vless_encryption) : 'none';
		let flow = (node.flow && (node.transport || 'tcp') == 'tcp') ? node.flow : '';
		let settings;
		if (flat) {
			settings = { address: node.address, port: +node.port, id: node.uuid || '', encryption: enc };
			if (flow != '') settings.flow = flow;
			if (node.mux == '1' && !flow && use_smux) {
				let mx = { maxInnerConns: +(node.mux_concurrency || 8) };
				if (+(node.mux_xudp_concurrency || 0) > 0) mx.xudpMaxInnerConns = +node.mux_xudp_concurrency;
				if (node.mux_xudp_udp443 in [ 'reject', 'allow', 'skip' ]) mx.xudpProxyUDP443 = node.mux_xudp_udp443;
				settings.multiplex = mx;
			}
		}
		else {
			let usr = { id: node.uuid || '', encryption: enc };
			if (flow != '') usr.flow = flow;
			settings = { vnext: [ { address: node.address, port: +node.port, users: [ usr ] } ] };
		}
		out = {
			tag,
			protocol: 'vless',
			settings,
			streamSettings: xray_stream_common(node, 'tls', sockopt, warnings)
		};
		if (node.mux == '1' && !flow && (!flat || !use_smux)) {
			let mx = { enabled: true, concurrency: +(node.mux_concurrency || 8) };
			if (+(node.mux_xudp_concurrency || 0) > 0) mx.xudpConcurrency = +node.mux_xudp_concurrency;
			if (node.mux_xudp_udp443 in [ 'reject', 'allow', 'skip' ]) mx.xudpProxyUDP443 = node.mux_xudp_udp443;
			out.mux = mx;
		}
	}
	else if (node.protocol == 'vmess') {
		let settings;
		if (flat) {
			settings = { address: node.address, port: +node.port, id: node.uuid || '', security: node.vmess_security || 'auto' };
			if (node.mux == '1' && use_smux) {
				let mx = { maxInnerConns: +(node.mux_concurrency || 8) };
				if (+(node.mux_xudp_concurrency || 0) > 0) mx.xudpMaxInnerConns = +node.mux_xudp_concurrency;
				if (node.mux_xudp_udp443 in [ 'reject', 'allow', 'skip' ]) mx.xudpProxyUDP443 = node.mux_xudp_udp443;
				settings.multiplex = mx;
			}
		}
		else {
			settings = { vnext: [ { address: node.address, port: +node.port, users: [ { id: node.uuid || '', security: node.vmess_security || 'auto' } ] } ] };
		}
		out = {
			tag,
			protocol: 'vmess',
			settings,
			streamSettings: xray_stream_common(node, 'none', sockopt, warnings)
		};
		if (node.mux == '1' && (!flat || !use_smux)) {
			let mx = { enabled: true, concurrency: +(node.mux_concurrency || 8) };
			if (+(node.mux_xudp_concurrency || 0) > 0) mx.xudpConcurrency = +node.mux_xudp_concurrency;
			if (node.mux_xudp_udp443 in [ 'reject', 'allow', 'skip' ]) mx.xudpProxyUDP443 = node.mux_xudp_udp443;
			out.mux = mx;
		}
	}
	else if (node.protocol == 'trojan') {
		let settings = flat
			? { address: node.address, port: +node.port, password: node.password || '' }
			: { servers: [ { address: node.address, port: +node.port, password: node.password || '' } ] };
		out = {
			tag,
			protocol: 'trojan',
			settings,
			streamSettings: xray_stream_common(node, 'tls', sockopt, warnings)
		};
	}
	else if (node.protocol == 'shadowsocks') {
		let settings;
		if (flat) {
			settings = { address: node.address, port: +node.port, method: node.method || '2022-blake3-aes-128-gcm', password: node.password || '' };
			if (node.udp_over_tcp == '1') settings.uot = true;
		}
		else {
			let srv = { address: node.address, port: +node.port, method: node.method || '2022-blake3-aes-128-gcm', password: node.password || '' };
			if (node.udp_over_tcp == '1') srv.uot = true;
			settings = { servers: [ srv ] };
		}
		out = {
			tag,
			protocol: 'shadowsocks',
			settings,
			streamSettings: { sockopt }
		};
	}
	else if (node.protocol == 'wireguard') {
		let peer = {
			publicKey: node.wg_public_key || '',
			endpoint: `${node.address}:${+node.port}`
		};
		if (node.wg_preshared_key)
			peer.preSharedKey = node.wg_preshared_key;
		if (+(node.wg_keepalive || 0) > 0)
			peer.keepAlive = +node.wg_keepalive;
		let addrs = split_csv(node.wg_address || '10.0.0.2/32');
		let settings = {
			secretKey: node.wg_private_key || '',
			address: addrs,
			peers: [ peer ],
			mtu: +(node.wg_mtu || 1280)
		};
		if (node.wg_no_kernel_tun == '1')
			settings.noKernelTun = true;
		let resv = parse_reserved_bytes(node.wg_reserved);
		if (resv)
			settings.reserved = resv;
		out = {
			tag,
			protocol: 'wireguard',
			settings,
			streamSettings: { sockopt }
		};
	}
	else if (node.protocol == 'http') {
		let settings;
		if (flat) {
			settings = { address: node.address, port: +node.port };
			if (node.username) {
				settings.user = node.username;
				settings.pass = node.password || '';
			}
		}
		else {
			let srv = { address: node.address, port: +node.port };
			if (node.username) srv.users = [ { user: node.username, pass: node.password || '' } ];
			settings = { servers: [ srv ] };
		}
		if (trim(node.http_headers || '') != '') {
			try {
				let hh = json(node.http_headers);
				if (type(hh) == 'object' && hh != null) settings.headers = hh;
			}
			catch (e) {}
		}
		out = {
			tag,
			protocol: 'http',
			settings,
			streamSettings: xray_stream_common(node, 'none', sockopt, warnings)
		};
	}
	else {
		// Default fallback: socks
		out = {
			tag,
			protocol: 'socks',
			settings: xray_socks_outbound_settings(node.address, +node.port, node.username, node.password, caps),
			streamSettings: { sockopt }
		};
	}

	return apply_json_override(out, node, false, 'outbound', warnings);
}

function parse_host_port(hp, default_port) {
	let s = trim(hp || '');
	if (s == '') return null;
	// Bracketed IPv6: [2606:4700::1111]:53 or [2606:4700::1111]
	let m6 = match(s, /^\[([0-9a-fA-F:]+)\](:([0-9]+))?$/);
	if (m6) {
		let pt = m6[3] ? +m6[3] : default_port;
		if (pt < 1 || pt > 65535) return null;
		return { host: m6[1], port: pt };
	}
	// Bare IPv6 without port (contains >=2 colons)
	if (length(split(s, ':')) >= 3)
		return { host: s, port: default_port };
	// Host or IPv4 with optional :port
	let m = match(s, /^([^\/: \t]+)(:([0-9]+))?$/);
	if (!m) return null;
	let pt = m[3] ? +m[3] : default_port;
	if (pt < 1 || pt > 65535) return null;
	return { host: m[1], port: pt };
}

function parse_dns_endpoint(raw) {
	let s = trim(raw || '');
	if (s == '') return null;

	let mh = match(s, /^(https|h3):\/\/([^\/]+)(\/.*)?$/i);
	if (mh) {
		let sch = lc(mh[1]);
		let hp = parse_host_port(mh[2], 443);
		if (!hp) return null;
		return { proto: sch == 'https' ? 'doh' : 'h3', host: hp.host, port: hp.port, path: mh[3] || '/dns-query', raw: s };
	}

	let mt = match(s, /^(tls|quic|tcp|udp):\/\/([^\/]+)$/i);
	if (mt) {
		let sch = lc(mt[1]);
		let def_p = (sch == 'tls' || sch == 'quic') ? 853 : 53;
		let hp = parse_host_port(mt[2], def_p);
		if (!hp) return null;
		return { proto: sch, host: hp.host, port: hp.port, path: null, raw: s };
	}

	if (index(s, '://') >= 0)
		return null;

	let hp = parse_host_port(s, 53);
	if (!hp) return null;
	return { proto: 'udp', host: hp.host, port: hp.port, path: null, raw: s };
}

function xray_dns_server(ep, tag, warnings, label, fallback_note) {
	if (!ep) return null;
	if (ep.proto == 'doh') {
		let host_fmt = (index(ep.host, ':') >= 0) ? `[${ep.host}]` : ep.host;
		let port_part = (ep.port && ep.port != 443) ? `:${ep.port}` : '';
		return { address: `https://${host_fmt}${port_part}${ep.path || '/dns-query'}`, tag };
	}
	if (ep.proto == 'tcp') {
		let host_fmt = (index(ep.host, ':') >= 0) ? `[${ep.host}]` : ep.host;
		return { address: `tcp://${host_fmt}`, port: ep.port || 53, tag };
	}
	if (ep.proto == 'udp') {
		return { address: ep.host, port: ep.port || 53, tag };
	}
	if (warnings) {
		push(warnings, {
			code: 'xray_dns_proto_unsupported',
			message: `${label || 'Remote DNS'} uses ${uc(ep.proto)}, which requires sing-box; ${fallback_note || 'falling back to Cloudflare DoH (1.1.1.1) under xray-core.'}`
		});
	}
	return null;
}

function sb_dns_server(ep, tag, detour, match_mod) {
	if (!ep) return null;
	let type_map = { doh: 'https', h3: 'h3', tls: 'tls', quic: 'quic', tcp: 'tcp', udp: 'udp' };
	let stype = type_map[ep.proto];
	if (!stype) return null;
	let obj = {
		type: stype,
		tag,
		server: ep.host,
		server_port: ep.port
	};
	if ((stype == 'https' || stype == 'h3') && ep.path)
		obj.path = ep.path;
	if (detour)
		obj.detour = detour;
	if (match_mod && match_mod.is_domain(lc(ep.host)))
		obj.domain_resolver = 'dns-local';
	return obj;
}

function parse_dns_hosts(raw_list, match_mod, warnings) {
	let hosts = {};
	for (let raw in to_arr(raw_list)) {
		for (let line in split(sprintf('%s', raw ?? ''), '\n')) {
			let s = trim(line);
			if (s == '' || substr(s, 0, 1) == '#') continue;
			let parts = split(s, /[ \t]+/);
			if (length(parts) < 2) {
				push(warnings, { code: 'invalid_dns_host', message: `Ignored invalid static host entry "${substr(s, 0, 60)}" (expected: hostname IP).` });
				continue;
			}
			let dom = lc(parts[0]);
			let ip = parts[1];
			if (!match_mod.is_domain(dom) || !match_mod.is_ip_or_cidr(ip) || index(ip, '/') >= 0) {
				push(warnings, { code: 'invalid_dns_host', message: `Ignored invalid static host entry "${substr(s, 0, 60)}" (expected exact hostname and IPv4/IPv6).` });
				continue;
			}
			if (!hosts[dom]) hosts[dom] = [];
			if (!(ip in hosts[dom])) push(hosts[dom], ip);
		}
	}
	return hosts;
}

function parse_dns_domain_rules(raw_list, match_mod, warnings) {
	let rules = [];
	let seen = {};
	for (let raw in to_arr(raw_list)) {
		for (let line in split(sprintf('%s', raw ?? ''), '\n')) {
			let s = trim(line);
			if (s == '' || substr(s, 0, 1) == '#') continue;
			let parts = split(s, /[ \t]+/);
			if (length(parts) < 2) {
				push(warnings, { code: 'invalid_dns_domain', message: `Ignored invalid per-domain DNS rule "${substr(s, 0, 60)}" (expected: domain dns-server).` });
				continue;
			}
			let dom = lc(parts[0]);
			if (substr(dom, 0, 2) == '*.') dom = substr(dom, 2);
			let ep = parse_dns_endpoint(parts[1]);
			let mode = (length(parts) >= 3 && (lc(parts[2]) in [ 'direct', 'proxy' ])) ? lc(parts[2]) : null;
			if (!match_mod.is_domain(dom) || !ep) {
				push(warnings, { code: 'invalid_dns_domain', message: `Ignored invalid per-domain DNS rule "${substr(s, 0, 60)}".` });
				continue;
			}
			if (seen[dom]) continue;
			seen[dom] = true;
			let direct = mode ? (mode == 'direct') : is_private_ip(ep.host);
			push(rules, { domain: dom, ep, direct });
		}
	}
	// Longest matching suffix first
	sort(rules, (a, b) => length(b.domain) - length(a.domain));
	return rules;
}

function generate_xray(cfg, match_mod, dnscrypt_listen, acl_ips_map, extra_opts) {
	acl_ips_map ??= {};
	extra_opts ??= {};
	let g = cfg.globals;
	let prof = cfg.profile;
	let warnings = [];
	let loglevel = (g.log_level in [ 'none', 'error', 'warning', 'info', 'debug' ]) ? g.log_level : 'none';

	let fakedns_on = (g.fakedns_enabled == '1' && prof.fakedns == '1');
	let pool_sz = 65535;
	let mi = fs.readfile('/proc/meminfo') || '';
	let mm = match(mi, /MemTotal:[ \t]+([0-9]+)/);
	if (mm && +mm[1] > 0 && +mm[1] <= 300000)
		pool_sz = 16384;
	let tproxy_sockopt = { tproxy: 'tproxy' };
	let rcvbuf = (g.udp_tproxy == '1' && xray_udp_custom_sockopt(extra_opts.caps)) ? udp_rcvbuf_sockopt(trim(run_cmd('uname -m').out || ''), mm ? +mm[1] : 0) : null;
	if (rcvbuf)
		tproxy_sockopt.customSockopt = [ rcvbuf ];

	let fakedns = [];
	if (fakedns_on) {
		push(fakedns, { ipPool: g.fakedns_v4 || '198.18.0.0/16', poolSize: pool_sz });
		if (g.ipv6 == '1')
			push(fakedns, { ipPool: g.fakedns_v6 || '2001:2::/48', poolSize: pool_sz });
	}

	let sniff_dest = [ 'http', 'tls', 'quic' ];
	if (fakedns_on)
		push(sniff_dest, 'fakedns');

	let tproxy_port = +(g.tproxy_port || 12345);
	let inbounds = [
		{
			tag: 'tproxy-in',
			listen: g.ipv6 == '1' ? '::' : '0.0.0.0',
			port: tproxy_port,
			protocol: 'dokodemo-door',
			settings: {
				network: g.udp_tproxy == '1' ? 'tcp,udp' : 'tcp',
				followRedirect: true
			},
			streamSettings: { sockopt: tproxy_sockopt },
			sniffing: {
				enabled: true,
				destOverride: sniff_dest,
				routeOnly: true
			}
		},
		{
			tag: 'dns-in',
			listen: (g.ipv6 == '1' || has_kernel_ipv6()) ? '::' : '0.0.0.0',
			port: +(g.dns_port || 1053),
			protocol: 'dokodemo-door',
			settings: {
				address: dnscrypt_listen?.host || '127.0.0.1',
				port: +(dnscrypt_listen?.port || 5353),
				network: 'tcp,udp'
			}
		},
		{
			tag: 'socks-in',
			listen: '127.0.0.1',
			port: +(g.socks_port || 1080),
			protocol: 'socks',
			settings: { udp: true },
			sniffing: { enabled: true, destOverride: [ 'http', 'tls', 'quic' ], routeOnly: true }
		}
	];
	// Same as tproxy-in, with their own UDP session tables (see udp_steer_classes).
	if (g.udp_tproxy == '1')
		for (let l in udp_steer_listeners(g))
			push(inbounds, { ...inbounds[0], tag: l.tag, port: l.port, settings: { network: 'udp', followRedirect: true } });

	for (let a in (cfg.acls || [])) {
		let l = (a.enabled == '1' && a.action == 'proxy') ? acl_listener(g, a) : null;
		if (l) push(inbounds, { ...inbounds[0], tag: l.tag, port: l.port });
	}

	let bridge_map = extra_opts.bridge_map || {};
	let node_map = {};
	for (let n in cfg.nodes) {
		if (n.enabled != '1')
			continue;
		if (!bridge_map[n.id] && node_required_core(n) == 'sing-box')
			continue;
		node_map[n.id] = n;
	}

	let active_set = {};
	for (let aid in active_node_ids(cfg))
		active_set[aid] = true;
	let active_bal = active_balancer_set(cfg);

	let outbounds = [];
	let node_hosts = [];
	let emitted_nodes = {};
	let need_frag = false;
	for (let n in cfg.nodes) {
		if (n.enabled != '1' || !active_set[n.id])
			continue;
		if (bridge_map[n.id]) {
			let bm = bridge_map[n.id];
			push(outbounds, {
				tag: `node_${n.id}`,
				protocol: 'socks',
				settings: xray_socks_outbound_settings('127.0.0.1', +bm.port, bm.user, bm.pass, extra_opts.caps)
			});
			emitted_nodes[n.id] = true;
			let nh = lc(effective_node_host(n));
			if (match_mod.is_domain(nh))
				push(node_hosts, `full:${nh}`);
			continue;
		}
		if (node_required_core(n) == 'sing-box') {
			if ((n.protocol in [ 'naive', 'tuic', 'anytls' ]) && n.json_mode != 'custom')
				push(warnings, { code: 'xray_unsupported_proto', node: n.id, message: `Node "${n.name}" uses ${n.protocol}, which xray-core does not support without sing-box bridge.` });
			continue;
		}
		if (n.tls_fragment == '1' && !n.detour)
			need_frag = true;
		push(outbounds, xray_outbound(n, node_map, warnings, extra_opts.caps));
		emitted_nodes[n.id] = true;
		let nh = lc(effective_node_host(n));
		if (match_mod.is_domain(nh))
			push(node_hosts, `full:${nh}`);
	}

	if (need_frag) {
		push(outbounds, {
			tag: 'breakfree-frag',
			protocol: 'freedom',
			settings: {
				domainStrategy: 'AsIs',
				fragment: { packets: 'tlshello', length: '100-200', interval: '10-20' }
			},
			streamSettings: { sockopt: { mark: CORE_MARK } }
		});
	}

	// Emit system kernel interface outbounds (wg0, awg0, tun0, etc.)
	let iface_tags = {};
	for (let ifn in collect_referenced_ifaces(cfg)) {
		let itag = iface_tag(ifn);
		iface_tags[ifn] = itag;
		if (!xray_binds_or_fails(extra_opts.caps)) {
			push(warnings, {
				code: 'xray_iface_unsafe',
				params: { iface: ifn },
				message: `Traffic for ${ifn} is blocked: this xray-core version can send it directly when the tunnel is down. Update xray-core to 26.10.21 or newer.`
			});
			push(outbounds, { tag: itag, protocol: 'blackhole', settings: {} });
			continue;
		}
		push(outbounds, {
			tag: itag,
			protocol: 'freedom',
			settings: { domainStrategy: 'AsIs' },
			streamSettings: { sockopt: { interface: ifn, mark: DIRECT_MARK } }
		});
	}

	// Build active Xray balancers (observatory + routing.balancers, fail-closed fallbackTag: block)
	let xray_balancers = [];
	let valid_bal = {};
	let obs_subjects = {};
	let obs_url = null;
	let obs_name = null;
	let probe_urls = {};
	let obs_interval = 180;
	for (let b in (cfg.balancers || [])) {
		if (b.enabled == '0' || !active_bal[b.id]) continue;
		let members = [];
		for (let m in to_arr(b.member)) {
			let ifn = parse_iface_dest(m);
			if (ifn && iface_tags[ifn]) {
				push(members, iface_tags[ifn]);
				obs_subjects[iface_tags[ifn]] = true;
			}
			else if (emitted_nodes[m]) {
				push(members, `node_${m}`);
				obs_subjects[`node_${m}`] = true;
			}
		}
		if (!length(members)) {
			push(warnings, { code: 'balancer_empty', balancer: b.id, message: `Balancer "${b.name || b.id}" has no enabled members.` });
			continue;
		}
		let strat_obj;
		if (b.strategy == 'load_balance') {
			strat_obj = { type: 'roundRobin' };
		}
		else if (b.strategy == 'failover') {
			let costs = [];
			let w = 1.0;
			for (let idx = 0; idx < length(members); idx++) {
				push(costs, { regexp: false, match: members[idx], value: w });
				w = (w < 1e13) ? (w * 900.0) : 1e16;
			}
			strat_obj = {
				type: 'leastLoad',
				settings: {
					expected: 1,
					costs
				}
			};
		}
		else {
			strat_obj = { type: 'leastPing' };
		}
		let btag = `bal_${b.id}`;
		valid_bal[b.id] = btag;
		push(xray_balancers, {
			tag: btag,
			selector: members,
			fallbackTag: 'block',
			strategy: strat_obj
		});
		probe_urls[trim(b.test_url || '') || DEFAULT_PROBE_URL] = true;
		if (!obs_url && trim(b.test_url || '') != '') {
			obs_url = trim(b.test_url);
			obs_name = b.name || b.id;
		}
		if (b.interval && +b.interval >= 30 && +b.interval < obs_interval)
			obs_interval = +b.interval;
	}

	let resolve_xray_dest = (dest) => {
		if (!dest || dest == '') return null;
		let ifn = parse_iface_dest(dest);
		if (ifn && iface_tags[ifn]) return { kind: 'outbound', tag: iface_tags[ifn] };
		let bid = parse_bal_dest(dest);
		if (bid && valid_bal[bid]) return { kind: 'balancer', tag: valid_bal[bid] };
		if (emitted_nodes[dest]) return { kind: 'outbound', tag: `node_${dest}` };
		return null;
	};
	let apply_xray_target = (rr, dest_obj) => {
		if (dest_obj.kind == 'balancer') rr.balancerTag = dest_obj.tag;
		else rr.outboundTag = dest_obj.tag;
		return rr;
	};

	push(outbounds, {
		tag: 'direct',
		protocol: 'freedom',
		settings: { domainStrategy: 'AsIs' },
		streamSettings: { sockopt: { mark: DIRECT_MARK } }
	});
	push(outbounds, { tag: 'block', protocol: 'blackhole', settings: {} });
	push(outbounds, { tag: 'dns-out', protocol: 'dns' });

	let local_dns = {
		address: dnscrypt_listen?.host || '127.0.0.1',
		port: +(dnscrypt_listen?.port || 5353),
		tag: 'dns-local'
	};
	let dns_servers = [];

	// Resolve local LAN domains (*.lan, *.arpa, single-label hostnames) via local dnsmasq (:53)
	let lan_doms = [ 'domain:lan', 'domain:home.arpa', 'domain:arpa', 'regexp:^[^.]+$' ];
	for (let ld in (extra_opts.lan_suffixes || []))
		if (!(`domain:${ld}` in lan_doms)) push(lan_doms, `domain:${ld}`);
	push(dns_servers, {
		address: '127.0.0.1',
		port: 53,
		domains: lan_doms,
		skipFallback: true,
		finalQuery: true,
		tag: 'dns-lan'
	});

	if (length(node_hosts)) {
		push(dns_servers, {
			address: local_dns.address,
			port: local_dns.port,
			domains: node_hosts,
			skipFallback: true,
			finalQuery: true,
			tag: 'dns-bootstrap'
		});
	}

	let dns_runs = [];
	let push_dns_run = (kind, dest, domains) => {
		if (!length(domains)) return;
		let dkey = dest ? `${dest.kind}:${dest.tag}` : '';
		let last = length(dns_runs) ? dns_runs[length(dns_runs) - 1] : null;
		if (last && last.kind == kind && last.dkey == dkey) {
			for (let d in domains) push(last.domains, d);
		}
		else {
			push(dns_runs, { kind, dest, dkey, domains: [ ...domains ] });
		}
	};
	let def_dest = resolve_xray_dest(prof.default_node);
	let direct_dns_inbounds = [ 'dns-lan', 'dns-bootstrap', 'dns-direct-override', 'dns-local' ];
	let routing_rules = [
		{ type: 'field', inboundTag: [ 'dns-in' ], outboundTag: 'dns-out' },
		{ type: 'field', inboundTag: direct_dns_inbounds, outboundTag: 'direct' }
	];

	let remote_ep = parse_dns_endpoint(g.remote_dns);
	let remote_srv_base = remote_ep ? xray_dns_server(remote_ep, 'dns-remote-proxy', warnings, 'Remote DNS') : null;
	if (!remote_srv_base && g.remote_dns)
		remote_srv_base = { address: 'https://1.1.1.1/dns-query', tag: 'dns-remote-proxy' };

	let remote_dns_direct = (g.remote_dns_detour == 'direct');
	if (remote_srv_base) {
		if (remote_dns_direct)
			push(routing_rules, { type: 'field', inboundTag: [ 'dns-remote-real' ], outboundTag: 'direct' });
		else if (def_dest)
			push(routing_rules, apply_xray_target({ type: 'field', inboundTag: [ 'dns-remote-real' ] }, def_dest));
	}

	// Per-domain custom DNS overrides (longest suffix first)
	let custom_dns_rules = parse_dns_domain_rules(g.dns_domain, match_mod, warnings);
	let custom_dns_idx = 0;
	for (let cdr in custom_dns_rules) {
		custom_dns_idx++;
		let ctag = `dns-dom-${custom_dns_idx}`;
		if (!cdr.direct && !def_dest) {
			// Reject before transport conversion so unsupported transports (DoQ/DoH3) also fail closed
			push(dns_servers, {
				address: '127.0.0.1',
				port: 9,
				domains: [ `domain:${cdr.domain}` ],
				skipFallback: true,
				finalQuery: true,
				tag: ctag
			});
			push(routing_rules, { type: 'field', inboundTag: [ ctag ], outboundTag: 'block' });
			push(warnings, { code: 'dns_rule_missing_dest', message: `Custom DNS rule for ${cdr.domain} requires a proxy destination, but none is active; failing closed (blocked).` });
			continue;
		}
		let csrv = xray_dns_server(cdr.ep, ctag, warnings, `DNS rule for ${cdr.domain}`, 'rule skipped under xray-core.');
		if (!csrv) continue;
		csrv.domains = [ `domain:${cdr.domain}` ];
		csrv.skipFallback = true;
		csrv.finalQuery = true;
		push(dns_servers, csrv);
		if (cdr.direct)
			push(routing_rules, { type: 'field', inboundTag: [ ctag ], outboundTag: 'direct' });
		else
			push(routing_rules, apply_xray_target({ type: 'field', inboundTag: [ ctag ] }, def_dest));
	}

	let dns_hosts_map = parse_dns_hosts(g.dns_hosts, match_mod, warnings);

	// A FakeDNS address Xray no longer knows (cached by a client from before a restart) has no domain,
	// so only this rule matches it. It must come before every user rule: a direct 0.0.0.0/0 would send
	// the connection to the fake address on WAN. Without FakeDNS every such address is stale.
	push(routing_rules, {
		type: 'field',
		inboundTag: [ 'tproxy-in' ],
		ip: [ g.fakedns_v4 || '198.18.0.0/16', ...(g.ipv6 == '1' ? [ g.fakedns_v6 || '2001:2::/48' ] : []) ],
		outboundTag: 'block'
	});

	// Device ACL forced-proxy overrides (evaluated BEFORE routing rules; fail-closed if destination missing)
	for (let a in (cfg.acls || [])) {
		if (a.enabled != '1' || a.action != 'proxy')
			continue;
		let ips = acl_ips_map[a.id] || [];
		let own = acl_listener(g, a);
		if (!length(ips) && !own) {
			if (a.match_type == 'mac')
				push(warnings, { code: 'acl_mac_offline', acl: a.id, message: `Device ACL "${a.name || a.target}" (MAC ${a.target}) has no active IP lease yet; proxy override will apply once it acquires an IP.` });
			continue;
		}
		let target_obj = null;
		if (a.node && a.node != '') {
			target_obj = resolve_xray_dest(a.node);
			if (!target_obj) {
				target_obj = { kind: 'outbound', tag: 'block' };
				push(warnings, { code: 'acl_missing_node', acl: a.id, message: `Device ACL "${a.name || a.target}" targets an unavailable destination; failing closed (blocked) instead of leaking direct.` });
			}
		}
		else if (def_dest) {
			target_obj = def_dest;
		}
		else {
			target_obj = { kind: 'outbound', tag: 'block' };
			push(warnings, { code: 'acl_no_default_node', acl: a.id, message: `Device ACL "${a.name || a.target}" uses Profile default, but no default destination is active; failing closed.` });
		}

		let from = own ? { inboundTag: [ own.tag ] } : { inboundTag: [ 'tproxy-in' ], source: ips };
		let block_acl_quic = (g.block_quic == '1' && target_obj.tag != 'block' && !a.udp_ports);
		if (a.tcp_ports || a.udp_ports) {
			if (a.tcp_ports)
				push(routing_rules, apply_xray_target({ type: 'field', ...from, network: 'tcp', port: replace(a.tcp_ports, /:/g, '-') }, target_obj));
			else
				push(routing_rules, apply_xray_target({ type: 'field', ...from, network: 'tcp' }, target_obj));
			if (block_acl_quic)
				push(routing_rules, { type: 'field', ...from, network: 'udp', port: '80,443', outboundTag: 'block' });
			if (a.udp_ports)
				push(routing_rules, apply_xray_target({ type: 'field', ...from, network: 'udp', port: replace(a.udp_ports, /:/g, '-') }, target_obj));
			else
				push(routing_rules, apply_xray_target({ type: 'field', ...from, network: 'udp' }, target_obj));
		}
		else {
			if (block_acl_quic)
				push(routing_rules, { type: 'field', ...from, network: 'udp', port: '80,443', outboundTag: 'block' });
			push(routing_rules, apply_xray_target({ type: 'field', ...from }, target_obj));
		}
	}

	for (let r in cfg.rules) {
		if (r.enabled != '1')
			continue;
		if (r.profile && r.profile != '' && r.profile != prof.id)
			continue;

		let m = rule_matchers(r, match_mod, extra_opts.list_entries_map, extra_opts.unknown_geosite_tags);
		let has_target_spec = (length(to_arr(r.entry)) > 0 || length(to_arr(r.remote_list)) > 0);
		let target_obj = { kind: 'outbound', tag: 'direct' };
		let missing_dest = false;
		if (r.action == 'block')
			target_obj = { kind: 'outbound', tag: 'block' };
		else if (r.action == 'proxy') {
			let dest_id = (r.node && r.node != '') ? r.node : (prof.default_node || '');
			let resolved = dest_id ? resolve_xray_dest(dest_id) : null;
			if (resolved)
				target_obj = resolved;
			else {
				missing_dest = true;
				push(warnings, { code: 'rule_no_node', rule: r.id, message: `Rule "${r.name}" targets proxy but no valid destination is configured.` });
				// Fail closed whenever an explicit destination (node/balancer) was configured but has 0 live members,
				// or when kill_switch/strict mode is active; skip only if no destination was ever configured.
				if (dest_id != '' || r.kill_switch == '1' || cfg.killswitch?.mode == 'strict')
					target_obj = { kind: 'outbound', tag: 'block' };
				else
					continue;
			}
		}

		if (has_target_spec && !length(m.domains_xray) && !length(m.ips_xray)) {
			push(warnings, { code: 'rule_empty_matchers', rule: r.id, message: `Rule "${r.name || r.id}" has no valid domain or IP entries; skipped so port/network filters do not match unrelated traffic.` });
			continue;
		}

		if (r.action == 'proxy' && length(m.domains_xray)) {
			if (fakedns_on && r.fakedns == '1') {
				push_dns_run('fakedns', null, m.domains_xray);
			}
			else if (missing_dest) {
				push_dns_run('reject', null, m.domains_xray);
			}
			else if (remote_srv_base) {
				let gdest = remote_dns_direct ? { kind: 'outbound', tag: 'direct' } : target_obj;
				push_dns_run('remote', gdest, m.domains_xray);
			}
		}
		else if ((r.action == 'direct' || r.action == 'zapret') && length(m.domains_xray)) {
			push_dns_run('direct', null, m.domains_xray);
		}

		let shared = {};
		let has_extra = false;
		if (r.network && r.network != 'tcp,udp') {
			shared.network = r.network;
			has_extra = true;
		}
		let protos = parse_sniff_protocols(r.sniff_protocol);
		if (length(protos)) {
			shared.protocol = protos;
			has_extra = true;
		}
		if (r.ports) {
			shared.port = replace(r.ports, /:/g, '-');
			has_extra = true;
		}
		let src_ips = parse_source_ips(r.source_ip, match_mod, false);
		if (length(src_ips)) {
			shared.source = src_ips;
			has_extra = true;
		}

		// Xray evaluates `domain` and `ip` on the same rule object with logical AND.
		// Emit separate rules when both are present so a rule matches domain OR IP.
		// When block_quic=1, block UDP 80/443 only for proxied rules (leaving direct/zapret QUIC intact).
		let block_rule_quic = (g.block_quic == '1' && r.action == 'proxy' && !missing_dest && !r.ports && r.network != 'tcp');
		if (length(m.domains_xray) && length(m.ips_xray)) {
			if (block_rule_quic) {
				push(routing_rules, { type: 'field', ...shared, inboundTag: [ 'tproxy-in' ], network: 'udp', port: '80,443', domain: m.domains_xray, outboundTag: 'block' });
				push(routing_rules, { type: 'field', ...shared, inboundTag: [ 'tproxy-in' ], network: 'udp', port: '80,443', ip: m.ips_xray, outboundTag: 'block' });
			}
			push(routing_rules, apply_xray_target({ type: 'field', ...shared, domain: m.domains_xray }, target_obj));
			push(routing_rules, apply_xray_target({ type: 'field', ...shared, ip: m.ips_xray }, target_obj));
		}
		else if (length(m.domains_xray)) {
			if (block_rule_quic)
				push(routing_rules, { type: 'field', ...shared, inboundTag: [ 'tproxy-in' ], network: 'udp', port: '80,443', domain: m.domains_xray, outboundTag: 'block' });
			push(routing_rules, apply_xray_target({ type: 'field', ...shared, domain: m.domains_xray }, target_obj));
		}
		else if (length(m.ips_xray)) {
			if (block_rule_quic)
				push(routing_rules, { type: 'field', ...shared, inboundTag: [ 'tproxy-in' ], network: 'udp', port: '80,443', ip: m.ips_xray, outboundTag: 'block' });
			push(routing_rules, apply_xray_target({ type: 'field', ...shared, ip: m.ips_xray }, target_obj));
		}
		else if (has_extra) {
			if (block_rule_quic)
				push(routing_rules, { type: 'field', ...shared, inboundTag: [ 'tproxy-in' ], network: 'udp', port: '80,443', outboundTag: 'block' });
			push(routing_rules, apply_xray_target({ type: 'field', ...shared }, target_obj));
		}
	}

	// Emit rule DNS servers in exact UCI rule order so higher-priority proxy/direct rules always win
	let rdns_rules = [];
	let rdns_idx = 0;
	let ddir_idx = 0;
	for (let run in dns_runs) {
		if (run.kind == 'direct') {
			ddir_idx++;
			let dtag = (ddir_idx == 1) ? 'dns-direct-override' : `dns-direct-override-${ddir_idx}`;
			if (ddir_idx > 1) push(direct_dns_inbounds, dtag);
			push(dns_servers, {
				address: local_dns.address,
				port: local_dns.port,
				domains: run.domains,
				skipFallback: true,
				finalQuery: true,
				tag: dtag
			});
		}
		else if (run.kind == 'fakedns') {
			push(dns_servers, {
				address: 'fakedns',
				domains: run.domains,
				skipFallback: true
			});
		}
		else if (run.kind == 'reject') {
			rdns_idx++;
			let jtag = `dns-reject-${rdns_idx}`;
			// 127.0.0.1:9 discard sink + disableFallbackIfMatch blocks DNS with 0 WAN packets
			// on older Xray builds (e.g. 25.1.30) lacking per-server tag/finalQuery, while
			// inboundTag->block enforces immediate rejection on Xray 25.6.8+.
			push(dns_servers, {
				address: '127.0.0.1',
				port: 9,
				domains: run.domains,
				skipFallback: true,
				finalQuery: true,
				tag: jtag
			});
			push(rdns_rules, { type: 'field', inboundTag: [ jtag ], outboundTag: 'block' });
		}
		else if (run.kind == 'remote' && remote_srv_base) {
			rdns_idx++;
			let rtag = (rdns_idx == 1) ? 'dns-remote-proxy' : `dns-remote-proxy-${rdns_idx}`;
			push(dns_servers, {
				...remote_srv_base,
				domains: run.domains,
				skipFallback: true,
				finalQuery: true,
				tag: rtag
			});
			push(rdns_rules, apply_xray_target({ type: 'field', inboundTag: [ rtag ] }, run.dest));
		}
	}
	if (length(rdns_rules)) {
		// Prepend right after dns-in & local DNS rules so user port/IP rules never intercept core DoH
		routing_rules = [ routing_rules[0], routing_rules[1], ...rdns_rules, ...slice(routing_rules, 2) ];
	}

	if (fakedns_on) {
		if (prof.default_action == 'proxy' && def_dest) {
			push(dns_servers, { address: 'fakedns', skipFallback: false });
			if (prof.real_dns_for_geoip == '1' && remote_srv_base)
				push(dns_servers, { ...remote_srv_base, tag: 'dns-remote-real', finalQuery: true });
		}
	}
	else if (prof.default_action == 'proxy' && def_dest && remote_srv_base) {
		// Global Proxy without FakeDNS: route unmatched DNS through proxy (or direct if remote_dns_detour=direct)
		push(dns_servers, { ...remote_srv_base, tag: 'dns-remote-real', finalQuery: true });
	}

	if (prof.default_action == 'proxy' && !def_dest) {
		// skipFallback MUST be false so unmatched domains hit this reject sink instead of Xray falling back to dns-lan (first server).
		push(dns_servers, {
			address: '127.0.0.1',
			port: 9,
			skipFallback: false,
			finalQuery: true,
			tag: 'dns-default-reject'
		});
		push(routing_rules, { type: 'field', inboundTag: [ 'dns-default-reject' ], outboundTag: 'block' });
	}
	else if (prof.default_action == 'proxy') {
		// In Global Proxy with an active default node, unmatched domains must NEVER fall back to local DNS
		// when the proxy node is down or returns NXDOMAIN (critical on Xray 25.1.30 which ignores finalQuery).
		push(dns_servers, { ...local_dns, skipFallback: true });
	}
	else {
		push(dns_servers, local_dns);
	}

	// Ensure local DNS listeners (dnscrypt-proxy2 / dnsmasq) always go direct even on older Xray builds (25.1.30)
	// that ignore per-server DNS tags; port 9 (reject sink) is NOT matched and stays blocked.
	push(routing_rules, { type: 'field', ip: [ local_dns.address ], port: `${local_dns.port}`, outboundTag: 'direct' });
	if (local_dns.address != '127.0.0.1' || `${local_dns.port}` != '53')
		push(routing_rules, { type: 'field', ip: [ '127.0.0.1' ], port: '53', outboundTag: 'direct' });

	let final_obj = { kind: 'outbound', tag: 'direct' };
	if (prof.default_action == 'block')
		final_obj = { kind: 'outbound', tag: 'block' };
	else if (prof.default_action == 'proxy') {
		if (def_dest) {
			if (g.block_quic == '1')
				push(routing_rules, { type: 'field', inboundTag: [ 'tproxy-in' ], network: 'udp', port: '80,443', outboundTag: 'block' });
			final_obj = def_dest;
		}
		else {
			final_obj = { kind: 'outbound', tag: 'block' };
			push(warnings, { code: 'missing_default_node', profile: prof.id, message: `Profile "${prof.name || prof.id}" defaults to proxy, but default destination "${prof.default_node || '(none)'}" is missing or disabled; failing closed (blocked).` });
		}
	}

	push(routing_rules, apply_xray_target({ type: 'field', network: 'tcp,udp' }, final_obj));
	extend_tproxy_inbound(routing_rules, 'inboundTag', inbounds);

	let dns_doc = {
		servers: dns_servers,
		disableFallbackIfMatch: true,
		queryStrategy: (g.ipv6 != '1') ? 'UseIPv4' : (g.dns_strategy || 'UseIP')
	};
	if (length(keys(dns_hosts_map)))
		dns_doc.hosts = dns_hosts_map;

	let doc = {
		log: { loglevel },
		dns: dns_doc,
		inbounds,
		outbounds,
		routing: {
			domainStrategy: prof.real_dns_for_geoip == '1' ? 'IPIfNonMatch' : 'AsIs',
			rules: routing_rules
		}
	};
	if (length(xray_balancers)) {
		doc.routing.balancers = xray_balancers;
		if (length(probe_urls) > 1)
			push(warnings, {
				code: 'balancer_test_url_shared',
				params: { balancer: obs_name },
				message: `xray-core checks all balancers with one URL. The health check URL of balancer "${obs_name}" is used for all of them.`
			});
		// Xray has one observatory for all balancers
		doc.observatory = {
			subjectSelector: keys(obs_subjects),
			probeURL: obs_url || DEFAULT_PROBE_URL,
			probeInterval: `${obs_interval}s`,
			enableConcurrency: true
		};
	}
	if (length(fakedns))
		doc.fakedns = fakedns;

	return { core: 'xray', config: doc, warnings };
}

// --- sing-box JSON generation ---

function format_sb_ech_pem(raw) {
	let s = trim(raw || '');
	if (s == '')
		return null;
	if (index(s, '-----BEGIN ECH CONFIGS-----') >= 0)
		return s;
	if (match(s, /^[A-Za-z0-9+\/_=-]+$/)) {
		let std = replace(replace(s, /-/g, '+'), /_/g, '/');
		let rem = length(std) % 4;
		if (rem == 2) std += '==';
		else if (rem == 3) std += '=';
		return `-----BEGIN ECH CONFIGS-----\n${std}\n-----END ECH CONFIGS-----`;
	}
	return false;
}

function sb_tls_for(node, default_sec, warnings) {
	let sec = node.security || default_sec || 'tls';
	if (sec == 'none')
		return null;
	let tls = {
		enabled: true,
		server_name: node.sni || node.address
	};
	if (node.disable_sni == '1')
		tls.disable_sni = true;
	let alpn = split_csv(node.alpn);
	if (length(alpn))
		tls.alpn = alpn;
	if (sec == 'reality') {
		tls.utls = { enabled: true, fingerprint: node.fingerprint || 'chrome' };
		tls.reality = {
			enabled: true,
			public_key: node.reality_pbk || '',
			short_id: node.reality_sid || ''
		};
	}
	else {
		if (node.insecure == '1')
			tls.insecure = true;
		if (node.fingerprint)
			tls.utls = { enabled: true, fingerprint: node.fingerprint };
		let ech_pem = format_sb_ech_pem(node.ech_config);
		if (type(ech_pem) == 'string')
			tls.ech = { enabled: true, config: [ ech_pem ] };
		else if (ech_pem === false && warnings)
			push(warnings, { code: 'invalid_sb_ech', node: node.id, message: `Node "${node.name || node.id}" has a non-base64/DoH ECH value unsupported by sing-box; use xray-core or base64/PEM ECH configs.` });
	}
	if (node.tls_fragment == '1')
		tls.fragment = true;
	return tls;
}

function sb_transport_for(node) {
	let tr = node.transport || 'tcp';
	if (tr == 'tcp' && node.tcp_header_type == 'http') {
		let htr = { type: 'http', path: node.ws_path || '/' };
		if (trim(node.ws_host || '') != '')
			htr.host = split_csv(node.ws_host);
		return htr;
	}
	if (tr == 'ws') {
		let ws_path = node.ws_path || '/';
		let ws_tr = { type: 'ws', path: ws_path };
		let ed = match(ws_path, /^(.*)\?ed=([0-9]+)$/);
		if (ed) {
			ws_tr.path = ed[1] || '/';
			ws_tr.max_early_data = +ed[2];
			ws_tr.early_data_header_name = trim(node.ws_early_header || '') || 'Sec-WebSocket-Protocol';
		}
		else if (+(node.ws_max_early_data || 0) > 0) {
			ws_tr.max_early_data = +node.ws_max_early_data;
			ws_tr.early_data_header_name = trim(node.ws_early_header || '') || 'Sec-WebSocket-Protocol';
		}
		if (node.ws_host)
			ws_tr.headers = { Host: node.ws_host };
		return ws_tr;
	}
	if (tr == 'grpc') {
		let gr = { type: 'grpc', service_name: node.grpc_service || '' };
		if (+(node.grpc_idle_timeout || 0) > 0)
			gr.idle_timeout = `${+node.grpc_idle_timeout}s`;
		if (+(node.grpc_health_timeout || 0) > 0)
			gr.ping_timeout = `${+node.grpc_health_timeout}s`;
		return gr;
	}
	if (tr == 'httpupgrade') {
		let hu = { type: 'httpupgrade', path: node.ws_path || '/' };
		if (node.ws_host)
			hu.host = node.ws_host;
		return hu;
	}
	return null;
}

function singbox_outbound(node, caps, warnings, node_map) {
	warnings ??= [];
	node_map ??= {};
	let tag = `node_${node.id}`;
	let local = awg_local(node) ?? (detour_lost(node, node_map, warnings) ? { port: 9, user: '-', pass: '-' } : null);
	if (local)
		return { type: 'socks', tag, server: '127.0.0.1', server_port: local.port, version: '5', username: local.user, password: local.pass };

	if (node.json_mode == 'custom' && trim(node.custom_json || '') != '')
		return apply_json_override({ tag }, node, true, 'outbound', warnings);

	let has_detour = (node.detour && node.detour != node.id && node_map[node.detour]);

	// WireGuard in sing-box 1.11+/1.14+ uses top-level `endpoints`
	if (node.protocol == 'wireguard') {
		let peer = {
			address: node.address,
			port: +node.port,
			public_key: node.wg_public_key || '',
			allowed_ips: [ '0.0.0.0/0', '::/0' ]
		};
		if (node.wg_preshared_key)
			peer.pre_shared_key = node.wg_preshared_key;
		if (+(node.wg_keepalive || 0) > 0)
			peer.persistent_keepalive_interval = +node.wg_keepalive;
		let resv = parse_reserved_bytes(node.wg_reserved);
		if (resv)
			peer.reserved = resv;

		let ep = {
			type: 'wireguard',
			tag,
			address: split_csv(node.wg_address || '10.0.0.2/32'),
			private_key: node.wg_private_key || '',
			peers: [ peer ],
			mtu: +(node.wg_mtu || 1280)
		};
		if (node.udp_fragment == '1')
			ep.udp_fragment = true;
		if (has_detour)
			ep.detour = `node_${node.detour}`;
		else
			ep.routing_mark = CORE_MARK;
		return apply_json_override(ep, node, true, 'outbound', warnings);
	}

	let base = {
		tag,
		server: node.address,
		server_port: +node.port
	};
	if (node.tcp_fast_open == '1')
		base.tcp_fast_open = true;
	if (node.tcp_mptcp == '1')
		base.tcp_multi_path = true;
	if (node.udp_fragment == '1')
		base.udp_fragment = true;
	if (has_detour)
		base.detour = `node_${node.detour}`;
	else
		base.routing_mark = CORE_MARK;

	if (node.domain_strategy == 'UseIPv4' || node.domain_strategy == 'ForceIPv4')
		base.domain_resolver = { server: 'dns-local', strategy: 'ipv4_only' };
	else if (node.domain_strategy == 'UseIPv6' || node.domain_strategy == 'ForceIPv6')
		base.domain_resolver = { server: 'dns-local', strategy: 'ipv6_only' };
	else if (node.domain_strategy == 'UseIPv4v6' || node.domain_strategy == 'ForceIPv4v6')
		base.domain_resolver = { server: 'dns-local', strategy: 'prefer_ipv4' };
	else if (node.domain_strategy == 'UseIPv6v4' || node.domain_strategy == 'ForceIPv6v4')
		base.domain_resolver = { server: 'dns-local', strategy: 'prefer_ipv6' };
	else
		base.domain_resolver = { server: 'dns-local' };

	let o = null;

	if (node.protocol == 'naive') {
		if (!caps['sing-box'].naive_outbound) {
			push(warnings, {
				code: 'naive_unsupported',
				node: node.id,
				message: `Node "${node.name}" uses naive protocol, but the installed sing-box (${caps['sing-box'].version}) was built without with_naive_outbound.`
			});
		}
		o = {
			...base,
			type: 'naive',
			username: node.username || '',
			password: node.password || '',
			tls: sb_tls_for(node, 'tls', warnings)
		};
		if (node.insecure_concurrency && +node.insecure_concurrency > 0)
			o.insecure_concurrency = +node.insecure_concurrency;
		if (node.naive_quic == '1') {
			o.quic = true;
			if (trim(node.naive_quic_cc || '') != '')
				o.quic_congestion_control = trim(node.naive_quic_cc);
		}
		if (trim(node.http_headers || '') != '') {
			try {
				let eh = json(node.http_headers);
				if (type(eh) == 'object' && eh != null) o.extra_headers = eh;
			}
			catch (e) {}
		}
		if (node.udp_over_tcp == '1')
			o.udp_over_tcp = true;
	}
	else if (node.protocol == 'hysteria2') {
		o = {
			...base,
			type: 'hysteria2',
			password: node.password || '',
			tls: sb_tls_for(node, 'tls', warnings)
		};
		if (+(node.up_mbps || 0) > 0)
			o.up_mbps = +node.up_mbps;
		if (+(node.down_mbps || 0) > 0)
			o.down_mbps = +node.down_mbps;
		if (node.obfs_type == 'salamander' && node.obfs_password)
			o.obfs = { type: 'salamander', password: node.obfs_password };
		if (node.hop_ports) {
			let ranges = format_sb_port_ranges(node.hop_ports);
			if (length(ranges)) {
				o.server_ports = ranges;
				o.hop_interval = format_duration(node.hop_interval, '30s');
			}
		}
	}
	else if (node.protocol == 'vless') {
		o = {
			...base,
			type: 'vless',
			uuid: node.uuid || ''
		};
		if (node.flow && (node.transport || 'tcp') == 'tcp')
			o.flow = replace(node.flow, /-udp443$/, '');
		if (node.packet_encoding in [ 'packetaddr', 'xudp' ])
			o.packet_encoding = node.packet_encoding;
		let tls = sb_tls_for(node, 'tls', warnings);
		if (tls) o.tls = tls;
		let tr = sb_transport_for(node);
		if (tr) o.transport = tr;
	}
	else if (node.protocol == 'vmess') {
		o = {
			...base,
			type: 'vmess',
			uuid: node.uuid || '',
			security: node.vmess_security || 'auto',
			alter_id: 0
		};
		if (node.vmess_global_padding == '1')
			o.global_padding = true;
		if (node.vmess_auth_len == '1')
			o.authenticated_length = true;
		if (node.packet_encoding in [ 'packetaddr', 'xudp' ])
			o.packet_encoding = node.packet_encoding;
		let tls = sb_tls_for(node, 'none', warnings);
		if (tls) o.tls = tls;
		let tr = sb_transport_for(node);
		if (tr) o.transport = tr;
	}
	else if (node.protocol == 'trojan') {
		o = {
			...base,
			type: 'trojan',
			password: node.password || ''
		};
		let tls = sb_tls_for(node, 'tls', warnings);
		if (tls) o.tls = tls;
		let tr = sb_transport_for(node);
		if (tr) o.transport = tr;
	}
	else if (node.protocol == 'shadowsocks') {
		o = {
			...base,
			type: 'shadowsocks',
			method: node.method || '2022-blake3-aes-128-gcm',
			password: node.password || ''
		};
		if (trim(node.ss_plugin || '') != '') {
			o.plugin = trim(node.ss_plugin);
			if (trim(node.ss_plugin_opts || '') != '')
				o.plugin_opts = trim(node.ss_plugin_opts);
		}
		if (node.udp_over_tcp == '1')
			o.udp_over_tcp = (+(node.uot_version || 2) == 1) ? { enabled: true, version: 1 } : true;
	}
	else if (node.protocol == 'tuic') {
		let tls = sb_tls_for(node, 'tls', warnings);
		if (!tls.alpn)
			tls.alpn = [ 'h3' ];
		o = {
			...base,
			type: 'tuic',
			uuid: node.uuid || '',
			password: node.password || '',
			congestion_control: node.congestion_control || 'bbr',
			udp_relay_mode: node.udp_relay_mode || 'native',
			tls
		};
		if (node.tuic_zero_rtt == '1')
			o.zero_rtt_handshake = true;
		if (trim(node.tuic_heartbeat || '') != '')
			o.heartbeat = format_duration(node.tuic_heartbeat, '10s');
	}
	else if (node.protocol == 'anytls') {
		o = {
			...base,
			type: 'anytls',
			password: node.password || '',
			tls: sb_tls_for(node, 'tls', warnings)
		};
		if (trim(node.anytls_idle_check || '') != '')
			o.idle_session_check_interval = format_duration(node.anytls_idle_check, '30s');
		if (trim(node.anytls_idle_timeout || '') != '')
			o.idle_session_timeout = format_duration(node.anytls_idle_timeout, '30s');
		if (+(node.anytls_min_idle || 0) > 0)
			o.min_idle_session = +node.anytls_min_idle;
	}
	else if (node.protocol == 'http') {
		o = { ...base, type: 'http' };
		if (node.username) {
			o.username = node.username;
			o.password = node.password || '';
		}
		if (trim(node.ws_path || '') != '' && node.ws_path != '/')
			o.path = trim(node.ws_path);
		if (trim(node.http_headers || '') != '') {
			try {
				let hh = json(node.http_headers);
				if (type(hh) == 'object' && hh != null) o.headers = hh;
			}
			catch (e) {}
		}
		if (node.security == 'tls')
			o.tls = sb_tls_for(node, 'tls', warnings);
	}
	else {
		o = { ...base, type: 'socks', version: (node.socks_version in [ '4', '4a', '5' ]) ? node.socks_version : '5' };
		if (node.username) {
			o.username = node.username;
			o.password = node.password || '';
		}
		if (node.udp_over_tcp == '1')
			o.udp_over_tcp = true;
	}

	if (node.mux == '1' && (node.protocol in [ 'vless', 'vmess', 'trojan', 'shadowsocks' ]) && !node.flow) {
		o.multiplex = {
			enabled: true,
			protocol: (node.mux_protocol in [ 'smux', 'yamux', 'h2mux' ]) ? node.mux_protocol : 'h2mux',
			max_connections: +(node.mux_concurrency || 4)
		};
		if (node.mux_padding == '1')
			o.multiplex.padding = true;
	}

	return apply_json_override(o, node, true, 'outbound', warnings);
}

function generate_singbox(cfg, match_mod, dnscrypt_listen, caps, acl_ips_map, extra_opts) {
	acl_ips_map ??= {};
	extra_opts ??= {};
	let g = cfg.globals;
	let prof = cfg.profile;
	let warnings = [];
	let level = (g.log_level == 'none') ? 'fatal' : (g.log_level || 'warn');
	if (level == 'warning')
		level = 'warn';

	let fakedns_on = (g.fakedns_enabled == '1' && prof.fakedns == '1');

	let tproxy_in = {
		type: 'tproxy',
		tag: 'tproxy-in',
		listen: g.ipv6 == '1' ? '::' : '0.0.0.0',
		listen_port: +(g.tproxy_port || 12345)
	};
	if (g.udp_tproxy != '1')
		tproxy_in.network = 'tcp';
	let inbounds = [
		tproxy_in,
		{
			type: 'direct',
			tag: 'dns-in',
			listen: (g.ipv6 == '1' || has_kernel_ipv6()) ? '::' : '0.0.0.0',
			listen_port: +(g.dns_port || 1053)
		},
		{
			type: 'socks',
			tag: 'socks-in',
			listen: '127.0.0.1',
			listen_port: +(g.socks_port || 1080)
		}
	];
	// Same as tproxy-in, with their own UDP session tables (see udp_steer_classes).
	if (g.udp_tproxy == '1')
		for (let l in udp_steer_listeners(g))
			push(inbounds, { ...tproxy_in, tag: l.tag, listen_port: l.port, network: 'udp' });
	for (let a in (cfg.acls || [])) {
		let l = (a.enabled == '1' && a.action == 'proxy') ? acl_listener(g, a) : null;
		if (l) push(inbounds, { ...tproxy_in, tag: l.tag, listen_port: l.port });
	}

	let bridge_map = extra_opts.bridge_map || {};
	let node_map = {};
	for (let n in cfg.nodes) {
		if (n.enabled != '1')
			continue;
		if (!bridge_map[n.id] && node_required_core(n) == 'xray')
			continue;
		node_map[n.id] = n;
	}

	let active_set = {};
	for (let aid in active_node_ids(cfg))
		active_set[aid] = true;
	let active_bal = active_balancer_set(cfg);

	let emitted_nodes = {};
	let outbounds = [];
	let endpoints = [];
	let node_hosts = [];
	for (let n in cfg.nodes) {
		if (n.enabled != '1' || !active_set[n.id])
			continue;
		if (bridge_map[n.id]) {
			let bm = bridge_map[n.id];
			push(outbounds, {
				type: 'socks',
				tag: `node_${n.id}`,
				server: '127.0.0.1',
				server_port: +bm.port,
				version: '5',
				username: bm.user,
				password: bm.pass
			});
			emitted_nodes[n.id] = true;
			let nh = lc(effective_node_host(n));
			if (match_mod.is_domain(nh))
				push(node_hosts, nh);
			continue;
		}
		if (node_required_core(n) == 'xray')
			continue;
		let obj = singbox_outbound(n, caps, warnings, node_map);
		if (obj.type == 'wireguard')
			push(endpoints, obj);
		else
			push(outbounds, obj);
		emitted_nodes[n.id] = true;
		let nh = lc(effective_node_host(n));
		if (match_mod.is_domain(nh))
			push(node_hosts, nh);
	}

	// Emit system kernel interface outbounds (wg0, awg0, tun0, etc.)
	let iface_tags = {};
	for (let ifn in collect_referenced_ifaces(cfg)) {
		let itag = iface_tag(ifn);
		iface_tags[ifn] = itag;
		push(outbounds, {
			type: 'direct',
			tag: itag,
			bind_interface: ifn,
			routing_mark: DIRECT_MARK
		});
	}

	// Emit sing-box urltest balancers
	let valid_bal = {};
	for (let b in (cfg.balancers || [])) {
		if (b.enabled == '0' || !active_bal[b.id]) continue;
		let members = [];
		for (let m in to_arr(b.member)) {
			let ifn = parse_iface_dest(m);
			if (ifn && iface_tags[ifn]) push(members, iface_tags[ifn]);
			else if (emitted_nodes[m]) push(members, `node_${m}`);
		}
		if (!length(members)) {
			push(warnings, { code: 'balancer_empty', balancer: b.id, message: `Balancer "${b.name || b.id}" has no enabled members.` });
			continue;
		}
		let btag = `bal_${b.id}`;
		valid_bal[b.id] = btag;
		if (b.strategy == 'load_balance') {
			push(warnings, {
				code: 'balancer_load_balance_singbox',
				balancer: b.id,
				message: `Balancer "${b.name || b.id}" uses Load balance, which is only native in xray-core; sing-box uses Lowest latency (urltest) instead.`
			});
		}
		let interval = +(b.interval || 180);
		if (interval < 30) interval = 30;
		let tolerance = (b.strategy == 'failover') ? 10000 : +(b.tolerance || 50);
		push(outbounds, {
			type: 'urltest',
			tag: btag,
			outbounds: members,
			url: trim(b.test_url || '') || DEFAULT_PROBE_URL,
			interval: `${interval}s`,
			tolerance,
			interrupt_exist_connections: false
		});
	}

	let resolve_sb_dest = (dest) => {
		if (!dest || dest == '') return null;
		let ifn = parse_iface_dest(dest);
		if (ifn && iface_tags[ifn]) return iface_tags[ifn];
		let bid = parse_bal_dest(dest);
		if (bid && valid_bal[bid]) return valid_bal[bid];
		if (emitted_nodes[dest]) return `node_${dest}`;
		return null;
	};

	push(outbounds, { type: 'direct', tag: 'direct', routing_mark: DIRECT_MARK });

	let def_node_tag = resolve_sb_dest(prof.default_node);

	// Native sing-box 1.12+/1.14+ typed DNS servers
	let dns_servers = [
		{
			type: 'udp',
			tag: 'dns-lan',
			server: '127.0.0.1',
			server_port: 53
		},
		{
			type: 'udp',
			tag: 'dns-local',
			server: dnscrypt_listen?.host || '127.0.0.1',
			server_port: +(dnscrypt_listen?.port || 5353)
		}
	];
	if (fakedns_on) {
		let fip = {
			type: 'fakeip',
			tag: 'dns-fake',
			inet4_range: g.fakedns_v4 || '198.18.0.0/16'
		};
		if (g.ipv6 == '1')
			fip.inet6_range = g.fakedns_v6 || '2001:2::/48';
		push(dns_servers, fip);
	}
	let remote_ep = g.remote_dns ? parse_dns_endpoint(g.remote_dns) : null;
	let remote_dns_direct = (g.remote_dns_detour == 'direct');
	let sb_remote_tags = {};
	let sb_remote_idx = 0;
	let ensure_sb_remote_dns = (detour_tag) => {
		if (!remote_ep) return null;
		let eff_detour = remote_dns_direct ? null : detour_tag;
		let key = eff_detour || '__direct__';
		if (sb_remote_tags[key])
			return sb_remote_tags[key];
		sb_remote_idx++;
		let tag = (sb_remote_idx == 1) ? 'dns-remote' : `dns-remote-${sb_remote_idx}`;
		let rsrv = sb_dns_server(remote_ep, tag, eff_detour, match_mod);
		if (!rsrv) return null;
		push(dns_servers, rsrv);
		sb_remote_tags[key] = tag;
		return tag;
	};
	let def_remote_dns_tag = (def_node_tag || remote_dns_direct) ? ensure_sb_remote_dns(def_node_tag) : null;

	let dns_rules = [];
	let lan_suffixes = [ 'lan', 'home.arpa', 'arpa' ];
	for (let s in (extra_opts.lan_suffixes || []))
		if (!(s in lan_suffixes)) push(lan_suffixes, s);
	let lan_rule = { domain_suffix: lan_suffixes, domain_regex: [ '^[^.]+$' ], server: 'dns-lan' };
	push(dns_rules, lan_rule);
	if (length(node_hosts))
		push(dns_rules, { domain: node_hosts, server: 'dns-local' });

	// Static Hosts overrides (exact hostname -> IP)
	let dns_hosts_map = parse_dns_hosts(g.dns_hosts, match_mod, warnings);
	if (length(keys(dns_hosts_map))) {
		push(dns_servers, {
			type: 'hosts',
			tag: 'dns-hosts',
			predefined: dns_hosts_map
		});
		push(dns_rules, { domain: keys(dns_hosts_map), server: 'dns-hosts' });
	}

	// Suppress AAAA answers when IPv6 proxying is disabled so dual-stack clients do not leak direct IPv6
	if (g.ipv6 != '1')
		push(dns_rules, { query_type: [ 'AAAA' ], action: 'predefined', rcode: 'NOERROR' });

	// Per-domain custom DNS rules (longest suffix first)
	let custom_dns_rules = parse_dns_domain_rules(g.dns_domain, match_mod, warnings);
	let custom_dns_idx = 0;
	for (let cdr in custom_dns_rules) {
		custom_dns_idx++;
		if (!cdr.direct && !def_node_tag) {
			push(dns_rules, { domain_suffix: [ cdr.domain ], action: 'predefined', rcode: 'REFUSED' });
			push(warnings, { code: 'dns_rule_missing_dest', message: `Custom DNS rule for ${cdr.domain} requires a proxy destination, but none is active; failing closed (refused).` });
			continue;
		}
		let ctag = `dns-dom-${custom_dns_idx}`;
		let detour = cdr.direct ? null : def_node_tag;
		let csrv = sb_dns_server(cdr.ep, ctag, detour, match_mod);
		if (!csrv) continue;
		push(dns_servers, csrv);
		push(dns_rules, { domain_suffix: [ cdr.domain ], server: ctag });
	}

	let route_rules = [
		{ inbound: 'dns-in', action: 'hijack-dns' },
		{ inbound: [ 'tproxy-in', 'socks-in' ], action: 'sniff' }
	];

	let parse_sb_ports = (spec) => {
		let ps = [];
		let pr = [];
		for (let raw_p in split_csv(spec)) {
			let pm = match(raw_p, /^([0-9]+)([-:]([0-9]+))?$/);
			if (!pm) continue;
			if (pm[3]) push(pr, `${pm[1]}:${pm[3]}`);
			else push(ps, +pm[1]);
		}
		return { ps, pr };
	};

	// Without FakeDNS every such address is a stale answer. With it, sing-box rejects unknown ones itself.
	if (!fakedns_on)
		push(route_rules, {
			inbound: 'tproxy-in',
			ip_cidr: [ g.fakedns_v4 || '198.18.0.0/16', ...(g.ipv6 == '1' ? [ g.fakedns_v6 || '2001:2::/48' ] : []) ],
			action: 'reject'
		});

	// Device ACL forced-proxy overrides (evaluated BEFORE routing rules; fail-closed if node missing)
	for (let a in (cfg.acls || [])) {
		if (a.enabled != '1' || a.action != 'proxy')
			continue;
		let ips = acl_ips_map[a.id] || [];
		let own = acl_listener(g, a);
		if (!length(ips) && !own) {
			if (a.match_type == 'mac')
				push(warnings, { code: 'acl_mac_offline', acl: a.id, message: `Device ACL "${a.name || a.target}" (MAC ${a.target}) has no active IP lease yet; proxy override will apply once it acquires an IP.` });
			continue;
		}
		let cidrs = filter(map(ips, normalize_cidr), (x) => x != null);
		if (!length(cidrs) && !own)
			continue;

		let from = own ? { inbound: [ own.tag ] } : { inbound: 'tproxy-in', source_ip_cidr: cidrs };
		let base_rr = { ...from };
		if (a.node && a.node != '') {
			let resolved = resolve_sb_dest(a.node);
			if (resolved)
				base_rr.outbound = resolved;
			else {
				base_rr.action = 'reject';
				push(warnings, { code: 'acl_missing_node', acl: a.id, message: `Device ACL "${a.name || a.target}" targets an unavailable destination; failing closed (blocked) instead of leaking direct.` });
			}
		}
		else if (def_node_tag) {
			base_rr.outbound = def_node_tag;
		}
		else {
			base_rr.action = 'reject';
			push(warnings, { code: 'acl_no_default_node', acl: a.id, message: `Device ACL "${a.name || a.target}" uses Profile default, but no default destination is active; failing closed.` });
		}

		let block_acl_quic = (g.block_quic == '1' && base_rr.outbound && !a.udp_ports);
		if (a.tcp_ports || a.udp_ports) {
			let rt = { ...base_rr, network: 'tcp' };
			if (a.tcp_ports) {
				let tp = parse_sb_ports(a.tcp_ports);
				if (length(tp.ps)) rt.port = tp.ps;
				if (length(tp.pr)) rt.port_range = tp.pr;
			}
			push(route_rules, rt);

			if (block_acl_quic)
				push(route_rules, { ...from, network: 'udp', port: [ 80, 443 ], action: 'reject' });

			let ru = { ...base_rr, network: 'udp' };
			if (a.udp_ports) {
				let up = parse_sb_ports(a.udp_ports);
				if (length(up.ps)) ru.port = up.ps;
				if (length(up.pr)) ru.port_range = up.pr;
			}
			push(route_rules, ru);
		}
		else {
			if (block_acl_quic)
				push(route_rules, { ...from, network: 'udp', port: [ 80, 443 ], action: 'reject' });
			push(route_rules, base_rr);
		}
	}

	for (let r in cfg.rules) {
		if (r.enabled != '1')
			continue;
		if (r.profile && r.profile != '' && r.profile != prof.id)
			continue;

		let m = rule_matchers(r, match_mod, extra_opts.list_entries_map, extra_opts.unknown_geosite_tags);
		let has_target_spec = (length(to_arr(r.entry)) > 0 || length(to_arr(r.remote_list)) > 0);
		// Expand geosite: tags via native protobuf extractor for sing-box (which has no native .dat reader)
		for (let tag in m.sb_geosite) {
			let exp = extra_opts.expand_geosite ? extra_opts.expand_geosite(tag) : null;
			if (exp) {
				for (let d in (exp.domain || [])) push(m.sb_domain, d);
				for (let ds in (exp.domain_suffix || [])) push(m.sb_domain_suffix, ds);
				for (let kw in (exp.domain_keyword || [])) push(m.sb_domain_keyword, kw);
			}
			else {
				push(warnings, { code: 'singbox_geosite_unexpanded', rule: r.id, message: `Rule "${r.name}" uses geosite:${tag}, which requires geosite.dat when running sing-box (or switch engine to xray-core).` });
			}
		}
		for (let tag in m.sb_geoip) {
			let exp = extra_opts.expand_geoip ? extra_opts.expand_geoip(tag) : null;
			if (exp && exp.found && !exp.too_large) {
				for (let c4 in (exp.v4 || [])) push(m.sb_ip_cidr, c4);
				for (let c6 in (exp.v6 || [])) push(m.sb_ip_cidr, c6);
			}
			else if (exp && exp.too_large) {
				push(warnings, { code: 'singbox_geoip_too_large', rule: r.id, message: `Rule "${r.name}" uses geoip:${tag}, which is too large to expand inline for sing-box (switch to xray-core or use an IP list).` });
			}
			else {
				push(warnings, { code: 'singbox_geoip_unsupported', rule: r.id, message: `Rule "${r.name}" uses geoip:${tag}, which requires geoip.dat (or explicit CIDR entries) under sing-box.` });
			}
		}

		let target_action = {};
		let resolved_out = null;
		let missing_dest = false;
		if (r.action == 'block') {
			target_action.action = 'reject';
		}
		else if (r.action == 'proxy') {
			let dest_id = (r.node && r.node != '') ? r.node : (prof.default_node || '');
			resolved_out = dest_id ? resolve_sb_dest(dest_id) : null;
			if (resolved_out)
				target_action.outbound = resolved_out;
			else {
				missing_dest = true;
				push(warnings, { code: 'rule_no_node', rule: r.id, message: `Rule "${r.name}" targets proxy but no valid destination is configured.` });
				if (dest_id != '' || r.kill_switch == '1' || cfg.killswitch?.mode == 'strict')
					target_action.action = 'reject';
				else
					continue;
			}
		}
		else {
			target_action.outbound = 'direct';
		}

		let has_dom = (length(m.sb_domain) > 0 || length(m.sb_domain_suffix) > 0 || length(m.sb_domain_keyword) > 0);
		let has_ip = (length(m.sb_ip_cidr) > 0);
		if (has_target_spec && !has_dom && !has_ip) {
			push(warnings, { code: 'rule_empty_matchers', rule: r.id, message: `Rule "${r.name || r.id}" has no valid domain or IP entries; skipped so port/network filters do not match unrelated traffic.` });
			continue;
		}

		let dns_target = 'dns-local';
		let dns_reject = false;
		if (r.action == 'proxy') {
			if (fakedns_on && r.fakedns == '1') dns_target = 'dns-fake';
			else if (missing_dest) dns_reject = true;
			else {
				let rdns = ensure_sb_remote_dns(resolved_out);
				if (rdns) dns_target = rdns;
			}
		}

		let dom_fields = {};
		if (length(m.sb_domain)) dom_fields.domain = m.sb_domain;
		if (length(m.sb_domain_suffix)) dom_fields.domain_suffix = m.sb_domain_suffix;
		if (length(m.sb_domain_keyword)) dom_fields.domain_keyword = m.sb_domain_keyword;

		let shared = {};
		let has_extra = false;
		if (r.network && r.network != 'tcp,udp') { shared.network = r.network; has_extra = true; }
		let protos = parse_sniff_protocols(r.sniff_protocol);
		if (length(protos)) { shared.protocol = protos; has_extra = true; }
		if (r.ports) {
			let rp = parse_sb_ports(r.ports);
			if (length(rp.ps)) { shared.port = rp.ps; has_extra = true; }
			if (length(rp.pr)) { shared.port_range = rp.pr; has_extra = true; }
		}
		let src_cidrs = parse_source_ips(r.source_ip, match_mod, true);
		if (length(src_cidrs)) {
			shared.source_ip_cidr = src_cidrs;
			has_extra = true;
		}

		let direct_override_dns = ((fakedns_on || (prof.default_action == 'proxy' && !def_node_tag)) && (r.action == 'direct' || r.action == 'zapret'));
		if (has_dom && dns_reject) {
			push(dns_rules, { ...dom_fields, action: 'predefined', rcode: 'REFUSED' });
		}
		else if (has_dom && (dns_target == 'dns-fake' || substr(dns_target, 0, 10) == 'dns-remote' || direct_override_dns)) {
			let dr = { ...dom_fields, server: dns_target };
			if (dns_target == 'dns-fake')
				dr.query_type = (g.ipv6 == '1') ? [ 'A', 'AAAA' ] : [ 'A' ];
			push(dns_rules, dr);
		}

		// Split domain and IP matchers into separate rules so a rule matches domain OR IP.
		// When block_quic=1, reject UDP 80/443 only for proxied rules (preserving direct/zapret QUIC).
		let block_sb_quic = (g.block_quic == '1' && r.action == 'proxy' && !missing_dest && !r.ports && r.network != 'tcp');
		if (has_dom && has_ip) {
			if (block_sb_quic) {
				push(route_rules, { action: 'reject', ...shared, inbound: 'tproxy-in', network: 'udp', port: [ 80, 443 ], ...dom_fields });
				push(route_rules, { action: 'reject', ...shared, inbound: 'tproxy-in', network: 'udp', port: [ 80, 443 ], ip_cidr: m.sb_ip_cidr });
			}
			push(route_rules, { ...target_action, ...shared, ...dom_fields });
			push(route_rules, { ...target_action, ...shared, ip_cidr: m.sb_ip_cidr });
		}
		else if (has_dom) {
			if (block_sb_quic)
				push(route_rules, { action: 'reject', ...shared, inbound: 'tproxy-in', network: 'udp', port: [ 80, 443 ], ...dom_fields });
			push(route_rules, { ...target_action, ...shared, ...dom_fields });
		}
		else if (has_ip) {
			if (block_sb_quic)
				push(route_rules, { action: 'reject', ...shared, inbound: 'tproxy-in', network: 'udp', port: [ 80, 443 ], ip_cidr: m.sb_ip_cidr });
			push(route_rules, { ...target_action, ...shared, ip_cidr: m.sb_ip_cidr });
		}
		else if (has_extra) {
			if (block_sb_quic)
				push(route_rules, { action: 'reject', ...shared, inbound: 'tproxy-in', network: 'udp', port: [ 80, 443 ] });
			push(route_rules, { ...target_action, ...shared });
		}
	}

	let final_out = 'direct';
	if (prof.default_action == 'proxy') {
		if (def_node_tag) {
			if (g.block_quic == '1')
				push(route_rules, { inbound: 'tproxy-in', network: 'udp', port: [ 80, 443 ], action: 'reject' });
			final_out = def_node_tag;
		}
		else {
			push(route_rules, { action: 'reject' });
			push(warnings, { code: 'missing_default_node', profile: prof.id, message: `Profile "${prof.name || prof.id}" defaults to proxy, but default destination "${prof.default_node || '(none)'}" is missing or disabled; failing closed (blocked).` });
		}
	}
	else if (prof.default_action == 'block') {
		push(route_rules, { action: 'reject' });
	}

	extend_tproxy_inbound(route_rules, 'inbound', inbounds);

	// sing-box 1.12+ forbids setting dns.final to a fakeip server; use a catch-all rule instead.
	if (prof.default_action == 'proxy' && !def_node_tag)
		push(dns_rules, { action: 'predefined', rcode: 'REFUSED' });
	else if (fakedns_on && prof.default_action == 'proxy' && def_node_tag)
		push(dns_rules, { query_type: (g.ipv6 == '1') ? [ 'A', 'AAAA' ] : [ 'A' ], server: 'dns-fake' });

	let dns_doc = {
		servers: dns_servers,
		rules: dns_rules,
		final: (!fakedns_on && prof.default_action == 'proxy' && def_node_tag && def_remote_dns_tag) ? def_remote_dns_tag : 'dns-local',
		strategy: (g.ipv6 != '1' || g.dns_strategy == 'UseIPv4') ? 'ipv4_only' : 'prefer_ipv4'
	};

	let doc = {
		log: { disabled: g.log_level == 'none', level, timestamp: true },
		dns: dns_doc,
		inbounds,
		outbounds,
		route: {
			rules: route_rules,
			final: final_out,
			default_domain_resolver: (prof.real_dns_for_geoip == '1' && def_remote_dns_tag) ? def_remote_dns_tag : 'dns-local',
			auto_detect_interface: false
		},
		experimental: {
			cache_file: {
				enabled: true,
				path: '/var/run/breakfree/singbox-cache.db',
				store_fakeip: fakedns_on
			}
		}
	};
	if (length(endpoints))
		doc.endpoints = endpoints;

	return { core: 'sing-box', config: doc, warnings };
}

function pct_decode(s) {
	if (type(s) != 'string')
		return '';
	return replace(s, /%([0-9A-Fa-f]{2})/g, (m, h) => chr(hex(h)));
}

function b64_decode_flex(s) {
	let clean = replace(replace(trim(s || ''), /-/g, '+'), /_/g, '/');
	let rem = length(clean) % 4;
	if (rem == 2) clean += '==';
	else if (rem == 3) clean += '=';
	try {
		return b64dec(clean);
	}
	catch (e) {
		return null;
	}
}

const QUERY_KEEP_PLUS = { ech: true, pbk: true, pqv: true, encryption: true, pcs: true, pinSHA256: true, sid: true };

function parse_query(qs) {
	let out = {};
	for (let pair in split(qs || '', '&')) {
		if (pair == '')
			continue;
		let eq = index(pair, '=');
		if (eq < 0) {
			out[pct_decode(replace(pair, /\+/g, ' '))] = '';
		}
		else {
			let k = pct_decode(replace(substr(pair, 0, eq), /\+/g, ' '));
			let raw_v = substr(pair, eq + 1);
			out[k] = pct_decode(QUERY_KEEP_PLUS[k] ? raw_v : replace(raw_v, /\+/g, ' '));
		}
	}
	return out;
}

// Parse vless://, vmess://, hysteria2://, hy2://, trojan://, ss://, tuic://, anytls://, naive+https://, http://, socks5://
function parse_share_link(raw) {
	if (type(raw) != 'string')
		return { error: 'empty input' };
	let uri = trim(raw);

	// Special case: vmess://<base64-json>
	if (match(uri, /^vmess:\/\//i)) {
		let b64 = substr(uri, 8);
		let dec = b64_decode_flex(b64);
		if (dec) {
			let j = null;
			try { j = json(dec); } catch (e) { j = null; }
			if (type(j) == 'object' && j.add && j.port) {
				let net = lc(j.net || 'tcp');
				let tr = (net == 'ws' || net == 'grpc' || net == 'httpupgrade') ? net : 'tcp';
				return {
					node: {
						name: j.ps || `VMess ${j.add}`,
						protocol: 'vmess',
						core: 'auto',
						address: `${j.add}`,
						port: `${j.port}`,
						uuid: `${j.id || ''}`,
						vmess_security: j.scy || 'auto',
						security: (j.tls == 'tls' || j.tls == '1') ? 'tls' : 'none',
						transport: tr,
						sni: j.sni || j.host || `${j.add}`,
						alpn: j.alpn || '',
						fingerprint: j.fp || '',
						ws_host: j.host || '',
						ws_path: j.path || '/',
						grpc_service: tr == 'grpc' ? (j.path || '') : '',
						domain_strategy: 'UseIPv4'
					}
				};
			}
		}
	}

	let m = match(uri, /^([a-z0-9+.-]+):\/\/([^#? \t\r\n]+)(\?[^# \t\r\n]*)?(#.*)?$/i);
	if (!m)
		return { error: 'invalid URI syntax' };

	let scheme = lc(m[1]);
	let authority = m[2];
	let q = parse_query(m[3] ? substr(m[3], 1) : '');
	let name = m[4] ? pct_decode(substr(m[4], 1)) : '';

	// Shadowsocks: ss://BASE64(method:pass)@host:port or ss://BASE64(method:pass@host:port)
	if (scheme == 'ss') {
		let ss_plugin = '';
		let ss_plugin_opts = '';
		if (q.plugin && trim(q.plugin) != '') {
			let pstr = trim(q.plugin);
			let semi = index(pstr, ';');
			if (semi >= 0) {
				ss_plugin = trim(substr(pstr, 0, semi));
				ss_plugin_opts = trim(substr(pstr, semi + 1));
			}
			else {
				ss_plugin = pstr;
			}
		}
		let at = rindex(authority, '@');
		let method = '';
		let password = '';
		let hostport = '';
		if (at >= 0) {
			let uinfo = substr(authority, 0, at);
			hostport = substr(authority, at + 1);
			let dec = (index(uinfo, ':') >= 0) ? pct_decode(uinfo) : (b64_decode_flex(uinfo) || pct_decode(uinfo));
			let col = index(dec, ':');
			if (col < 0) return { error: 'invalid ss credentials' };
			method = substr(dec, 0, col);
			password = substr(dec, col + 1);
		}
		else {
			let dec = b64_decode_flex(authority);
			if (!dec) return { error: 'invalid base64 ss URI' };
			let at2 = rindex(dec, '@');
			if (at2 < 0) return { error: 'invalid ss payload' };
			let cred = substr(dec, 0, at2);
			hostport = substr(dec, at2 + 1);
			let col = index(cred, ':');
			if (col < 0) return { error: 'invalid ss credentials' };
			method = substr(cred, 0, col);
			password = substr(cred, col + 1);
		}
		let slash = index(hostport, '/');
		if (slash >= 0) hostport = substr(hostport, 0, slash);
		let v6 = match(hostport, /^\[([^\]]+)\]:([0-9]+)$/);
		let host = v6 ? v6[1] : '';
		let port = v6 ? v6[2] : '';
		if (!v6) {
			let c2 = rindex(hostport, ':');
			if (c2 < 0) return { error: 'invalid ss host:port' };
			host = substr(hostport, 0, c2);
			port = substr(hostport, c2 + 1);
		}
		return {
			node: {
				name: name || `SS ${host}`,
				protocol: 'shadowsocks',
				core: 'auto',
				address: host,
				port,
				method,
				password,
				ss_plugin,
				ss_plugin_opts,
				domain_strategy: 'UseIPv4'
			}
		};
	}

	let at = rindex(authority, '@');
	let userinfo = (at >= 0) ? substr(authority, 0, at) : '';
	let hostport = (at >= 0) ? substr(authority, at + 1) : authority;
	let slash = index(hostport, '/');
	if (slash >= 0)
		hostport = substr(hostport, 0, slash);

	let host = '';
	let port = '443';
	let v6 = match(hostport, /^\[([^\]]+)\](:([0-9]+))?$/);
	if (v6) {
		host = v6[1];
		port = v6[3] || '443';
	}
	else {
		let colon = rindex(hostport, ':');
		if (colon >= 0) {
			host = substr(hostport, 0, colon);
			port = substr(hostport, colon + 1);
		}
		else {
			host = hostport;
		}
	}

	if (!host || !match(port, /^[0-9]+$/))
		return { error: 'invalid host or port' };

	if (scheme == 'hysteria2' || scheme == 'hy2') {
		return {
			node: {
				name: name || `HY2 ${host}`,
				protocol: 'hysteria2',
				core: 'auto',
				address: host,
				port,
				password: pct_decode(userinfo),
				sni: q.sni || host,
				insecure: (q.insecure == '1' || q.allowInsecure == '1') ? '1' : '0',
				pin_sha256: q.pinSHA256 || '',
				obfs_type: q.obfs || '',
				obfs_password: q['obfs-password'] || '',
				hop_ports: q.mport || '',
				hop_interval: q.mport_interval || q.hop_interval || '',
				up_mbps: q.upmbps || '',
				down_mbps: q.downmbps || '',
				domain_strategy: 'UseIPv4'
			}
		};
	}

	if (scheme == 'vless') {
		let raw_tr = lc(q.type || 'tcp');
		let norm_tr = (raw_tr == 'raw' || raw_tr == '') ? 'tcp' : raw_tr;
		return {
			node: {
				name: name || `VLESS ${host}`,
				protocol: 'vless',
				core: 'auto',
				address: host,
				port,
				uuid: pct_decode(userinfo),
				vless_encryption: (q.encryption && q.encryption != 'none') ? q.encryption : '',
				flow: q.flow || '',
				security: q.security || 'tls',
				transport: norm_tr,
				tcp_header_type: (q.headerType == 'http') ? 'http' : '',
				sni: q.sni || host,
				alpn: q.alpn || '',
				fingerprint: q.fp || 'chrome',
				reality_pbk: q.pbk || '',
				reality_sid: q.sid || '',
				reality_spx: q.spx || '',
				reality_pqv: q.pqv || '',
				tls_verify_name: q.vcn || '',
				pin_sha256: q.pcs || '',
				ech_config: q.ech || '',
				xhttp_host: q.host || '',
				xhttp_path: q.path || '/',
				xhttp_mode: q.mode || 'auto',
				xhttp_extra: q.extra || '',
				ws_host: q.host || '',
				ws_path: q.path || '/',
				grpc_service: q.serviceName || '',
				grpc_multi_mode: (q.mode == 'multi') ? '1' : '0',
				grpc_authority: q.authority || '',
				domain_strategy: 'UseIPv4'
			}
		};
	}

	if (scheme == 'naive+https' || scheme == 'naive') {
		let col = index(userinfo, ':');
		let user = col >= 0 ? pct_decode(substr(userinfo, 0, col)) : pct_decode(userinfo);
		let pass = col >= 0 ? pct_decode(substr(userinfo, col + 1)) : '';
		return {
			node: {
				name: name || `Naive ${host}`,
				protocol: 'naive',
				core: 'sing-box',
				address: host,
				port,
				username: user,
				password: pass,
				sni: q.sni || host,
				domain_strategy: 'UseIPv4'
			}
		};
	}

	if (scheme == 'trojan') {
		let raw_tr = lc(q.type || 'tcp');
		let norm_tr = (raw_tr == 'raw' || raw_tr == '') ? 'tcp' : raw_tr;
		return {
			node: {
				name: name || `Trojan ${host}`,
				protocol: 'trojan',
				core: 'auto',
				address: host,
				port,
				password: pct_decode(userinfo),
				security: q.security || 'tls',
				transport: norm_tr,
				tcp_header_type: (q.headerType == 'http') ? 'http' : '',
				sni: q.sni || host,
				alpn: q.alpn || '',
				fingerprint: q.fp || '',
				reality_pbk: q.pbk || '',
				reality_sid: q.sid || '',
				reality_spx: q.spx || '',
				reality_pqv: q.pqv || '',
				tls_verify_name: q.vcn || '',
				pin_sha256: q.pcs || '',
				ech_config: q.ech || '',
				ws_host: q.host || '',
				ws_path: q.path || '/',
				grpc_service: q.serviceName || '',
				grpc_multi_mode: (q.mode == 'multi') ? '1' : '0',
				xhttp_host: q.host || '',
				xhttp_path: q.path || '/',
				xhttp_mode: q.mode || 'auto',
				xhttp_extra: q.extra || '',
				insecure: (q.allowInsecure == '1' || q.insecure == '1') ? '1' : '0',
				domain_strategy: 'UseIPv4'
			}
		};
	}

	if (scheme == 'tuic') {
		let col = index(userinfo, ':');
		let uuid = col >= 0 ? pct_decode(substr(userinfo, 0, col)) : pct_decode(userinfo);
		let pass = col >= 0 ? pct_decode(substr(userinfo, col + 1)) : '';
		return {
			node: {
				name: name || `TUIC ${host}`,
				protocol: 'tuic',
				core: 'sing-box',
				address: host,
				port,
				uuid,
				password: pass,
				sni: q.sni || host,
				alpn: q.alpn || 'h3',
				congestion_control: q.congestion_control || 'bbr',
				udp_relay_mode: q.udp_relay_mode || 'native',
				tuic_zero_rtt: (q.zero_rtt_handshake == '1' || q.reduce_rtt == '1') ? '1' : '0',
				disable_sni: (q.disable_sni == '1') ? '1' : '0',
				insecure: (q.allow_insecure == '1' || q.insecure == '1') ? '1' : '0',
				domain_strategy: 'UseIPv4'
			}
		};
	}

	if (scheme == 'anytls') {
		return {
			node: {
				name: name || `AnyTLS ${host}`,
				protocol: 'anytls',
				core: 'sing-box',
				address: host,
				port,
				password: pct_decode(userinfo),
				sni: q.sni || host,
				alpn: q.alpn || '',
				fingerprint: q.fp || '',
				insecure: (q.insecure == '1' || q.allowInsecure == '1') ? '1' : '0',
				domain_strategy: 'UseIPv4'
			}
		};
	}

	if (scheme == 'http' || scheme == 'https') {
		let col = index(userinfo, ':');
		return {
			node: {
				name: name || `HTTP ${host}`,
				protocol: 'http',
				core: 'auto',
				address: host,
				port: port || (scheme == 'https' ? '443' : '8080'),
				username: col >= 0 ? pct_decode(substr(userinfo, 0, col)) : '',
				password: col >= 0 ? pct_decode(substr(userinfo, col + 1)) : '',
				security: scheme == 'https' ? 'tls' : 'none',
				sni: q.sni || host,
				domain_strategy: 'UseIPv4'
			}
		};
	}

	if (scheme == 'socks5' || scheme == 'socks') {
		let col = index(userinfo, ':');
		return {
			node: {
				name: name || `SOCKS ${host}`,
				protocol: 'socks',
				core: 'auto',
				address: host,
				port,
				username: col >= 0 ? pct_decode(substr(userinfo, 0, col)) : '',
				password: col >= 0 ? pct_decode(substr(userinfo, col + 1)) : '',
				domain_strategy: 'UseIPv4'
			}
		};
	}

	return { error: `unsupported scheme "${scheme}://"` };
}

function generate_probe_config(node, socks_port, dnscrypt_listen, caps, node_map, preferred_core) {
	caps ??= detect_cores();
	node_map ??= {};
	let warnings = [];
	let pref = (node.core && node.core != 'auto') ? node.core : (preferred_core || 'auto');
	let req = node_required_core(node, caps);
	let chosen = null;

	if (node.protocol == 'naive' && node.json_mode != 'custom') {
		if (!caps['sing-box'].installed)
			return { error: 'sing-box is required for naive nodes' };
		if (!caps['sing-box'].naive_outbound)
			return { error: 'installed sing-box lacks with_naive_outbound build tag' };
		chosen = 'sing-box';
	}
	else if (node.protocol in [ 'tuic', 'anytls' ] && node.json_mode != 'custom') {
		if (!caps['sing-box'].installed)
			return { error: `sing-box is required for ${node.protocol} nodes` };
		chosen = 'sing-box';
	}
	else if (req == 'xray') {
		if (!caps.xray.installed)
			return { error: 'xray-core is required for this node configuration' };
		chosen = 'xray';
	}
	else if (req == 'sing-box') {
		if (!caps['sing-box'].installed)
			return { error: 'sing-box is required for this node configuration' };
		chosen = 'sing-box';
	}
	else if (pref == 'xray' && caps.xray.installed)
		chosen = 'xray';
	else if (pref == 'sing-box' && caps['sing-box'].installed)
		chosen = 'sing-box';
	else if (node.transport == 'xhttp' && caps.xray.installed)
		chosen = 'xray';
	else if (caps.xray.installed)
		chosen = 'xray';
	else if (caps['sing-box'].installed)
		chosen = 'sing-box';

	if (!chosen)
		return { error: 'no supported proxy core installed (xray or sing-box)' };

	let host = dnscrypt_listen?.host || '127.0.0.1';
	let port = +(dnscrypt_listen?.port || 5353);

	if (chosen == 'sing-box') {
		let out = singbox_outbound(node, caps, warnings, node_map);
		let outbounds = [];
		let endpoints = [];
		if (out.type == 'wireguard') push(endpoints, out);
		else push(outbounds, out);

		// Include detour parent node if configured
		if (node.detour && node.detour != node.id && node_map[node.detour]) {
			let par = singbox_outbound(node_map[node.detour], caps, warnings, node_map);
			if (par.type == 'wireguard') push(endpoints, par);
			else push(outbounds, par);
		}
		if (!length(outbounds))
			push(outbounds, { type: 'direct', tag: 'direct' });

		let cfg = {
			log: { level: 'error' },
			dns: {
				servers: [
					{ tag: 'dns-local', type: 'udp', server: host, server_port: port }
				],
				final: 'dns-local'
			},
			inbounds: [
				{ type: 'socks', tag: 'probe-in', listen: '127.0.0.1', listen_port: +socks_port }
			],
			outbounds,
			route: {
				final: out.tag,
				default_domain_resolver: 'dns-local'
			}
		};
		if (length(endpoints))
			cfg.endpoints = endpoints;

		return { core: 'sing-box', bin: caps['sing-box'].bin, warnings, effective: out, config: cfg };
	}

	let out = xray_outbound(node, node_map, warnings, caps);
	let outbounds = [ out ];
	if (node.detour && node.detour != node.id && node_map[node.detour])
		push(outbounds, xray_outbound(node_map[node.detour], node_map, warnings, caps));
	if (node.tls_fragment == '1' && !node.detour)
		push(outbounds, {
			tag: 'breakfree-frag',
			protocol: 'freedom',
			settings: { fragment: { packets: 'tlshello', length: '100-200', interval: '10-20' } },
			streamSettings: { sockopt: { mark: CORE_MARK } }
		});

	push(outbounds, {
		tag: 'direct',
		protocol: 'freedom',
		settings: { domainStrategy: 'AsIs' },
		streamSettings: { sockopt: { mark: CORE_MARK } }
	});

	return {
		core: 'xray',
		bin: caps.xray.bin,
		warnings,
		effective: out,
		config: {
			log: { loglevel: 'error' },
			dns: {
				servers: [ { address: host, port, tag: 'dns-local' } ]
			},
			inbounds: [
				{ tag: 'probe-in', listen: '127.0.0.1', port: +socks_port, protocol: 'socks', settings: { udp: true } }
			],
			outbounds,
			routing: {
				rules: [
					{ type: 'field', inboundTag: [ 'dns-local' ], outboundTag: 'direct' }
				]
			}
		}
	};
}

// Build a single ephemeral core config with 1 authenticated SOCKS5 inbound routing each
// username (= node.id) to its corresponding outbound, enabling fast parallel batch URLTests.
function generate_batch_probe_config(chosen_core, nodes_list, socks_port, dnscrypt_listen, caps, node_map, auth_pass) {
	caps ??= detect_cores();
	node_map ??= {};
	let host = dnscrypt_listen?.host || '127.0.0.1';
	let port = +(dnscrypt_listen?.port || 5353);
	let warnings = [];
	let skipped = [];

	if (chosen_core == 'sing-box') {
		if (!caps['sing-box']?.installed)
			return { error: 'sing-box not installed' };
		let outbounds = [];
		let endpoints = [];
		let seen_tags = {};
		let users = [];
		let rules = [];
		let included = [];

		let add_sb_out = (obj) => {
			if (!obj || !obj.tag || seen_tags[obj.tag]) return;
			seen_tags[obj.tag] = true;
			if (obj.type == 'wireguard') push(endpoints, obj);
			else push(outbounds, obj);
		};

		for (let node in (nodes_list || [])) {
			if (node.protocol == 'naive' && node.json_mode != 'custom' && !caps['sing-box'].naive_outbound) {
				push(skipped, { id: node.id, error: 'sing-box lacks NaiveProxy support', unsupported: true });
				continue;
			}
			let nw = [];
			let out = singbox_outbound(node, caps, nw, node_map);
			let bad = filter(nw, (w) => w.code == 'invalid_custom_json' || w.code == 'naive_unsupported');
			if (length(bad)) {
				push(skipped, { id: node.id, error: bad[0].message || 'invalid node config' });
				continue;
			}
			add_sb_out(out);
			if (node.detour && node.detour != node.id && node_map[node.detour]) {
				let par = singbox_outbound(node_map[node.detour], caps, warnings, node_map);
				add_sb_out(par);
			}
			push(users, { username: node.id, password: auth_pass });
			push(rules, { auth_user: [ node.id ], outbound: out.tag });
			push(included, node.id);
		}
		if (!length(included))
			return { error: 'no testable nodes in batch', skipped };
		if (!seen_tags['direct'])
			push(outbounds, { type: 'direct', tag: 'direct' });
		// Unmatched probe traffic must never fall through to direct (would cause false positives).
		push(rules, { action: 'reject' });

		let cfg = {
			log: { level: 'error' },
			dns: {
				servers: [ { tag: 'dns-local', type: 'udp', server: host, server_port: port } ],
				final: 'dns-local'
			},
			inbounds: [
				{ type: 'socks', tag: 'probe-in', listen: '127.0.0.1', listen_port: +socks_port, users }
			],
			outbounds,
			route: {
				rules,
				final: 'direct',
				default_domain_resolver: 'dns-local'
			}
		};
		if (length(endpoints))
			cfg.endpoints = endpoints;
		return { core: 'sing-box', bin: caps['sing-box'].bin, included, skipped, config: cfg };
	}

	if (!caps.xray?.installed)
		return { error: 'xray-core not installed' };
	let outbounds = [];
	let seen_tags = {};
	let accounts = [];
	let rules = [
		{ type: 'field', inboundTag: [ 'dns-local' ], outboundTag: 'direct' }
	];
	let included = [];
	let need_frag = false;

	let add_xr_out = (obj) => {
		if (!obj || !obj.tag || seen_tags[obj.tag]) return;
		seen_tags[obj.tag] = true;
		push(outbounds, obj);
	};

	for (let node in (nodes_list || [])) {
		let nw = [];
		let out = xray_outbound(node, node_map, nw, caps);
		let bad = filter(nw, (w) => w.code == 'invalid_custom_json');
		if (length(bad)) {
			push(skipped, { id: node.id, error: bad[0].message || 'invalid node config' });
			continue;
		}
		add_xr_out(out);
		if (node.detour && node.detour != node.id && node_map[node.detour]) {
			let par = xray_outbound(node_map[node.detour], node_map, warnings, caps);
			add_xr_out(par);
		}
		if (node.tls_fragment == '1' && !node.detour)
			need_frag = true;
		push(accounts, { user: node.id, pass: auth_pass });
		push(rules, { type: 'field', user: [ node.id ], outboundTag: out.tag });
		push(included, node.id);
	}
	if (!length(included))
		return { error: 'no testable nodes in batch', skipped };
	if (need_frag && !seen_tags['breakfree-frag']) {
		push(outbounds, {
			tag: 'breakfree-frag',
			protocol: 'freedom',
			settings: { fragment: { packets: 'tlshello', length: '100-200', interval: '10-20' } },
			streamSettings: { sockopt: { mark: CORE_MARK } }
		});
	}
	push(outbounds, {
		tag: 'direct',
		protocol: 'freedom',
		settings: { domainStrategy: 'AsIs' },
		streamSettings: { sockopt: { mark: CORE_MARK } }
	});
	push(outbounds, {
		tag: 'block',
		protocol: 'blackhole',
		settings: {}
	});
	// Unmatched probe traffic must never fall through to outbounds[0].
	push(rules, { type: 'field', inboundTag: [ 'probe-in' ], outboundTag: 'block' });

	return {
		core: 'xray',
		bin: caps.xray.bin,
		included,
		skipped,
		config: {
			log: { loglevel: 'error' },
			dns: { servers: [ { address: host, port, tag: 'dns-local' } ] },
			inbounds: [
				{
					tag: 'probe-in',
					listen: '127.0.0.1',
					port: +socks_port,
					protocol: 'socks',
					settings: { auth: 'password', accounts, udp: true }
				}
			],
			outbounds,
			routing: { rules }
		}
	};
}

function generate_bridge_config(bridge_core, cfg, plan, creds, direct_dns, caps) {
	let warnings = [];
	let node_map = {};
	for (let n in (cfg.nodes || []))
		if (n.enabled == '1')
			node_map[n.id] = n;

	let host = direct_dns?.host || '127.0.0.1';
	let port = +(direct_dns?.port || 53);
	let g = cfg.globals || {};

	if (bridge_core == 'sing-box') {
		if (!caps['sing-box']?.installed)
			return { error: 'sing-box binary not installed (required for engine bridge)', warnings };

		let level = (g.log_level == 'none') ? 'fatal' : (g.log_level || 'warn');
		if (level == 'warning') level = 'warn';

		let inbounds = [];
		let route_rules = [];
		for (let nid in (plan.bridge_active_nodes || [])) {
			let bport = plan.bridge_ports?.[nid];
			if (!bport) continue;
			push(inbounds, {
				type: 'socks',
				tag: `bridge_in_${nid}`,
				listen: '127.0.0.1',
				listen_port: +bport,
				users: [{ username: creds.user, password: creds.pass }]
			});
			push(route_rules, {
				inbound: `bridge_in_${nid}`,
				outbound: `node_${nid}`
			});
		}

		let outbounds = [];
		let endpoints = [];
		for (let nid in (plan.bridge_nodes || [])) {
			let n = node_map[nid];
			if (!n) continue;
			let obj = singbox_outbound(n, caps, warnings, node_map);
			if (obj.type == 'wireguard') push(endpoints, obj);
			else push(outbounds, obj);
		}
		push(outbounds, { type: 'direct', tag: 'direct', routing_mark: DIRECT_MARK });

		let bcfg = {
			log: { level },
			dns: {
				servers: [{ type: 'udp', tag: 'dns-local', server: host, server_port: port }],
				final: 'dns-local'
			},
			inbounds,
			outbounds,
			route: {
				rules: route_rules,
				final: 'direct',
				default_domain_resolver: 'dns-local'
			}
		};
		if (length(endpoints))
			bcfg.endpoints = endpoints;

		return { core: 'sing-box', bin: caps['sing-box'].bin, warnings, config: bcfg };
	}

	if (bridge_core == 'xray') {
		if (!caps.xray?.installed)
			return { error: 'xray-core binary not installed (required for engine bridge)', warnings };

		let loglevel = (g.log_level in [ 'none', 'error', 'warning', 'info', 'debug' ]) ? g.log_level : 'none';
		let inbounds = [];
		let routing_rules = [
			{ type: 'field', inboundTag: [ 'dns-local' ], outboundTag: 'direct' }
		];
		for (let nid in (plan.bridge_active_nodes || [])) {
			let bport = plan.bridge_ports?.[nid];
			if (!bport) continue;
			push(inbounds, {
				tag: `bridge_in_${nid}`,
				listen: '127.0.0.1',
				port: +bport,
				protocol: 'socks',
				settings: {
					auth: 'password',
					accounts: [{ user: creds.user, pass: creds.pass }],
					udp: true
				}
			});
			push(routing_rules, {
				type: 'field',
				inboundTag: [ `bridge_in_${nid}` ],
				outboundTag: `node_${nid}`
			});
		}

		let outbounds = [];
		let need_frag = false;
		for (let nid in (plan.bridge_nodes || [])) {
			let n = node_map[nid];
			if (!n) continue;
			if (n.tls_fragment == '1' && !n.detour)
				need_frag = true;
			push(outbounds, xray_outbound(n, node_map, warnings, caps));
		}
		if (need_frag) {
			push(outbounds, {
				tag: 'breakfree-frag',
				protocol: 'freedom',
				settings: {
					domainStrategy: 'AsIs',
					fragment: { packets: 'tlshello', length: '100-200', interval: '10-20' }
				},
				streamSettings: { sockopt: { mark: CORE_MARK } }
			});
		}
		push(outbounds, {
			tag: 'direct',
			protocol: 'freedom',
			settings: { domainStrategy: 'AsIs' },
			streamSettings: { sockopt: { mark: CORE_MARK } }
		});
		push(outbounds, { tag: 'block', protocol: 'blackhole', settings: {} });

		return {
			core: 'xray',
			bin: caps.xray.bin,
			warnings,
			config: {
				log: { loglevel },
				dns: { servers: [{ address: host, port, tag: 'dns-local' }] },
				inbounds,
				outbounds,
				routing: { rules: routing_rules }
			}
		};
	}

	return { error: `unsupported bridge core: ${bridge_core}`, warnings };
}

return {
	CORE_MARK, DIRECT_MARK, BRIDGE_BASE_PORT, detect_cores, parse_iface_dest, iface_tag, parse_bal_dest,
	node_required_core, active_node_ids, plan_engines, udp_rcvbuf_sockopt, udp_steer_classes,
	effective_node_host, deep_merge, apply_json_override,
	xray_outbound, xray_socks_outbound_settings, singbox_outbound, generate_xray, generate_singbox,
	generate_bridge_config, generate_probe_config, generate_batch_probe_config, parse_share_link
};
