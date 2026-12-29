// Shared UCI loader, live system inspection, LAN discovery, unified counters,
// and status helpers for breakfree.

'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const DIR = getenv('BREAKFREE_DIR') || '/etc/breakfree';
const LISTS_DIR = `${DIR}/lists`;
const SUBS_DIR = `${DIR}/subs`;
const RUN = getenv('BREAKFREE_RUN') || '/var/run/breakfree';
const TOML = getenv('BREAKFREE_TOML') || '/etc/dnscrypt-proxy2/dnscrypt-proxy.toml';
const NFT_GUARD = '/var/run/breakfree/fw4.d/10-guard.nft';
const NFT_DST = '/usr/share/nftables.d/chain-pre/dstnat/10-breakfree-guard.nft';
const NFT_SRV = '/usr/share/nftables.d/chain-pre/input_wan/20-breakfree-server.nft';

const load = loadfile(`${LIB}/load.uc`)();
const base = load('base');
const shell_quote = base.shell_quote, read_json = base.read_json, files_stamp = base.files_stamp, has_nft_table = base.has_nft_table, fw4_zone_ifaces = base.fw4_zone_ifaces;
const toml_mod = load('toml');
const dns_mod = load('dns');
const match_mod = load('match');
const core_mod = load('core');
const zapret_mod = load('zapret');
const awg_mod = load('awg');
const subfilter_mod = load('subfilter');
const rollback_mod = load('rollback');

function is_on(v) {
	return v == '1' || v == 'true' || v == 'yes' || v == 'on' || v === true || v === 1;
}

let _line_counts = {};

function count_lines(path) {
	let stamp = files_stamp([ path ]);
	if (stamp && _line_counts[path]?.stamp == stamp)
		return _line_counts[path].n;
	let txt = fs.readfile(path);
	if (txt == null)
		return null;
	let n = 0;
	for (let l in split(txt, '\n'))
		if (trim(l) != '' && substr(trim(l), 0, 1) != '#')
			n++;
	_line_counts[path] = { stamp, n };
	return n;
}

const DEFAULT_GLOBALS = {
	enabled: '1',
	active_profile: 'selective',
	core: 'auto',
	tproxy_port: '12345',
	dns_port: '1053',
	socks_port: '1080',
	ipv6: '1',
	udp_tproxy: '1',
	fakedns_enabled: '1',
	fakedns_v4: '198.18.0.0/16',
	fakedns_v6: '2001:2::/48',
	remote_dns: 'https://1.1.1.1/dns-query',
	remote_dns_detour: 'proxy',
	dns_strategy: 'UseIP',
	capture_tcp_mode: 'auto',
	capture_tcp_ports: '80,443',
	capture_udp_mode: 'auto',
	capture_udp_ports: '443',
	bypass_tcp_ports: '',
	bypass_udp_ports: '',
	block_quic: '1',
	tune_udp_buffers: '1',
	udp_buffer_profile: 'recommended',
	udp_buffer_kb: '4096',
	geodata_source: 'loyalsoldier',
	geodata_auto_update: '1',
	geodata_update_interval_days: '3',
	log_level: 'none',
	log_max_kb: '256',
	log_debug_ttl_min: '15',
	log_blocked_dns: '0',
	remote_syslog_enabled: '0',
	remote_syslog_host: '',
	remote_syslog_port: '514',
	remote_syslog_proto: 'udp',
	remote_syslog_tag: 'breakfree',
	v2ray_asset_dir: '/usr/share/v2ray'
};

const DEFAULT_KILLSWITCH = {
	enabled: '1',
	mode: 'per_service',
	fake_pool_guard: '1',
	dns_intercept: '1',
	block_dot: '1',
	flush_conntrack: '0'
};

const DEFAULT_ZAPRET = {
	enabled: '0',
	auto_exclude_nodes: '1',
	ports_tcp: '80,443',
	ports_udp: '443',
	pkt_out_tcp: '9',
	pkt_in_tcp: '3',
	pkt_out_udp: '5',
	pkt_in_udp: '3',
	mark_pre: '0x40000000',
	mark_post: '0x20000000',
	strategy_preset: 'tls_multisplit',
	custom_args: ''
};

// One spelling for port lists everywhere: "443 3478", "1000 - 2000" -> "443,3478", "1000-2000".
function canonical_ports(raw) {
	let s = replace(trim(`${raw ?? ''}`), /[ \t]*([-:])[ \t]*/g, '$1');
	return replace(replace(s, /[ \t\r\n,;]+/g, ','), /^,|,$/g, '');
}

// Nodes of a subscription with the verdict of its filter
let _sub_cache = {};

function cached_sub_nodes(id, comp, spec) {
	let path = `${SUBS_DIR}/${id}.json`;
	let stamp = files_stamp([ path ]);
	if (stamp) stamp += sprintf('%J', spec);
	let hit = _sub_cache[id];
	if (stamp && hit?.stamp == stamp)
		return hit;
	let raw = read_json(path);
	let list = (type(raw) == 'array')
		? map(filter(raw, (n) => type(n) == 'object' && n.id), (node) => ({ node, verdict: comp.test(node) }))
		: null;
	hit = { stamp, list, total: list ? length(raw) : 0, fp: list ? subfilter_mod.cache_fingerprint(raw) : '' };
	_sub_cache[id] = hit;
	return hit;
}

// rpcd runs for months: credentials of a deleted subscription must not stay in its memory
function forget_subscription(id) {
	delete _sub_cache[id];
}

function cached_subscriptions() {
	return keys(_sub_cache);
}

function load_config(config_dir) {
	let cur = config_dir ? uci.cursor(config_dir) : uci.cursor();
	let all = cur.get_all('breakfree') || {};

	let globals = { ...DEFAULT_GLOBALS, ...(all.main || {}) };
	let killswitch = { ...DEFAULT_KILLSWITCH, ...(all.killswitch || {}) };
	let zapret = { ...DEFAULT_ZAPRET, ...(all.zapret || {}) };
	let profiles = [];
	let nodes = [];
	let node_by_id = {};
	let balancers = [];
	let rules = [];
	let rule_lists = [];
	let acls = [];
	let servers = [];
	let users = {};
	let subscriptions = [];

	for (let id, sec in all) {
		if (type(sec) != 'object')
			continue;
		let item = { ...sec, id };
		if (sec['.type'] == 'profile') push(profiles, item);
		else if (sec['.type'] == 'node') {
			node_by_id[id] = true;
			push(nodes, item);
		}
		else if (sec['.type'] == 'balancer') push(balancers, item);
		else if (sec['.type'] == 'rule') push(rules, item);
		else if (sec['.type'] == 'rule_list') push(rule_lists, item);
		else if (sec['.type'] == 'acl') push(acls, item);
		else if (sec['.type'] == 'server') push(servers, item);
		else if (sec['.type'] == 'user') users[id] = item;
		else if (sec['.type'] == 'subscription') push(subscriptions, item);
	}

	for (let r in rules)
		if (r.ports) r.ports = canonical_ports(r.ports);
	for (let a in acls)
		for (let k in [ 'tcp_ports', 'udp_ports' ])
			if (a[k]) a[k] = canonical_ports(a[k]);

	// Merge JSON-cached subscription nodes (/etc/breakfree/subs/<id>.json) and runtime
	// sync metadata (*.meta.json for subscriptions and remote lists) so cron refreshes never
	// need to mutate/commit /etc/config/breakfree.
	if (!config_dir) {
		for (let rl in rule_lists) {
			if (!match_mod.is_section(rl.id)) continue;
			let lm = read_json(`${LISTS_DIR}/${rl.id}.meta.json`);
			if (type(lm) == 'object' && lm != null) {
				if (lm.last_updated != null) rl.last_updated = `${lm.last_updated}`;
				if (lm.entry_count != null) rl.entry_count = `${lm.entry_count}`;
				if (lm.last_error) rl.last_error = lm.last_error;
				else delete rl.last_error;
			}
		}
		let sub_exists = {};
		let sub_nodes_map = {};
		let all_nodes_for_refs = {};
		// Include explicit UCI nodes belonging to a subscription first (they bypass sub filters)
		for (let n in nodes) {
			all_nodes_for_refs[n.id] = n;
			if (n.subscription && n.subscription != '') {
				sub_nodes_map[n.subscription] ??= [];
				push(sub_nodes_map[n.subscription], n);
			}
		}
		let sub_prepped = [];
		for (let sub in subscriptions) {
			if (!match_mod.is_section(sub.id)) continue;
			sub_exists[sub.id] = true;
			sub_nodes_map[sub.id] ??= [];
			let sm = read_json(`${SUBS_DIR}/${sub.id}.meta.json`);
			if (type(sm) == 'object' && sm != null) {
				if (sm.last_updated != null) sub.last_updated = `${sm.last_updated}`;
				if (sm.last_count != null) sub.last_count = `${sm.last_count}`;
				if (sm.last_format) sub.last_format = sm.last_format;
				if (sm.last_error) sub.last_error = sm.last_error;
				else delete sub.last_error;
				if (sm.title) sub._title = sm.title;
				if (type(sm.userinfo) == 'object') sub._userinfo = sm.userinfo;
				if (sm.provider_interval_hours != null) sub._provider_interval_hours = +(sm.provider_interval_hours || 0);
				if (sm.http_code != null) sub._http_code = +(sm.http_code || 0);
				if (sm.hwid_state) sub._hwid_state = sm.hwid_state;
				if (sm.via) sub._via = sm.via;
				if (type(sm.liveness) == 'object') sub._liveness = sm.liveness;
				if (type(sm.liveness_last_attempt) == 'object') sub._liveness_last_attempt = sm.liveness_last_attempt;
			}
			let spec = {
				name_match: sub.name_match,
				include: sub.include,
				exclude: sub.exclude,
				proto: sub.filter_proto,
				transport: sub.filter_transport,
				security: sub.filter_security,
				filter_info_nodes: sub.filter_info_nodes
			};
			let comp = subfilter_mod.compile(spec);
			let lv_cfg = subfilter_mod.normalize_liveness_method(sub.liveness_method);
			let cached = cached_sub_nodes(sub.id, comp, spec);
			if (cached.list) {
				for (let item in cached.list) {
					if (!all_nodes_for_refs[item.node.id])
						all_nodes_for_refs[item.node.id] = { ...item.node, _from_sub_cache: true };
				}
			}
			if (sub._liveness && sub._liveness.cache_fp && cached.fp && sub._liveness.cache_fp != cached.fp)
				sub._liveness_fp_mismatch = true;
			push(sub_prepped, { sub, comp, lv_cfg, cached });
		}

		let explicit_refs = subfilter_mod.collect_explicit_refs(
			{ profiles, rules, acls, servers, balancers, subscriptions },
			all_nodes_for_refs
		);

		for (let entry in sub_prepped) {
			let sub = entry.sub;
			let comp = entry.comp;
			let lv_cfg = entry.lv_cfg;
			let cached = entry.cached;
			let lv_method = lv_cfg.ok ? lv_cfg.method : 'off';
			let f_err = comp.ok ? (lv_cfg.ok ? null : lv_cfg.error) : comp.error;
			let st_counts = {
				total: 0, shown: 0, filtered: 0, info_hidden: 0,
				liveness_hidden: 0, liveness_protected: 0, liveness_method: lv_method,
				filter_error: f_err
			};
			if (cached.list) {
				st_counts.total = cached.total;
				for (let item in cached.list) {
					let cn = item.node;
					if (node_by_id[cn.id]) {
						st_counts.shown++;
						continue;
					}
					let vis = subfilter_mod.node_visibility(cn, comp, lv_method, explicit_refs, item.verdict);
					if (!vis.visible) {
						if (vis.reason == 'info') st_counts.info_hidden++;
						else if (vis.reason == 'liveness_failed' || vis.reason == 'liveness_unsupported') st_counts.liveness_hidden++;
						else st_counts.filtered++;
						continue;
					}
					if (vis.protected_ref)
						st_counts.liveness_protected++;
					st_counts.shown++;
					node_by_id[cn.id] = true;
					let merged = { ...cn, subscription: sub.id, enabled: cn.enabled ?? '1', _from_sub_cache: true };
					if (vis.protected_ref) merged._liveness_protected = true;
					push(nodes, merged);
					push(sub_nodes_map[sub.id], merged);
				}
			}
			sub._filter_stats = st_counts;
		}

		for (let id in keys(_sub_cache))
			if (!sub_exists[id]) delete _sub_cache[id];

		// Resolve dynamic subscription-backed balancers once so core.uc, generate.uc,
		// diag.uc, probe.uc, and LuCI all see the exact same effective member list.
		for (let b in balancers) {
			let static_m = subfilter_mod.to_arr(b.member);
			b._static_member = static_m;
			let src_subs = subfilter_mod.to_arr(b.source_sub);
			if (!length(src_subs)) {
				b._dyn = null;
				continue;
			}
			let bcomp = subfilter_mod.compile({
				name_match: b.sub_name_match,
				include: b.sub_include,
				exclude: b.sub_exclude,
				proto: b.sub_proto,
				transport: b.sub_transport,
				security: b.sub_security,
				filter_info_nodes: false
			});
			let max_n = +(b.sub_max || 30);
			if (max_n < 1) max_n = 30;
			if (max_n > 64) max_n = 64;

			let eff = [];
			let seen = {};
			for (let m in static_m) {
				if (m != '' && !seen[m]) {
					seen[m] = true;
					push(eff, m);
				}
			}
			let matched = 0;
			let dyn_used = 0;
			let truncated = false;
			let missing_subs = [];
			for (let sid in src_subs) {
				if (!sub_exists[sid]) {
					push(missing_subs, sid);
					continue;
				}
				for (let n in (sub_nodes_map[sid] || [])) {
					if (n.enabled != '1') continue;
					if (n._liveness_protected) continue;
					if (!bcomp.test(n).keep) continue;
					matched++;
					if (seen[n.id]) continue;
					if (dyn_used < max_n) {
						seen[n.id] = true;
						push(eff, n.id);
						dyn_used++;
					}
					else {
						truncated = true;
					}
				}
			}
			b.member = eff;
			b._dyn = {
				subs: src_subs,
				matched,
				used: dyn_used,
				max: max_n,
				truncated,
				missing_subs,
				filter_error: bcomp.ok ? null : bcomp.error
			};
		}
	}

	// First match wins, so equal numbers must keep the order of the file: sort() alone is not stable
	for (let list in [ rules, acls ]) {
		let pos = {};
		for (let i = 0; i < length(list); i++) pos[list[i].id] = i;
		sort(list, (a, b) => (+(a.order ?? 100)) - (+(b.order ?? 100)) || pos[a.id] - pos[b.id]);
	}

	let active_id = globals.active_profile || (profiles[0]?.id ?? 'selective');
	let profile = filter(profiles, (p) => p.id == active_id)[0] ?? profiles[0] ?? {
		id: 'selective', name: 'Default', default_action: 'direct', default_node: '', fakedns: '1', real_dns_for_geoip: '0'
	};

	// 'auto': unless unmatched traffic goes direct, every port must reach the core to get there
	for (let k in [ 'capture_tcp_mode', 'capture_udp_mode' ])
		if (globals[k] == 'auto')
			globals[k] = (profile.default_action == 'proxy' || profile.default_action == 'block') ? 'all' : 'common';

	return { globals, killswitch, zapret, profiles, profile, nodes, balancers, rules, rule_lists, acls, servers, users, subscriptions };
}

// Start time of a process in clock ticks since boot
function proc_start_ticks(pid) {
	let stat_txt = fs.readfile(`/proc/${pid}/stat`);
	if (!stat_txt) return null;
	let rp = rindex(stat_txt, ')');
	if (rp < 0) return null;
	let rest = split(trim(substr(stat_txt, rp + 1)), /[ \t]+/);
	// Field 22 of /proc/<pid>/stat is index 19 after ') ' (field 3 is index 0)
	if (length(rest) <= 19 || !match(rest[19], /^[0-9]+$/))
		return null;
	return +rest[19];
}

function uptime_sec_since(ticks) {
	let up_m = match(trim(fs.readfile('/proc/uptime') || ''), /^([0-9]+(\.[0-9]+)?)/);
	if (!up_m || ticks == null) return null;
	let diff = int(+up_m[1] - ticks / 100);
	return diff >= 0 ? diff : 0;
}

function proc_rss_kb(pid) {
	let m = match(fs.readfile(`/proc/${pid}/status`) || '', /VmRSS:[ \t]+([0-9]+)/);
	return m ? +m[1] : 0;
}

function memory_info(rss_kb) {
	let mi = fs.readfile('/proc/meminfo') || '';
	let kb = (name) => +(match(mi, regexp(`${name}:[ \t]+([0-9]+)`))?.[1] || 0);
	return { rss_kb, available_kb: kb('MemAvailable'), total_kb: kb('MemTotal') };
}

function processes() {
	let res = {
		dnscrypt: false,
		core: false,
		core_name: null,
		core_pid: null,
		core_rss_kb: 0,
		core_start_ticks: null,
		core_uptime_sec: null,
		bridge: false,
		bridge_name: null,
		bridge_pid: null,
		bridge_rss_kb: 0,
		nfqws2: false,
		awg: {},
		servers: {},
		names: [], // first words of all command lines, for dns.detect()
		rss_kb: 0 // everything breakfree starts; dnscrypt-proxy is a service of its own
	};
	let entries = fs.lsdir('/proc') || [];

	for (let e in entries) {
		if (!match(e, /^[0-9]+$/))
			continue;
		let raw = fs.readfile(`/proc/${e}/cmdline`);
		if (!raw)
			continue;
		let argv = split(raw, '\0');
		let cmd0 = argv[0] || '';
		let full = join(' ', argv);
		push(res.names, cmd0);

		if (match(cmd0, /(^|\/)dnscrypt-proxy$/))
			res.dnscrypt = true;
		let is_bf_nfqws2 = match(cmd0, /(^|\/)nfqws2$/) && argv[1] == `--qnum=${zapret_mod.QUEUE_NUM}` && substr(argv[2] || '', 0, 9) == '--fwmark=';
		if (is_bf_nfqws2)
			res.nfqws2 = true;
		let rss = 0;
		if (index(full, `${RUN}/`) >= 0 && match(cmd0, /(^|\/)(xray|sing-box|breakfree-awg)$/) || is_bf_nfqws2)
			rss = proc_rss_kb(e);
		res.rss_kb += rss;
		if (match(cmd0, /(^|\/)breakfree-awg$/)) {
			let am = match(full, /\/awg\/([A-Za-z0-9_]+)\.json/);
			if (am) res.awg[am[1]] = { pid: +e };
		}

		let is_core_bin = match(cmd0, /(^|\/)(xray|sing-box)$/) != null;
		if (is_core_bin && index(full, `${RUN}/core.json`) >= 0) {
			res.core = true;
			res.core_pid = +e;
			res.core_name = match(cmd0, /sing-box/) ? 'sing-box' : 'xray';
			res.core_start_ticks = proc_start_ticks(+e);
			res.core_uptime_sec = uptime_sec_since(res.core_start_ticks);
			res.core_rss_kb = rss;
		}

		if (is_core_bin && index(full, `${RUN}/bridge.json`) >= 0) {
			res.bridge = true;
			res.bridge_pid = +e;
			res.bridge_name = match(cmd0, /sing-box/) ? 'sing-box' : 'xray';
			res.bridge_rss_kb = rss;
		}

		let sm = is_core_bin ? match(full, /\/var\/run\/breakfree\/servers\/([A-Za-z0-9_]+)\.json/) : null;
		if (sm)
			res.servers[sm[1]] = { running: true, pid: +e };
	}
	return res;
}

function awg_states(proc) {
	let res = {};
	for (let id in proc.awg)
		res[id] = awg_mod.status(id) ?? { state: 'connecting' };
	return res;
}

function ipv4_to_proc_hex(ip, is_le) {
	let m = match(ip, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/);
	if (!m) return null;
	let a = +m[1], b = +m[2], c = +m[3], d = +m[4];
	if (a > 255 || b > 255 || c > 255 || d > 255) return null;
	return is_le ? sprintf('%02X%02X%02X%02X', d, c, b, a) : sprintf('%02X%02X%02X%02X', a, b, c, d);
}

function ipv6_to_proc_hex(ip, is_le) {
	let clean = split(split(ip, '/')[0], '%')[0];
	if (index(clean, ':') < 0) return null;
	let groups = [];
	let dpos = index(clean, '::');
	if (dpos >= 0) {
		let left = dpos > 0 ? split(substr(clean, 0, dpos), ':') : [];
		let right_str = substr(clean, dpos + 2);
		let right = right_str != '' ? split(right_str, ':') : [];
		let missing = 8 - length(left) - length(right);
		if (missing < 0) return null;
		for (let g in left) push(groups, hex(g));
		for (let i = 0; i < missing; i++) push(groups, 0);
		for (let g in right) push(groups, hex(g));
	}
	else {
		for (let g in split(clean, ':')) push(groups, hex(g));
	}
	if (length(groups) != 8) return null;
	let out = '';
	for (let i = 0; i < 4; i++) {
		let w = ((groups[i * 2] & 0xffff) << 16) | (groups[i * 2 + 1] & 0xffff);
		if (is_le)
			out += sprintf('%02X%02X%02X%02X', w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff);
		else
			out += sprintf('%08X', w);
	}
	return out;
}

function is_little_endian() {
	let f = fs.open('/proc/self/exe', 'r');
	if (!f) return true;
	let hdr = f.read(6);
	f.close();
	return (hdr && length(hdr) >= 6) ? (ord(hdr, 5) == 1) : true;
}

function proxy_connections(core_pid) {
	if (!core_pid)
		return { total: 0, tcp: 0, udp: 0 };

	let inodes = {};
	let has_inodes = false;
	for (let fd in (fs.lsdir(`/proc/${core_pid}/fd`) || [])) {
		let target = fs.readlink(`/proc/${core_pid}/fd/${fd}`);
		if (!target) continue;
		let m = match(target, /^socket:\[([0-9]+)\]$/);
		if (m) {
			inodes[m[1]] = true;
			has_inodes = true;
		}
	}
	if (!has_inodes)
		return { total: 0, tcp: 0, udp: 0 };

	let is_le = is_little_endian();
	let lo_v4 = ipv4_to_proc_hex('127.0.0.1', is_le);
	let lo_v6 = ipv6_to_proc_hex('::1', is_le);
	let v4_mapped = is_le ? '0000000000000000FFFF0000' : '00000000000000000000FFFF';

	let local_v4 = { '00000000': true };
	local_v4[lo_v4] = true;
	let local_v6 = { '00000000000000000000000000000000': true };
	local_v6[lo_v6] = true;

	let p = fs.popen('ip -o addr show 2>/dev/null', 'r');
	if (p) {
		let txt = p.read('all') ?? '';
		p.close();
		for (let line in split(txt, '\n')) {
			let m4 = match(line, /[ \t]inet[ \t]+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
			if (m4) {
				let h = ipv4_to_proc_hex(m4[1], is_le);
				if (h) local_v4[h] = true;
				continue;
			}
			let m6 = match(line, /[ \t]inet6[ \t]+([0-9a-fA-F:]+)/);
			if (m6) {
				let h = ipv6_to_proc_hex(m6[1], is_le);
				if (h) local_v6[h] = true;
			}
		}
	}

	let tcp = 0;
	let udp = 0;

	let scan_proc = (path, is_v6, is_udp) => {
		let raw = fs.readfile(path);
		if (!raw) return;
		let lines = split(raw, '\n');
		for (let i = 1; i < length(lines); i++) {
			let line = trim(lines[i]);
			if (line == '') continue;
			let parts = split(line, /[ \t]+/);
			if (length(parts) < 10 || parts[3] != '01' || !inodes[parts[9]])
				continue;
			let lp = split(parts[1], ':');
			let rp = split(parts[2], ':');
			if (length(lp) != 2 || length(rp) != 2) continue;
			let lip = uc(lp[0]);
			let rip = uc(rp[0]);
			let rport = uc(rp[1]);

			let is_local = false;
			let is_lo = false;
			if (!is_v6) {
				is_lo = (lip == lo_v4 || rip == lo_v4);
				is_local = !!local_v4[lip];
			}
			else if (substr(lip, 0, 24) == v4_mapped) {
				let l4 = substr(lip, 24, 8);
				let r4 = substr(rip, 0, 24) == v4_mapped ? substr(rip, 24, 8) : '';
				is_lo = (l4 == lo_v4 || r4 == lo_v4);
				is_local = !!local_v4[l4];
			}
			else {
				is_lo = (lip == lo_v6 || rip == lo_v6);
				is_local = !!local_v6[lip];
			}

			if (is_lo) continue;
			if (is_udp) {
				// Skip internal DNS sockets (port 53 / 5353)
				if (rport == '0035' || rport == '14E9') continue;
				udp++;
			}
			else if (!is_local) {
				// TProxy-accepted client TCP socket: local_ip is the spoofed remote target
				tcp++;
			}
		}
	};

	scan_proc('/proc/net/tcp', false, false);
	scan_proc('/proc/net/tcp6', true, false);
	scan_proc('/proc/net/udp', false, true);
	scan_proc('/proc/net/udp6', true, true);

	return { total: tcp + udp, tcp, udp };
}

const ACTIVE_DEVICE_TIMEOUT_MS = 300000;

function find_brace_block(txt, open_idx) {
	if (type(txt) != 'string' || open_idx < 0 || substr(txt, open_idx, 1) != '{')
		return null;
	let depth = 1;
	let pos = open_idx + 1;
	while (depth > 0) {
		let tail = substr(txt, pos);
		let no = index(tail, '{');
		let nc = index(tail, '}');
		if (nc < 0)
			return null;
		if (no >= 0 && no < nc) {
			depth++;
			pos += no + 1;
		}
		else {
			depth--;
			if (depth == 0)
				return { open: open_idx, close: pos + nc, body: substr(txt, open_idx + 1, pos + nc - open_idx - 1) };
			pos += nc + 1;
		}
	}
	return null;
}

function parse_nft_duration_ms(tok) {
	if (type(tok) != 'string' || tok == '')
		return null;
	let rest = tok;
	let total = 0;
	let any = false;
	let seen = {};
	while (rest != '') {
		let m = match(rest, /^([0-9]+)(ms|h|m|s)/);
		if (!m)
			return null;
		let n = +m[1];
		let u = m[2];
		if (seen[u])
			return null;
		seen[u] = true;
		if (u == 'h') total += n * 3600000;
		else if (u == 'm') total += n * 60000;
		else if (u == 's') total += n * 1000;
		else if (u == 'ms') total += n;
		any = true;
		rest = substr(rest, length(m[0]));
	}
	return any ? total : null;
}

// Parse `nft list set inet breakfree active_devices`.
// Returns null if missing/truncated/invalid, integer count when count_only is true,
// or array of { mac, age_s } objects otherwise.
function parse_active_devices_set(txt, count_only) {
	if (type(txt) != 'string' || txt == '')
		return null;
	let tm = match(txt, /table[ \t]+inet[ \t]+breakfree[ \t]*\{/);
	if (!tm)
		return null;
	let t_open = index(txt, tm[0]) + length(tm[0]) - 1;
	let tbl = find_brace_block(txt, t_open);
	if (!tbl)
		return null;

	let sm = match(tbl.body, /set[ \t]+active_devices[ \t]*\{/);
	if (!sm)
		return null;
	let s_open = index(tbl.body, sm[0]) + length(sm[0]) - 1;
	let set_blk = find_brace_block(tbl.body, s_open);
	if (!set_blk || !match(set_blk.body, /(^|[\r\n \t;])type[ \t]+ether_addr([\r\n \t;]|$)/))
		return null;

	let em = match(set_blk.body, /elements[ \t]*=[ \t]*\{/);
	if (!em) {
		if (match(set_blk.body, /(^|[\r\n \t;])elements[ \t]*=/))
			return null;
		return count_only ? 0 : [];
	}
	let e_open = index(set_blk.body, em[0]) + length(em[0]) - 1;
	let elem_blk = find_brace_block(set_blk.body, e_open);
	if (!elem_blk)
		return null;

	let by_mac = {};
	let out = [];
	let count = 0;

	for (let raw_entry in split(elem_blk.body, ',')) {
		let entry = trim(raw_entry);
		if (entry == '')
			continue;
		let parts = split(entry, /[ \t\r\n]+/);
		let mac = lc(parts[0] || '');
		if (!match(mac, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
			continue;
		if (count_only) {
			if (!by_mac[mac]) {
				by_mac[mac] = true;
				count++;
			}
			continue;
		}
		let age_s = null;
		for (let i = 1; i < length(parts); i++) {
			if (parts[i] == 'expires' && i + 1 < length(parts)) {
				let rem_ms = parse_nft_duration_ms(parts[i + 1]);
				if (rem_ms != null) {
					let elapsed_ms = ACTIVE_DEVICE_TIMEOUT_MS - rem_ms;
					if (elapsed_ms < 0) elapsed_ms = 0;
					if (elapsed_ms > ACTIVE_DEVICE_TIMEOUT_MS) elapsed_ms = ACTIVE_DEVICE_TIMEOUT_MS;
					age_s = int(elapsed_ms / 1000);
				}
				break;
			}
		}
		if (by_mac[mac] == null) {
			by_mac[mac] = length(out);
			push(out, { mac, age_s });
		}
		else if (age_s != null) {
			let cur = out[by_mac[mac]];
			if (cur.age_s == null || age_s < cur.age_s)
				cur.age_s = age_s;
		}
	}
	return count_only ? count : out;
}

// The four named counters of inet breakfree_stats, or null if one of them or its rule is missing:
// a part of the traffic must not look like all of it.
function parse_traffic_stats(txt) {
	let read = (name) => {
		let m = match(txt, regexp(`counter ${name} \\{[^\n]*\n[ \t]*packets ([0-9]+) bytes ([0-9]+)`));
		return (m && index(txt, `counter name "${name}"`) >= 0) ? { packets: +m[1], bytes: +m[2] } : null;
	};
	let res = {
		handle: match(txt, /table inet breakfree_stats \{ # handle ([0-9]+)/)?.[1],
		up_tcp: read('up_tcp'), up_udp: read('up_udp'), down_tcp: read('down_tcp'), down_udp: read('down_udp')
	};
	for (let k in res)
		if (res[k] == null) return null;
	return res;
}

// core: { pid, start } of the running core, or null
function parse_nft_counters_from(sections, core) {
	let out = {
		fake_pool_v4: { packets: 0, bytes: 0 },
		fake_pool_v6: { packets: 0, bytes: 0 },
		protected_cidr_v4: { packets: 0, bytes: 0 },
		protected_cidr_v6: { packets: 0, bytes: 0 },
		dns_intercept: { packets: 0, bytes: 0 },
		dot_tcp: { packets: 0, bytes: 0 },
		dot_udp: { packets: 0, bytes: 0 },
		strict_killswitch: { packets: 0, bytes: 0 },
		acl_block: { packets: 0, bytes: 0 },
		zapret_tcp: { packets: 0, bytes: 0 },
		zapret_udp: { packets: 0, bytes: 0 }
	};
	let map_comment = {
		'breakfree: fake pool v4': 'fake_pool_v4',
		'breakfree: fake pool v6': 'fake_pool_v6',
		'breakfree: protected cidr v4': 'protected_cidr_v4',
		'breakfree: protected cidr v6': 'protected_cidr_v6',
		'breakfree: DNS intercept': 'dns_intercept',
		'breakfree: DoT tcp': 'dot_tcp',
		'breakfree: DoT udp': 'dot_udp',
		'breakfree: strict killswitch': 'strict_killswitch',
		'breakfree: acl block': 'acl_block',
		'breakfree-zapret: tcp out': 'zapret_tcp',
		'breakfree-zapret: tcp in': 'zapret_tcp',
		'breakfree-zapret: udp out': 'zapret_udp',
		'breakfree-zapret: udp in': 'zapret_udp'
	};

	let read_ok = false;
	for (let name in [ 'forward', 'dstnat', 'breakfree', 'zapret' ]) {
		let txt = sections[name] || '';
		if (txt != '' && name != 'zapret')
			read_ok = true;
		if (txt == '' || index(txt, 'counter packets ') < 0)
			continue;
		for (let line in split(txt, '\n')) {
			if (index(line, 'counter packets ') < 0)
				continue;
			let m = match(line, /counter packets ([0-9]+) bytes ([0-9]+).*comment "([^"]+)"/);
			if (m && map_comment[m[3]]) {
				out[map_comment[m[3]]].packets += +m[1];
				out[map_comment[m[3]]].bytes += +m[2];
			}
		}
	}

	let fakedns_blocked = out.fake_pool_v4.packets + out.fake_pool_v6.packets;
	let protected_cidr_blocked = out.protected_cidr_v4.packets + out.protected_cidr_v6.packets;
	let strict_dropped = out.strict_killswitch.packets;
	let acl_blocked = out.acl_block.packets;

	out.ok = read_ok;
	// Without the traffic table these fields are null, which is not the same as no traffic
	let st = parse_traffic_stats(sections.stats || '');
	out.tproxy_tcp = st?.up_tcp;
	out.tproxy_udp = st?.up_udp;
	out.reply_tcp = st?.down_tcp;
	out.reply_udp = st?.down_udp;
	out.tproxy_up_bytes = st ? st.up_tcp.bytes + st.up_udp.bytes : null;
	out.tproxy_down_bytes = st ? st.down_tcp.bytes + st.down_udp.bytes : null;
	out.tproxy_bytes = st ? out.tproxy_up_bytes + out.tproxy_down_bytes : null;
	out.tproxy_packets = st ? st.up_tcp.packets + st.up_udp.packets + st.down_tcp.packets + st.down_udp.packets : null;
	out.tproxy_tcp_bytes = st ? st.up_tcp.bytes + st.down_tcp.bytes : null;
	out.tproxy_udp_bytes = st ? st.up_udp.bytes + st.down_udp.bytes : null;
	// Another value means that the traffic totals started again: a new core resets them, which keeps the
	// table, and clearing all firewall rules makes a new table, which keeps the core
	out.table = (st && core) ? `${st.handle}-${core.pid}-${core.start}` : null;
	out.active_devices = parse_active_devices_set(sections.devices || '', true);
	out.zapret_packets = out.zapret_tcp.packets + out.zapret_udp.packets;
	out.zapret_tcp_packets = out.zapret_tcp.packets;
	out.zapret_udp_packets = out.zapret_udp.packets;
	out.zapret_bytes = out.zapret_tcp.bytes + out.zapret_udp.bytes;
	out.fakedns_blocked_packets = fakedns_blocked;
	out.protected_cidr_blocked_packets = protected_cidr_blocked;
	out.strict_dropped_packets = strict_dropped;
	out.acl_blocked_packets = acl_blocked;
	out.blocked_packets = fakedns_blocked + protected_cidr_blocked + strict_dropped + acl_blocked;
	out.dns_intercept_packets = out.dns_intercept.packets;
	return out;
}

// Single batched nft snapshot (1 shell fork instead of 6 separate nft calls per poll).
// -t leaves out the elements of sets, there can be tens of thousands of networks in them
function nft_snapshot(core) {
	let sep_d = '===BF_NFT_DSTNAT===';
	let sep_b = '===BF_NFT_BREAKFREE===';
	let sep_s = '===BF_NFT_STATS===';
	let sep_z = '===BF_NFT_ZAPRET===';
	let sep_v = '===BF_NFT_DEVICES===';
	let cmd = `for c in forward acl protected strict; do nft list chain inet breakfree_guard $c 2>/dev/null; done; printf '\\n${sep_d}\\n'; nft list chain inet fw4 dstnat 2>/dev/null; printf '\\n${sep_b}\\n'; nft -t list table inet breakfree 2>/dev/null; printf '\\n${sep_s}\\n'; nft -a list table inet breakfree_stats 2>/dev/null; printf '\\n${sep_z}\\n'; nft -t list table inet breakfree_zapret 2>/dev/null; printf '\\n${sep_v}\\n'; nft list set inet breakfree active_devices 2>/dev/null`;
	let p = fs.popen(cmd, 'r');
	let raw = '';
	if (p) {
		raw = p.read('all') ?? '';
		p.close();
	}
	let sections = { forward: '', dstnat: '', breakfree: '', stats: '', zapret: '', devices: '' };
	let i_d = index(raw, sep_d);
	let i_b = index(raw, sep_b);
	let i_s = index(raw, sep_s);
	let i_z = index(raw, sep_z);
	let i_v = index(raw, sep_v);
	if (i_d >= 0 && i_b > i_d && i_s > i_b && i_z > i_s && i_v > i_z) {
		sections.forward = substr(raw, 0, i_d);
		sections.dstnat = substr(raw, i_d + length(sep_d), i_b - i_d - length(sep_d));
		sections.breakfree = substr(raw, i_b + length(sep_b), i_s - i_b - length(sep_b));
		sections.stats = substr(raw, i_s + length(sep_s), i_z - i_s - length(sep_s));
		sections.zapret = substr(raw, i_z + length(sep_z), i_v - i_z - length(sep_z));
		sections.devices = substr(raw, i_v + length(sep_v));
	}
	let has_bf = index(sections.breakfree, 'table inet breakfree') >= 0;
	let has_zp = index(sections.zapret, 'table inet breakfree_zapret') >= 0;
	let strict_nft = (index(sections.forward, 'breakfree: strict killswitch') >= 0)
		|| (has_bf && index(sections.breakfree, 'breakfree: strict killswitch') >= 0);
	let guard_nft = index(sections.forward, 'chain forward') >= 0;
	let strict_gate = index(sections.forward, 'breakfree: strict killswitch') >= 0;
	let dns_hijack_active = has_bf && index(sections.breakfree, 'chain dns_hijack') >= 0 && index(sections.breakfree, 'redirect to :') >= 0;
	return {
		breakfree_nft: has_bf,
		zapret_nft: has_zp,
		guard_nft,
		strict_gate,
		strict_nft,
		dns_hijack_active,
		counters: parse_nft_counters_from(sections, core)
	};
}

// Merge /tmp/dhcp.leases and `ip neigh` deduplicated by lowercase MAC.
function lan_devices() {
	let by_mac = {};
	let order = [];

	let add_dev = (mac, ip, hostname, source, state) => {
		let m = lc(trim(mac || ''));
		if (!match(m, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
			return;
		if (!by_mac[m]) {
			by_mac[m] = { mac: m, hostname: '', ips: [], ipv4: [], ipv6: [], source: source || 'arp', active: false };
			push(order, m);
		}
		let d = by_mac[m];
		if (hostname && hostname != '*' && d.hostname == '')
			d.hostname = hostname;
		let clean_ip = trim(ip || '');
		if (clean_ip != '' && !(clean_ip in d.ips)) {
			push(d.ips, clean_ip);
			if (index(clean_ip, ':') >= 0) push(d.ipv6, clean_ip);
			else push(d.ipv4, clean_ip);
		}
		if (state == 'REACHABLE' || state == 'DELAY' || state == 'STALE' || source == 'dhcp')
			d.active = true;
	};

	let leases = fs.readfile('/tmp/dhcp.leases') || '';
	for (let line in split(leases, '\n')) {
		let parts = split(trim(line), /[ \t]+/);
		if (length(parts) >= 4)
			add_dev(parts[1], parts[2], parts[3], 'dhcp', 'REACHABLE');
	}

	let p = fs.popen('ip neigh show 2>/dev/null', 'r');
	if (p) {
		let txt = p.read('all') ?? '';
		p.close();
		for (let line in split(txt, '\n')) {
			let m = match(trim(line), /^([^ \t]+)[ \t]+dev[ \t]+([^ \t]+)[ \t]+lladdr[ \t]+([0-9a-fA-F:]+)[ \t]+([A-Z]+)/);
			if (m && m[4] != 'FAILED') {
				let ip = m[1];
				if (match(lc(ip), /^fe80:/)) continue;
				add_dev(m[3], ip, '', 'neigh', m[4]);
			}
		}
	}

	let list = map(order, (m) => by_mac[m]);
	sort(list, (a, b) => {
		let ka = lc(a.hostname || a.ipv4[0] || a.mac);
		let kb = lc(b.hostname || b.ipv4[0] || b.mac);
		return ka < kb ? -1 : (ka > kb ? 1 : 0);
	});
	return list;
}

function parse_ip_cidr(raw) {
	let s = lc(trim(raw || ''));
	if (s == '') return null;
	let slash = index(s, '/');
	let ip_str = (slash >= 0) ? substr(s, 0, slash) : s;
	let pfx_str = (slash >= 0) ? substr(s, slash + 1) : null;
	if (ip_str == '' || index(ip_str, '/') >= 0) return null;
	let bytes = iptoarr(ip_str);
	if (type(bytes) != 'array' || (length(bytes) != 4 && length(bytes) != 16))
		return null;
	let max_bits = length(bytes) * 8;
	let pfx = max_bits;
	if (pfx_str != null) {
		if (!match(pfx_str, /^[0-9]{1,3}$/))
			return null;
		pfx = +pfx_str;
		if (pfx < 0 || pfx > max_bits)
			return null;
	}
	return { bytes, family: length(bytes) == 4 ? 'v4' : 'v6', prefix: pfx, has_prefix: slash >= 0 };
}

function ip_matches_cidr(addr_bytes, cidr) {
	if (type(addr_bytes) != 'array' || !cidr || length(addr_bytes) != length(cidr.bytes))
		return false;
	let pfx = cidr.prefix;
	let full = int(pfx / 8);
	for (let i = 0; i < full; i++)
		if (addr_bytes[i] != cidr.bytes[i])
			return false;
	let rem = pfx % 8;
	if (rem > 0) {
		let mask = (0xff << (8 - rem)) & 0xff;
		if ((addr_bytes[full] & mask) != (cidr.bytes[full] & mask))
			return false;
	}
	return true;
}

function load_accepted_acls(accepted_path, saved_guard_path) {
	let accepted = read_json(accepted_path || base.ACCEPTED);
	let saved = read_json(saved_guard_path || base.SAVED_GUARD);
	if (type(accepted) != 'object' || accepted == null || type(saved) != 'object' || saved == null)
		return { known: false, acls: [], fail_closed: {} };
	if (type(accepted.config) != 'string' || accepted.config == '' || accepted.config != saved.config)
		return { known: false, acls: [], fail_closed: {} };
	if (type(saved.cfg) != 'object' || saved.cfg == null || type(saved.cfg.acls) != 'array')
		return { known: false, acls: [], fail_closed: {} };
	let fc = (type(saved.fail_closed) == 'object' && saved.fail_closed != null) ? saved.fail_closed : {};
	return { known: true, acls: saved.cfg.acls, fail_closed: fc };
}

function compile_acls(raw_acls, fail_closed, valid_port_spec) {
	let ordered = [];
	for (let i = 0; i < length(raw_acls || []); i++) {
		let a = raw_acls[i];
		if (type(a) == 'object' && a != null && a.enabled == '1')
			push(ordered, { acl: a, pos: i });
	}
	sort(ordered, (a, b) => (+(a.acl.order ?? 100)) - (+(b.acl.order ?? 100)) || a.pos - b.pos);

	let out = [];
	for (let item in ordered) {
		let a = item.acl;
		let act = a.action || '';
		if (!(act in [ 'direct', 'proxy', 'block' ]))
			continue;
		let mt = a.match_type || 'ip';
		let tgt = lc(trim(a.target || ''));
		if (tgt == '')
			continue;

		let id = a.id || a['.name'] || '';
		let fc = !!(fail_closed && fail_closed[id]);
		let limited = false;
		if (act == 'proxy' && !fc) {
			let tcp_s = valid_port_spec ? valid_port_spec(a.tcp_ports || '') : null;
			let udp_s = valid_port_spec ? valid_port_spec(a.udp_ports || '') : null;
			limited = (tcp_s != null && tcp_s != '1-65535') || (udp_s != null && udp_s != '1-65535');
		}

		if (mt == 'mac') {
			if (!match(tgt, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
				continue;
			push(out, {
				match_type: 'mac',
				target: tgt,
				cidr: null,
				summary: {
					id,
					name: trim(a.name || ''),
					match_type: 'mac',
					target: tgt,
					action: act,
					limited_ports: limited,
					fail_closed: fc
				}
			});
			continue;
		}

		if (mt != 'ip' && mt != 'cidr')
			continue;
		let cidr = parse_ip_cidr(tgt);
		if (!cidr)
			continue;
		let eff_mt = (mt == 'cidr' || cidr.has_prefix) ? 'cidr' : 'ip';
		push(out, {
			match_type: eff_mt,
			target: tgt,
			cidr,
			summary: {
				id,
				name: trim(a.name || ''),
				match_type: eff_mt,
				target: tgt,
				action: act,
				limited_ports: limited,
				fail_closed: fc
			}
		});
	}
	return out;
}

function first_matching_acl(mac, addr_bytes, compiled_acls) {
	for (let c in compiled_acls) {
		if (c.match_type == 'mac') {
			if (c.target == mac)
				return c.summary;
		}
		else if (addr_bytes != null && ip_matches_cidr(addr_bytes, c.cidr)) {
			return c.summary;
		}
	}
	return null;
}

function active_device_display_name(d) {
	if (d.hostname && d.hostname != '') return d.hostname;
	if (d.rule && (d.rule.match_type == 'mac' || d.rule.match_type == 'ip') && d.rule.name && d.rule.name != '')
		return d.rule.name;
	if (length(d.ipv4) > 0) return d.ipv4[0];
	if (length(d.ipv6) > 0) return d.ipv6[0];
	return d.mac;
}

function join_active_devices(entries, discovered, raw_acls, fail_closed) {
	let by_mac = {};
	for (let d in (discovered || [])) {
		if (type(d) != 'object' || d == null)
			continue;
		let m = lc(trim(d.mac || ''));
		if (!match(m, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
			continue;
		if (!by_mac[m])
			by_mac[m] = { hostname: '', ipv4: [], ipv6: [], seen_ip: {} };
		let rec = by_mac[m];
		let hn = trim(d.hostname || '');
		if (hn != '' && hn != '*' && rec.hostname == '')
			rec.hostname = hn;
		let add_ip = (raw_ip, force_v6) => {
			let ip = trim(raw_ip || '');
			let key = lc(ip);
			if (ip == '' || rec.seen_ip[key])
				return;
			rec.seen_ip[key] = true;
			if (force_v6 === true || (force_v6 == null && index(ip, ':') >= 0))
				push(rec.ipv6, ip);
			else
				push(rec.ipv4, ip);
		};
		for (let ip in (d.ipv4 || [])) add_ip(ip, false);
		for (let ip in (d.ipv6 || [])) add_ip(ip, true);
		for (let ip in (d.ips || [])) add_ip(ip, null);
	}

	let compiled = null;
	if (raw_acls != null)
		compiled = compile_acls(raw_acls, fail_closed, load('nft').valid_port_spec);

	let devices = [];
	for (let e in (entries || [])) {
		let mac = lc(trim(e.mac || ''));
		if (!match(mac, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
			continue;
		let info = by_mac[mac];
		let hostname = info ? info.hostname : '';
		let ipv4 = info ? [ ...info.ipv4 ] : [];
		let ipv6 = info ? [ ...info.ipv6 ] : [];
		let rule = null;
		let mixed = false;

		if (compiled != null) {
			let parsed_ips = [];
			for (let ip in [ ...ipv4, ...ipv6 ]) {
				let b = iptoarr(ip);
				if (type(b) == 'array' && (length(b) == 4 || length(b) == 16))
					push(parsed_ips, b);
			}
			if (!length(parsed_ips)) {
				rule = first_matching_acl(mac, null, compiled);
			}
			else {
				let first_rule = first_matching_acl(mac, parsed_ips[0], compiled);
				let first_id = first_rule ? first_rule.id : null;
				for (let i = 1; i < length(parsed_ips); i++) {
					let next_rule = first_matching_acl(mac, parsed_ips[i], compiled);
					let next_id = next_rule ? next_rule.id : null;
					if (next_id != first_id) {
						mixed = true;
						break;
					}
				}
				rule = mixed ? null : first_rule;
			}
		}

		push(devices, {
			mac,
			hostname,
			ipv4,
			ipv6,
			age_s: (e.age_s == null) ? null : +e.age_s,
			rule,
			mixed
		});
	}

	sort(devices, (a, b) => {
		let aa = (a.age_s == null) ? 1000000000 : a.age_s;
		let bb = (b.age_s == null) ? 1000000000 : b.age_s;
		if (aa != bb)
			return aa - bb;
		let na = lc(active_device_display_name(a));
		let nb = lc(active_device_display_name(b));
		if (na != nb)
			return na < nb ? -1 : 1;
		return a.mac < b.mac ? -1 : (a.mac > b.mac ? 1 : 0);
	});
	return devices;
}

function active_devices(opts) {
	opts ??= {};
	if (!opts.skip_core_check && !base.engine_pid(`${RUN}/core.json`))
		return { ok: false, error: 'stopped', devices: [] };

	let raw = opts.nft_out;
	let rc = 0;
	if (raw == null) {
		let p = fs.popen('nft list set inet breakfree active_devices 2>/dev/null', 'r');
		if (!p)
			return { ok: false, error: 'unavailable', devices: [] };
		raw = p.read('all') ?? '';
		rc = p.close();
	}
	if (rc != 0) {
		if (!opts.skip_core_check && !base.engine_pid(`${RUN}/core.json`))
			return { ok: false, error: 'stopped', devices: [] };
		return { ok: false, error: 'unavailable', devices: [] };
	}

	let entries = parse_active_devices_set(raw, false);
	if (entries == null) {
		if (!opts.skip_core_check && !base.engine_pid(`${RUN}/core.json`))
			return { ok: false, error: 'stopped', devices: [] };
		return { ok: false, error: 'unavailable', devices: [] };
	}

	let acc = (opts.accepted_acls != null)
		? opts.accepted_acls
		: load_accepted_acls(opts.accepted_path, opts.saved_guard_path);
	let rules_known = !!acc.known;
	let discovered = (opts.discovered != null) ? opts.discovered : (length(entries) ? lan_devices() : []);
	let devices = join_active_devices(entries, discovered, rules_known ? acc.acls : null, rules_known ? acc.fail_closed : null);

	return {
		ok: true,
		rules_known,
		devices
	};
}

// Resolve each ACL entry to its active IP/CIDR list for core source-IP matching.
function resolve_acl_ips(acls, devices) {
	devices ??= lan_devices();
	let mac_map = {};
	for (let d in devices)
		mac_map[lc(d.mac)] = d.ips || [];

	let out = {};
	for (let a in (acls || [])) {
		let mt = a.match_type || 'ip';
		let tgt = trim(a.target || '');
		if (tgt == '') continue;
		if (mt == 'mac') {
			let ips = mac_map[lc(tgt)] || [];
			out[a.id] = ips;
		}
		else {
			out[a.id] = [ tgt ];
		}
	}
	return out;
}

function read_rule_list_entries(id) {
	if (!match_mod.is_section(id))
		return [];
	let txt = fs.readfile(`${DIR}/lists/${id}.txt`);
	if (!txt) return [];
	return filter(map(split(txt, '\n'), (l) => trim(l)), (l) => l != '' && substr(l, 0, 1) != '#');
}

// Discover existing Linux/OpenWrt kernel tunnel interfaces (wg*, awg*, tun*, tap*, tailscale*, zt*, ppp*, or tunnel protos)
function system_interfaces() {
	let by_dev = {};
	let order = [];
	let tunnel_protos = [ 'wireguard', 'amneziawg', 'openvpn', 'tailscale', 'nebula', 'gre', 'vti', 'ipip', 'l2tp', 'pptp' ];

	let p = fs.popen('ubus call network.interface dump 2>/dev/null', 'r');
	if (p) {
		let raw = p.read('all') ?? '';
		p.close();
		try {
			let d = json(raw);
			for (let it in (d?.interface || [])) {
				let dev = it.l3_device || it.device || it.interface;
				if (!dev || dev == 'lo') continue;
				let proto = lc(it.proto || '');
				let is_tun = (proto in tunnel_protos) || match(dev, /^(awg|wg|tun|tap|tailscale|zt|nebula|utun)[A-Za-z0-9_.-]*$/);
				if (!is_tun) continue;
				let ips = [];
				for (let a in (it['ipv4-address'] || [])) if (a.address) push(ips, a.address);
				for (let a in (it['ipv6-address'] || [])) if (a.address) push(ips, a.address);
				if (!by_dev[dev]) {
					by_dev[dev] = { name: dev, up: !!it.up, proto: proto || 'tunnel', uci_interface: it.interface || dev, ips };
					push(order, dev);
				}
				else {
					by_dev[dev].up = by_dev[dev].up || !!it.up;
					for (let ip in ips) if (!(ip in by_dev[dev].ips)) push(by_dev[dev].ips, ip);
				}
			}
		}
		catch (e) {}
	}

	// Also scan /sys/class/net for standalone unmanaged wg/awg/tun/tailscale/zt interfaces
	for (let dev in (fs.lsdir('/sys/class/net') || [])) {
		if (by_dev[dev]) continue;
		if (!match(dev, /^(awg|wg|tun|tap|tailscale|zt|nebula)[A-Za-z0-9_.-]*$/))
			continue;
		let oper = lc(trim(fs.readfile(`/sys/class/net/${dev}/operstate`) || ''));
		let flags_txt = trim(fs.readfile(`/sys/class/net/${dev}/flags`) || '0x0');
		let flags = match(flags_txt, /^0x([0-9a-fA-F]+)$/) ? hex(match(flags_txt, /^0x([0-9a-fA-F]+)$/)[1]) : 0;
		let is_up = (oper == 'up') || ((flags & 1) != 0 && oper != 'down');
		let proto = match(dev, /^awg/) ? 'amneziawg' : (match(dev, /^wg/) ? 'wireguard' : (match(dev, /^tailscale/) ? 'tailscale' : 'tunnel'));
		by_dev[dev] = { name: dev, up: is_up, proto, uci_interface: null, ips: [] };
		push(order, dev);
	}

	sort(order);
	return map(order, (k) => by_dev[k]);
}

function clock() {
	let now = time();
	let lt = localtime(now);
	let gm = gmtime(now);
	let offset = ((lt.hour - gm.hour) * 3600) + ((lt.min - gm.min) * 60);
	if (offset > 43200) offset -= 86400;
	if (offset < -43200) offset += 86400;
	return { now, offset };
}

function dnscrypt_query(name, host, port) {
	let h = host || '127.0.0.1';
	let pt = port || 5353;
	let p = fs.popen(`nslookup -type=a -port=${pt} -timeout=2 -retry=1 ${shell_quote(name)} ${shell_quote(h)} 2>&1`, 'r');
	if (!p)
		return { server: `${h}:${pt}`, status: 'error', addresses: [], blocked: false, fake: false, error: 'popen failed' };
	let out = p.read('all') ?? '';
	p.close();

	let addrs = [];
	let in_ans = false;
	for (let line in split(out, '\n')) {
		if (match(line, /^Name:/)) { in_ans = true; continue; }
		if (!in_ans) continue;
		let m = match(line, /^Address([ \t]+[0-9]+)?:[ \t]+([^ \t\r\n]+)/);
		if (m)
			push(addrs, m[2]);
	}

	let blocked = ('0.0.0.0' in addrs) || ('::' in addrs);
	let fake = false;
	for (let a in addrs)
		if (match(a, /^198\.18\./) || match(lc(a), /^2001:2:/))
			fake = true;

	let status = length(addrs) ? 'ok' : (match(out, /NXDOMAIN|can't find/) ? 'nxdomain' : (match(out, /timed out|connection refused/) ? 'error' : 'nodata'));
	return { server: `${h}:${pt}`, status, addresses: addrs, blocked, fake };
}

function live(opts) {
	opts ??= {};
	let cfg = opts.cfg || load_config();
	let proc = processes();
	let caps = core_mod.detect_cores();
	let dns_info = dns_mod.detect(proc.names);
	let toml_info = dns_info.dnscrypt.toml_exists ? toml_mod.inspect_file(TOML) : null;
	let listen = (dns_info.dnscrypt.listen && toml_info?.listen)
		? toml_info.listen
		: { host: '127.0.0.1', port: 5353 };
	let attached = dns_info.dnscrypt.attached;
	let blocked_count = count_lines(`${DIR}/blocked-names.txt`);
	let allowed_count = count_lines(`${DIR}/allowed-names.txt`);
	let snap = nft_snapshot(proc.core_start_ticks != null ? { pid: proc.core_pid, start: proc.core_start_ticks } : null);
	let breakfree_nft = snap.breakfree_nft;
	let zapret_nft = snap.zapret_nft;
	let debug_until_txt = fs.readfile(`${RUN}/debug-until`);
	let debug_until = debug_until_txt ? +trim(debug_until_txt) : null;
	let fw_res = read_json(`${RUN}/firewall.json`);
	let bridge_meta = read_json(`${RUN}/bridge.meta.json`);
	let fwd_exists = snap.guard_nft; // the table in the kernel, not the file
	let dst_exists = fs.stat(NFT_DST) != null;
	let srv_nft_exists = fs.stat(NFT_SRV) != null;

	// What is in force, not what UCI asks for: the config may be rejected or not applied yet
	let accepted = read_json(`${RUN}/accepted.json`);
	let ks_enabled = accepted ? !!accepted.killswitch_enabled : (cfg.killswitch.enabled == '1');
	let ks_mode = accepted?.killswitch_mode || cfg.killswitch.mode || 'per_service';
	let fw_ok = fwd_exists && (!fw_res || fw_res.result == 'ok');
	let dns_ready = (dns_info.state == 'ready');
	let ks_active = ks_enabled && fw_ok && (ks_mode == 'strict' || dns_ready);
	let ks_limited = ks_enabled && fw_ok && ks_mode == 'per_service' && !dns_ready;

	let engine_plan = (type(core_mod.plan_engines) == 'function')
		? core_mod.plan_engines(cfg.globals.core || 'auto', cfg, caps)
		: null;

	let proxy_up = proc.core && breakfree_nft;
	let enabled_servers = filter(cfg.servers, (s) => s.enabled == '1');
	let running_servers = 0;
	for (let s in enabled_servers)
		if (proc.servers[s.id]?.running)
			running_servers++;

	let enabled_acls = filter(cfg.acls || [], (a) => a.enabled == '1');

	let strict_nft = (ks_enabled && ks_mode == 'strict') ? snap.strict_nft : false;

	return {
		enabled: cfg.globals.enabled == '1',
		active_profile: cfg.profile.id,
		active_profile_name: cfg.profile.name,
		proxy: {
			up: proxy_up,
			process: proc.core,
			core: proc.core_name,
			pid: proc.core_pid,
			rss_kb: proc.core_rss_kb,
			uptime_sec: proc.core_uptime_sec,
			connections: proxy_up ? proxy_connections(proc.core_pid) : { total: 0, tcp: 0, udp: 0 },
			nft: breakfree_nft,
			dns_hijack_orphaned: (!proxy_up && snap.dns_hijack_active),
			engine_plan,
			bridge: {
				required: !!(engine_plan?.bridge_core || bridge_meta?.core),
				configured: fs.stat(`${RUN}/bridge.json`) != null,
				running: proc.bridge,
				core: proc.bridge_name || bridge_meta?.core || engine_plan?.bridge_core || null,
				missing_binary: !!engine_plan?.missing_bridge_core,
				pid: proc.bridge_pid,
				rss_kb: proc.bridge_rss_kb,
				nodes: bridge_meta?.nodes || engine_plan?.bridge_nodes || [],
				active_nodes: engine_plan?.bridge_active_nodes || []
			},
			// State of the running AmneziaWG tunnels, by node
			awg: awg_states(proc),
			awg_installed: awg_mod.installed()
		},
		cores: caps,
		dns: dns_info,
		killswitch: {
			enabled: ks_enabled,
			active: ks_active,
			limited: ks_limited,
			mode: ks_mode,
			configured_mode: cfg.killswitch.mode || 'per_service',
			strict_engaged: ks_enabled && ks_mode == 'strict' && snap.strict_gate,
			strict_nft,
			blocked_patterns: blocked_count,
			allowed_names: allowed_count,
			nft_forward: fwd_exists,
			nft_dstnat: dst_exists,
			firewall: fw_res
		},
		dnscrypt: {
			installed: dns_info.dnscrypt.installed,
			running: proc.dnscrypt,
			attached,
			forwards_dnsmasq: dns_info.forwards_dnscrypt,
			listen: `${listen.host}:${listen.port}`,
			log_active: toml_info ? toml_info.log_active : false
		},
		zapret: {
			enabled: cfg.zapret.enabled == '1',
			installed: zapret_mod.find_nfqws2() != null,
			running: proc.nfqws2 && zapret_nft,
			process: proc.nfqws2,
			nft: zapret_nft,
			excluded_nodes: count_lines(zapret_mod.NODES_EXCLUDE) ?? 0,
			error: trim(fs.readfile(`${RUN}/zapret.err`) || '') || null
		},
		servers: {
			configured: length(cfg.servers),
			enabled: length(enabled_servers),
			running: running_servers,
			nft_wan: srv_nft_exists,
			instances: proc.servers
		},
		acls: {
			configured: length(cfg.acls || []),
			enabled: length(enabled_acls)
		},
		interfaces: opts.slim ? null : system_interfaces(),
		balancers: {
			configured: length(cfg.balancers || []),
			enabled: length(filter(cfg.balancers || [], (b) => b.enabled != '0'))
		},
		rule_lists: {
			configured: length(cfg.rule_lists || []),
			enabled: length(filter(cfg.rule_lists || [], (l) => l.enabled != '0'))
		},
		list_meta: opts.slim ? null : (() => {
			let m = {};
			for (let rl in (cfg.rule_lists || []))
				m[rl.id] = {
					last_updated: +(rl.last_updated || 0),
					entry_count: +(rl.entry_count || 0),
					last_error: rl.last_error || null
				};
			return m;
		})(),
		sub_meta: opts.slim ? null : (() => {
			let m = {};
			for (let s in (cfg.subscriptions || [])) {
				let fs_st = s._filter_stats || {};
				m[s.id] = {
					last_updated: +(s.last_updated || 0),
					last_count: +(s.last_count || 0),
					last_format: s.last_format || '',
					last_error: s.last_error || null,
					title: s._title || null,
					userinfo: s._userinfo || null,
					provider_interval_hours: s._provider_interval_hours || 0,
					http_code: s._http_code || 0,
					hwid_state: s._hwid_state || null,
					via: s._via || null,
					total_cached: +(fs_st.total || 0),
					shown: +(fs_st.shown || 0),
					filtered: +(fs_st.filtered || 0),
					info_hidden: +(fs_st.info_hidden || 0),
					liveness_method: fs_st.liveness_method || 'off',
					liveness_hidden: +(fs_st.liveness_hidden || 0),
					liveness_protected: +(fs_st.liveness_protected || 0),
					liveness: s._liveness_fp_mismatch ? null : (s._liveness || null),
					liveness_last_attempt: s._liveness_last_attempt || null,
					liveness_fp_mismatch: !!s._liveness_fp_mismatch,
					filter_error: fs_st.filter_error || null
				};
			}
			return m;
		})(),
		logging: {
			level: cfg.globals.log_level || 'none',
			max_kb: +(cfg.globals.log_max_kb || 256),
			debug_until: (debug_until && debug_until > time()) ? debug_until : null,
			remote_syslog: cfg.globals.remote_syslog_enabled == '1',
			socket_module: fs.stat('/usr/lib/ucode/socket.so') != null
		},
		counters: snap.counters,
		memory: memory_info(proc.rss_kb),
		rollback: rollback_mod.summary(),
		clock: clock()
	};
}

return {
	LIB, DIR, LISTS_DIR, SUBS_DIR, RUN, TOML, NFT_GUARD, NFT_DST, NFT_SRV,
	is_on, shell_quote, read_json, files_stamp, forget_subscription, cached_subscriptions, count_lines, load_config,
	fw4_zone_ifaces, processes, has_nft_table,
	lan_devices, resolve_acl_ips, system_interfaces, read_rule_list_entries,
	parse_nft_duration_ms, parse_active_devices_set, parse_ip_cidr, ip_matches_cidr, load_accepted_acls, join_active_devices, active_devices,
	clock, dnscrypt_query, live, dns: dns_mod, match: match_mod, toml: toml_mod, core: core_mod, zapret: zapret_mod, awg: awg_mod, subfilter: subfilter_mod, rollback: rollback_mod
};
