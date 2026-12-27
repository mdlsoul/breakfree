#!/usr/bin/ucode -S
// Diagnostics, live domain/route tracer, leak checker, debug TTL auto-revert,
// remote syslog test, and redacted diagnostic bundle export for breakfree.

'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const DIR = getenv('BREAKFREE_DIR') || '/etc/breakfree';
const RUN = getenv('BREAKFREE_RUN') || '/var/run/breakfree';
const PID = fs.readlink('/proc/self') || `${time()}`;

const load = loadfile(`${LIB}/load.uc`)();
const st_mod = load('status');
const match_mod = st_mod.match;
const redact_mod = load('redact');
const probe_mod = load('probe');
const geo_mod = load('geodata');
const ANSI_RE = regexp(`${chr(27)}\\[[0-9;]*[A-Za-z]`, 'g');

function strip_ansi(s) {
	return type(s) == 'string' ? replace(s, ANSI_RE, '') : '';
}

function run_sh(cmd) {
	let p = fs.popen(`${cmd} 2>&1`, 'r');
	if (!p)
		return { code: -1, out: '' };
	let out = p.read('all') ?? '';
	let code = p.close();
	return { code, out };
}

function collect_wan_ips() {
	let out = [];
	let seen = {};
	for (let dev in (st_mod.fw4_zone_ifaces('wan') || [])) {
		let r = run_sh(`ip -o addr show dev ${st_mod.shell_quote(dev)} 2>/dev/null`);
		for (let line in split(r.out || '', '\n')) {
			let m4 = match(line, /[ \t]inet[ \t]+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
			if (m4 && !seen[m4[1]]) { seen[m4[1]] = true; push(out, m4[1]); }
			let m6 = match(line, /[ \t]inet6[ \t]+([0-9a-fA-F:]+)/);
			if (m6 && !match(lc(m6[1]), /^fe80:/) && !seen[m6[1]]) { seen[m6[1]] = true; push(out, m6[1]); }
		}
	}
	return out;
}

function load_lookup_inputs(cfg) {
	let active_prof = cfg.profile?.id || '';
	let ordered = sort(filter(cfg.rules || [], (r) => {
		if (r.enabled != '1') return false;
		if (r.profile && r.profile != '' && r.profile != active_prof) return false;
		return true;
	}), (a, b) => +(a.order || 100) - +(b.order || 100));

	let rules = [];
	for (let r in ordered) {
		let pats = [];
		if (match_mod.is_section(r.id)) {
			let txt = fs.readfile(`${RUN}/patterns/${r.id}.txt`);
			if (txt) {
				for (let l in split(txt, '\n')) {
					if (l == '') continue;
					let tab = index(l, '\t');
					if (tab >= 0)
						push(pats, [ substr(l, 0, tab), substr(l, tab + 1) ]);
					else
						push(pats, [ l, 'entry' ]);
				}
			}
		}
		let sp = (type(r.sniff_protocol) == 'array') ? r.sniff_protocol : (r.sniff_protocol ? [ r.sniff_protocol ] : []);
		push(rules, {
			id: r.id,
			name: r.name || r.id,
			action: r.action || 'proxy',
			node: r.node || '',
			kill_switch: r.kill_switch == '1',
			fakedns: r.fakedns == '1',
			conditional: (r.ports && trim(r.ports) != '') || (r.network && r.network != 'tcp,udp') || length(sp) > 0,
			patterns: pats
		});
	}

	let allowed = [];
	let atxt = fs.readfile(`${RUN}/allowed-nodes.txt`) || fs.readfile(`${DIR}/allowed-names.txt`) || '';
	for (let l in split(atxt, '\n')) {
		if (trim(l) == '') continue;
		let tab = index(l, '\t');
		if (tab >= 0)
			push(allowed, [ substr(l, 0, tab), substr(l, tab + 1) ]);
		else
			push(allowed, [ trim(l), null ]);
	}
	return { rules, allowed };
}

function find_disabled_rule_match(domain, cfg) {
	let active_prof = cfg.profile?.id || '';
	let disabled = sort(filter(cfg.rules || [], (r) => {
		if (r.enabled == '1') return false;
		if (r.profile && r.profile != '' && r.profile != active_prof) return false;
		return true;
	}), (a, b) => +(a.order || 100) - +(b.order || 100));
	if (!length(disabled))
		return null;

	let asset_dir = cfg.globals?.v2ray_asset_dir || '/usr/share/v2ray';
	let geo_tags = [];
	let seen_t = {};
	for (let r in disabled) {
		let entries = (type(r.entry) == 'array') ? r.entry : (r.entry ? [ r.entry ] : []);
		for (let e in entries) {
			let c = match_mod.classify(e);
			if (c.kind == 'geosite' && c.tag && !seen_t[lc(c.tag)]) {
				seen_t[lc(c.tag)] = true;
				push(geo_tags, lc(c.tag));
			}
		}
	}
	let geo_res = length(geo_tags)
		? geo_mod.extract_geosite_domains(`${asset_dir}/geosite.dat`, geo_tags)
		: { ok: true, tags: {} };
	let geo_map = geo_res.ok ? geo_res.tags : {};

	for (let r in disabled) {
		let pats = [];
		let entries = (type(r.entry) == 'array') ? r.entry : (r.entry ? [ r.entry ] : []);
		for (let e in entries) {
			let c = match_mod.classify(e);
			if (c.kind == 'geosite' && c.tag) {
				let g = geo_map[lc(c.tag)];
				if (g && g.found) {
					for (let d in (g.domain || [])) push(pats, [ `=${d}`, `geosite:${c.tag}` ]);
					for (let ds in (g.domain_suffix || [])) push(pats, [ ds, `geosite:${c.tag}` ]);
					for (let kw in (g.domain_keyword || [])) push(pats, [ `*${kw}*`, `geosite:${c.tag}` ]);
				}
			}
			else if (c.dnscrypt) {
				push(pats, [ c.dnscrypt, 'entry' ]);
			}
		}
		if (!length(pats)) continue;
		let hit = match_mod.match_rules(domain, { rules: [ { id: r.id, name: r.name || r.id, action: r.action || 'proxy', node: r.node || '', patterns: pats } ], allowed: [] }, 1);
		if (length(hit.rules || []))
			return { id: r.id, name: r.name || r.id, action: r.action || 'proxy', node: r.node || '' };
	}
	return null;
}

function test_domain(raw_input) {
	let name = lc(trim(raw_input || ''));
	name = replace(name, /^[a-z][a-z0-9+.-]*:\/\//, '');
	name = replace(name, /^[^\/]*@/, '');
	name = replace(name, /[\/?#].*$/, '');
	name = replace(name, /:[0-9]+$/, '');
	name = replace(name, /\.$/, '');

	if (!match_mod.is_domain(name))
		return { error: 'invalid domain name', input: raw_input };

	let cfg = st_mod.load_config();
	let live = st_mod.live();
	let inputs = load_lookup_inputs(cfg);
	let m = match_mod.match_rules(name, inputs, 20);

	let node_names = {};
	let valid_dests = {};
	for (let n in cfg.nodes) {
		node_names[n.id] = n.name || n.id;
		if (n.enabled == '1') valid_dests[n.id] = true;
	}
	for (let b in (cfg.balancers || [])) {
		node_names[`bal:${b.id}`] = b.name || b.id;
		if (b.enabled != '0') {
			let mems = (type(b.member) == 'array') ? b.member : ((type(b.member) == 'string' && b.member != '') ? [ b.member ] : []);
			let has_live = false;
			for (let mm in mems) {
				if (st_mod.core.parse_iface_dest(mm) || valid_dests[mm]) { has_live = true; break; }
			}
			if (has_live) valid_dests[`bal:${b.id}`] = true;
		}
	}

	let first_rule = m.rules[0] ?? null;
	let effective_action = first_rule ? first_rule.action : (cfg.profile.default_action || 'direct');
	let effective_node_id = first_rule?.node || cfg.profile.default_node || '';
	let effective_node = null;
	let missing_node = false;
	if (effective_action == 'proxy') {
		let ifn = effective_node_id ? st_mod.core.parse_iface_dest(effective_node_id) : null;
		if (ifn) {
			effective_node = `${ifn} (interface)`;
		}
		else if (effective_node_id && valid_dests[effective_node_id]) {
			effective_node = node_names[effective_node_id] || effective_node_id;
		}
		else {
			missing_node = true;
			if (effective_node_id != '' || !first_rule || first_rule.kill_switch || live.killswitch.mode == 'strict')
				effective_action = 'block';
		}
	}

	let listen = st_mod.toml.parse_listen(st_mod.TOML) || { host: '127.0.0.1', port: 5353 };
	let dnscrypt_ans = live.dnscrypt.running ? st_mod.dnscrypt_query(name, listen.host, listen.port) : null;
	let resolver_port = live.proxy.up ? +(cfg.globals.dns_port || 1053) : 53;
	let resolver_ans = st_mod.dnscrypt_query(name, '127.0.0.1', resolver_port);

	let ks_verdict = 'unprotected';
	if (m.allowed_override)
		ks_verdict = 'allowed_node';
	else if (m.blocked && live.killswitch.active)
		ks_verdict = 'blocked';
	else if (m.blocked)
		ks_verdict = 'would_block';
	else if (live.killswitch.mode == 'strict' && live.killswitch.strict_engaged)
		ks_verdict = 'strict_blocked';

	let disabled_match = (first_rule == null) ? find_disabled_rule_match(name, cfg) : null;

	return {
		domain: name,
		matched_rules: m.rules,
		disabled_match,
		effective_route: {
			action: effective_action,
			node: effective_action == 'proxy' ? effective_node : null,
			missing_node,
			via_default: first_rule == null,
			conditional: first_rule ? (first_rule.conditional == true) : false
		},
		killswitch: {
			mode: live.killswitch.mode,
			active: live.killswitch.active,
			verdict: ks_verdict,
			would_block: m.blocked,
			allowed_override: m.allowed_override,
			allowed_nodes: m.allowed_nodes
		},
		dnscrypt: dnscrypt_ans,
		resolver: resolver_ans,
		proxy_up: live.proxy.up
	};
}

function leak_check() {
	let live = st_mod.live();
	let checks = [];
	let dns = live.dns || {};
	let need_dnscrypt = (live.killswitch.enabled && live.killswitch.mode == 'per_service');

	push(checks, {
		id: 'dnscrypt_running',
		ok: live.dnscrypt.running || !need_dnscrypt,
		detail: live.dnscrypt.running
			? `dnscrypt-proxy2 running on ${live.dnscrypt.listen}`
			: (dns.state == 'foreign'
				? `Using ${dns.primary_foreign?.name || 'external DNS'} for direct DNS (dnscrypt-proxy2 optional)`
				: 'Using stock dnsmasq (set up Encrypted DNS to enable per-service kill switch)')
	});
	push(checks, {
		id: 'dnscrypt_attached',
		ok: (dns.state == 'ready') || !need_dnscrypt,
		detail: dns.state == 'ready'
			? 'dnscrypt-proxy.toml attached with # breakfree keys and wired to dnsmasq'
			: (live.dnscrypt.attached ? 'dnscrypt-proxy.toml attached, waiting for dnsmasq forwarding' : 'dnscrypt-proxy2 not wired (per-service kill switch limited)')
	});
	push(checks, {
		id: 'fw4_guard',
		ok: live.killswitch.nft_forward && live.killswitch.firewall?.result != 'check_failed',
		detail: live.killswitch.nft_forward ? 'kill-switch guard table active' : 'CRITICAL: kill-switch guard table is NOT loaded!'
	});
	push(checks, {
		id: 'dns_intercept',
		ok: live.killswitch.nft_dstnat,
		detail: live.killswitch.nft_dstnat ? 'LAN DNS intercept active in fw4 dstnat' : 'LAN DNS intercept disabled or missing'
	});
	let has_fw4_strict = false;
	if (live.killswitch.mode == 'strict' && !live.proxy.up) {
		let fw4_txt = run_sh('nft list chain inet breakfree_guard strict 2>/dev/null').out || '';
		has_fw4_strict = index(fw4_txt, 'breakfree: strict killswitch') >= 0;
	}
	push(checks, {
		id: 'strict_gate',
		ok: live.killswitch.mode != 'strict' || (live.proxy.up && live.killswitch.strict_nft) || has_fw4_strict,
		detail: live.killswitch.mode == 'strict'
			? (live.proxy.up
				? (live.killswitch.strict_nft ? 'strict mode armed with crash-proof TProxy guard (proxy up)' : 'proxy up, but strict crash guard missing in nftables')
				: (has_fw4_strict ? 'strict WAN drop engaged (proxy down)' : 'CRITICAL: proxy is down and strict WAN drop is NOT loaded!'))
			: `per-service kill-switch mode (${live.killswitch.blocked_patterns ?? 0} patterns)`
	});
	push(checks, {
		id: 'zapret_node_exclude',
		ok: !live.zapret.enabled || live.zapret.excluded_nodes > 0 || (live.killswitch.allowed_names ?? 0) == 0,
		detail: live.zapret.enabled ? `${live.zapret.excluded_nodes} proxy node IP(s) excluded from zapret2` : 'zapret2 disabled'
	});
	if (live.proxy.dns_hijack_orphaned) {
		push(checks, {
			id: 'dns_hijack_orphaned',
			ok: false,
			detail: 'Orphaned dns_hijack rule detected while proxy is down (LAN DNS queries may fail)'
		});
	}

	let all_ok = length(filter(checks, (c) => !c.ok)) == 0;
	return { ok: all_ok, checks, counters: live.counters, time: time() };
}

function probe_node(node_id, opts) {
	return probe_mod.probe_egress(node_id, opts, st_mod);
}

function test_node(target, method) {
	return probe_mod.test_node(target, method, st_mod);
}

function test_balancer(bal_id, method) {
	return probe_mod.test_balancer(bal_id, method, st_mod);
}

let _config_secrets = {};

function forget_secrets() {
	_config_secrets = {};
}

function collect_secret_literals(cfg) {
	let extra = collect_wan_ips();
	let node_ex = fs.readfile('/etc/breakfree/zapret-nodes-exclude.txt') || '';
	for (let line in split(node_ex, '\n')) {
		let ip = trim(line);
		if (ip != '' && substr(ip, 0, 1) != '#' &&
			!(ip in [ '127.0.0.1', '::1', '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9' ]) &&
			!match(ip, /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|198\.51\.100\.|203\.0\.113\.|192\.0\.2\.)/))
			push(extra, ip);
	}
	// The log view asks every 5 seconds, and with hundreds of nodes this takes longer than the rest
	let stamp = st_mod.files_stamp([ '/etc/config/breakfree', '/tmp/.uci/breakfree', '/etc/breakfree/hwid', `${st_mod.RUN}/bridge.secret`, `${st_mod.SUBS_DIR}/` ]);
	if (!stamp || _config_secrets.stamp != stamp)
		_config_secrets = { stamp, list: redact_mod.collect_config_secrets(cfg, `${st_mod.RUN}/bridge.secret`) };
	return [ ...extra, ..._config_secrets.list ];
}

function export_bundle() {
	let cfg = st_mod.load_config();
	let secrets = collect_secret_literals(cfg);
	let ts = time();
	let work = `/tmp/breakfree-bundle-${ts}-${PID}`;
	let archive = `/tmp/breakfree-diag-${ts}.tar.gz`;

	fs.mkdir(work, 0o700);
	let write_file = (name, content) => {
		let scrub = match(name, /\.log$/) ? redact_mod.redact_log_text : redact_mod.redact_text;
		let clean = scrub(strip_ansi(content || ''), secrets);
		fs.writefile(`${work}/${name}`, clean);
	};

	let tr;
	try {
		// 1. Redacted UCI config
		let raw_uci = fs.readfile('/etc/config/breakfree') || '';
		write_file('uci-breakfree-redacted.txt', redact_mod.redact_uci_text(raw_uci));

		// 2. Redacted active core JSON
		let raw_core = st_mod.read_json(`${RUN}/core.json`);
		if (raw_core)
			write_file('core-redacted.json', sprintf('%.J\n', redact_mod.redact_json(raw_core)));

		// 3. Redacted server JSONs
		for (let f in fs.lsdir(`${RUN}/servers`) || []) {
			if (!match(f, /\.json$/)) continue;
			let sjson = st_mod.read_json(`${RUN}/servers/${f}`);
			if (sjson)
				write_file(`server-${f}`, sprintf('%.J\n', redact_mod.redact_json(sjson)));
		}

		// 4. Status, live state, leak check, rollback metadata (never config snapshots)
		write_file('status.json', fs.readfile(`${RUN}/status.json`) || '{}');
		write_file('live.json', sprintf('%.J\n', st_mod.live()));
		write_file('leak-check.json', sprintf('%.J\n', leak_check()));
		let rb_state = fs.readfile(`${RUN}/rollback/state.json`);
		if (rb_state) write_file('rollback-state.json', rb_state);
		let rb_notice = fs.readfile(`${RUN}/rollback/notice.json`);
		if (rb_notice) write_file('rollback-notice.json', rb_notice);

		// 5. Network, nftables, sockets, memory, conntrack
		write_file('nft-breakfree.txt', replace(run_sh('nft list table inet breakfree').out, /([0-9a-f]{2}:){5}[0-9a-f]{2}/gi, '[MAC]'));
		write_file('nft-breakfree-stats.txt', run_sh('nft list table inet breakfree_stats').out);
		write_file('nft-breakfree-zapret.txt', run_sh('nft list table inet breakfree_zapret').out);
		write_file('nft-fw4-guard.txt', run_sh('for c in forward acl protected strict; do nft list chain inet breakfree_guard $c; done; echo "---"; nft list chain inet fw4 dstnat').out);
		write_file('system-metrics.txt', run_sh('free -h; echo "---"; cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null; echo "---"; ss -uanpm 2>/dev/null | head -n 60').out);

		// 6. Bounded logs (redacted)
		write_file('core.log', fs.readfile(`${RUN}/core.log`) || '');
		write_file('syslog-breakfree.log', run_sh('logread -e breakfree | tail -n 200').out);
		write_file('syslog-dnscrypt.log', run_sh('logread -e dnscrypt-proxy | tail -n 100').out);

		tr = run_sh(`tar -czf ${st_mod.shell_quote(archive)} -C ${st_mod.shell_quote(work)} .`);
	}
	catch (e) {
		run_sh(`rm -rf ${st_mod.shell_quote(work)}`);
		return { ok: false, error: `bundle export failed: ${e}` };
	}
	run_sh(`rm -rf ${st_mod.shell_quote(work)}`);

	if (tr.code != 0)
		return { ok: false, error: `tar failed: ${tr.out}` };

	fs.chmod(archive, 0o600);
	let ast = fs.stat(archive);
	return {
		ok: true,
		path: archive,
		size: ast?.size ?? 0,
		redacted_secrets: length(secrets),
		time: ts
	};
}

function check_debug_ttl() {
	let until_txt = fs.readfile(`${RUN}/debug-until`);
	if (!until_txt)
		return { reverted: false };
	let until = +trim(until_txt);
	if (until > time())
		return { reverted: false, remaining_s: until - time() };

	let cur = uci.cursor();
	let lvl = cur.get('breakfree', 'main', 'log_level');
	fs.unlink(`${RUN}/debug-until`);
	if (lvl == 'debug' || lvl == 'info') {
		cur.set('breakfree', 'main', 'log_level', 'none');
		cur.commit('breakfree');
		fs.chmod('/etc/config/breakfree', 0o600);
		run_sh('logger -t breakfree -p daemon.notice "debug log TTL expired; reverted log_level to none"');
		system('/etc/init.d/breakfree reload </dev/null >/dev/null 2>&1');
		return { reverted: true, previous: lvl, current: 'none' };
	}
	return { reverted: false };
}

function read_logs(category, max_lines) {
	max_lines ??= 120;
	let cfg = st_mod.load_config();
	let secrets = collect_secret_literals(cfg);
	let txt = '';

	if (category == 'core') {
		let p = `${RUN}/core.log`;
		txt = fs.stat(p) ? run_sh(`tail -n ${max_lines} ${st_mod.shell_quote(p)}`).out : '';
	}
	else if (category == 'blocked')
		txt = run_sh(`logread -t -e dnscrypt-proxy | tail -n ${max_lines}`).out;
	else if (category == 'zapret')
		txt = run_sh(`logread -e nfqws2 | tail -n ${max_lines}`).out;
	else
		txt = run_sh(`logread -e breakfree | tail -n ${max_lines}`).out;

	let clean = redact_mod.redact_text(strip_ansi(txt), secrets);
	let lines = filter(split(clean, '\n'), (l) => {
		if (l == '') return false;
		if ((category || 'all') == 'all' && index(l, 'diag.uc check-ttl') >= 0)
			return false;
		return true;
	});
	return { category: category || 'all', lines };
}

// Returns null when sent, or the reason: 'no_module' (same condition as in logwrap.sh, which forwards the
// real log) or 'unreachable'.
function send_remote_syslog_line(host, port, proto, tag, msg) {
	let sock_mod = null;
	try { sock_mod = require('socket'); } catch (e) {}
	if (!sock_mod)
		return 'no_module';
	try {
		let stype = (proto == 'tcp') ? sock_mod.SOCK_STREAM : sock_mod.SOCK_DGRAM;
		let s = sock_mod.connect(host, port, { socktype: stype }, 1000);
		if (s) {
			let n = s.send(`<29>${tag}: ${msg}\n`);
			s.close();
			return n > 0 ? null : 'unreachable';
		}
	}
	catch (e) {}
	return 'unreachable';
}

function send_test_syslog() {
	let cfg = st_mod.load_config();
	let tag = replace(cfg.globals.remote_syslog_tag || 'breakfree', /[^A-Za-z0-9_.-]/g, '') || 'breakfree';
	let msg = `breakfree diagnostic syslog test (ts=${time()})`;
	run_sh(`logger -t ${st_mod.shell_quote(tag)} -p daemon.notice ${st_mod.shell_quote(msg)}`);

	let remote_error = 'disabled';
	if (cfg.globals.remote_syslog_enabled == '1' && trim(cfg.globals.remote_syslog_host || '') != '') {
		let host = trim(cfg.globals.remote_syslog_host);
		let port = +(cfg.globals.remote_syslog_port || 514);
		let proto = (cfg.globals.remote_syslog_proto == 'tcp') ? 'tcp' : 'udp';
		remote_error = send_remote_syslog_line(host, port, proto, tag, msg);
	}
	return { ok: true, tag, message: msg, remote_sent: remote_error == null, remote_error };
}

if (global.BREAKFREE_DIAG_LIB)
	return { test_domain, leak_check, probe_node, test_node, test_balancer, export_bundle, check_debug_ttl, read_logs, send_test_syslog, forget_secrets };

let cmd = ARGV[0];
if (cmd == 'test' && ARGV[1])
	printf('%.J\n', test_domain(ARGV[1]));
else if (cmd == 'leak-check')
	printf('%.J\n', leak_check());
else if (cmd == 'probe' && ARGV[1]) {
	let popts = { region: false, mock_dir: null };
	for (let i = 2; i < length(ARGV); i++) {
		if (ARGV[i] == '--region')
			popts.region = true;
		else if (ARGV[i] == '--mock-dir' && ARGV[i + 1]) {
			popts.mock_dir = ARGV[i + 1];
			popts.region = true;
			i++;
		}
	}
	printf('%.J\n', probe_node(ARGV[1], popts));
}
else if (cmd == 'bundle')
	printf('%.J\n', export_bundle());
else if (cmd == 'check-ttl')
	printf('%.J\n', check_debug_ttl());
else if (cmd == 'logs')
	printf('%.J\n', read_logs(ARGV[1] || 'all', +(ARGV[2] || 120)));
else if (cmd == 'test-syslog')
	printf('%.J\n', send_test_syslog());
else {
	fs.stderr.write('usage: diag.uc test <domain>|leak-check|probe <node>|bundle|check-ttl|logs [cat]|test-syslog\n');
	exit(2);
}
