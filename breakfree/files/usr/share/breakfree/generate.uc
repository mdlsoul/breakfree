#!/usr/bin/ucode -S
// Unified generator for breakfree:
//   ucode generate.uc [--guard-only] [--no-signal] [--clear] [--strict-engaged] [--boot]
//
// Stages and validates all artifacts BEFORE mutating live state.

'use strict';

import * as fs from 'fs';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const DIR = getenv('BREAKFREE_DIR') || '/etc/breakfree';
const RUN = getenv('BREAKFREE_RUN') || '/var/run/breakfree';
const TMP = '/tmp/breakfree';
const PID = fs.readlink('/proc/self') || `${time()}`;

const st_mod = loadfile(`${LIB}/status.uc`)();
const match_mod = st_mod.match;
const core_mod = st_mod.core;
const nft_mod = loadfile(`${LIB}/nft.uc`)();
const srv_mod = loadfile(`${LIB}/server.uc`)();
const red_mod = loadfile(`${LIB}/redact.uc`)();
const zapret_mod = st_mod.zapret;
const awg_mod = st_mod.awg;
global.BREAKFREE_GEO_LIB = true;
const geo_mod = loadfile(`${LIB}/geodata.uc`)();

function scrub_err(txt, cfg_obj) {
	let secrets = red_mod.collect_config_secrets(cfg_obj, `${RUN}/bridge.secret`);
	let clean = trim(red_mod.redact_text(txt || '', secrets));
	let lines = filter(split(clean, '\n'), (l) => {
		let s = trim(l);
		return s != '' && !match(s, /^(Xray [0-9]|A unified platform|Reading config:)/);
	});
	let compact = length(lines) ? join('\n', lines) : clean;
	if (length(compact) > 500)
		compact = substr(compact, length(compact) - 500);
	return compact;
}

let opts = {
	guard_only: false,
	no_signal: false,
	clear: false,
	strict_engaged: false,
	boot: false,
	force_core: false
};

for (let a in ARGV) {
	if (a == '--guard-only') opts.guard_only = true;
	else if (a == '--no-signal') opts.no_signal = true;
	else if (a == '--clear') opts.clear = true;
	else if (a == '--strict-engaged') opts.strict_engaged = true;
	else if (a == '--boot') opts.boot = true;
	else if (a == '--force-core') opts.force_core = true;
}

function mkdir_p(path) {
	if (fs.stat(path))
		return true;
	let parts = split(path, '/');
	let cur = '';
	for (let p in parts) {
		if (p == '') continue;
		cur += '/' + p;
		if (!fs.stat(cur))
			fs.mkdir(cur, 0o755);
	}
	return fs.stat(path) != null;
}

// On a full file system write() and close() may still report success, so look at the size
function write_checked(path, content, mode) {
	let fd = fs.open(path, 'w', (mode != null) ? mode : 0o644);
	if (!fd) return false;
	let ok = (fd.write(content) == length(content));
	ok = fd.close() && ok && fs.stat(path)?.size == length(content);
	if (ok && mode != null) fs.chmod(path, mode);
	if (!ok) fs.unlink(path);
	return ok;
}

function temp_name(path) {
	return replace(path, /[^\/]+$/, '') + `.${replace(path, /^.*\//, '')}.${PID}.tmp`;
}

function write_atomic(path, content, mode) {
	if (fs.readfile(path) == content)
		return { changed: false, ok: true };
	mkdir_p(replace(path, /\/[^\/]+$/, ''));
	let tmp = temp_name(path);
	if (!write_checked(tmp, content, mode) || !fs.rename(tmp, path)) {
		let error = fs.error() || 'not enough space';
		fs.unlink(tmp);
		return { changed: false, ok: false, error };
	}
	return { changed: true, ok: true };
}

function write_secret_file(path, content) {
	return write_checked(path, content, 0o600);
}

// A config is published by these steps: everything is written next to its final place first, and only
// if all of it fits, commit_files() renames it. So a full flash or RAM disk refuses the whole config.
let file_steps = [];

function stage_file(path, content, mode) {
	if (fs.readfile(path) == content) return true;
	mkdir_p(replace(path, /\/[^\/]+$/, ''));
	let tmp = temp_name(path);
	if (!write_checked(tmp, content, mode)) return false;
	push(file_steps, { tmp, path });
	return true;
}

function publish_file(tmp, path) {
	push(file_steps, { tmp, path });
	return true;
}

function remove_file(path) {
	push(file_steps, { path });
	return true;
}

// The steps are listed in a journal before the first rename. If the run is killed or the power goes in the
// middle, the next run, or the boot, does the rest: the files of two configs are never mixed. The journal
// is on the flash only if files there change.
const JOURNALS = [ `${DIR}/.journal.json`, `${RUN}/.journal.json` ];
let journal = null;

function prepare_commit() {
	let path = JOURNALS[length(filter(file_steps, (s) => index(s.path, DIR) == 0)) ? 0 : 1];
	journal = { path, tmp: temp_name(path) };
	return write_checked(journal.tmp, sprintf('%.J\n', file_steps), 0o600);
}

function run_steps(steps) {
	let ok = true;
	for (let s in steps) {
		if (s.tmp) ok = (!fs.stat(s.tmp) || fs.rename(s.tmp, s.path)) && ok;
		else if (fs.stat(s.path)) ok = fs.unlink(s.path) && ok;
	}
	return ok;
}

function commit_files() {
	if (!length(file_steps)) return true;
	if (!journal) prepare_commit();
	let flash = (journal.path == JOURNALS[0]);
	// The contents must reach the flash before the journal does, and the journal before the renames
	if (flash) system('sync');
	fs.rename(journal.tmp, journal.path);
	if (flash) system('sync');
	let ok = run_steps(file_steps);
	if (ok) {
		if (flash) system('sync');
		fs.unlink(journal.path);
	} // otherwise the next run tries again
	file_steps = [];
	journal = null;
	return ok;
}

function finish_interrupted_commit() {
	for (let path in JOURNALS) {
		if (!fs.stat(path)) continue;
		let steps = null;
		try { steps = json(fs.readfile(path)); } catch (e) { steps = null; }
		if (type(steps) == 'array' && !run_steps(steps)) continue;
		fs.unlink(path);
	}
}

function drop_files() {
	for (let s in file_steps)
		if (s.tmp) fs.unlink(s.tmp);
	if (journal) fs.unlink(journal.tmp);
	file_steps = [];
	journal = null;
}

function collect_router_ips(lan_ifaces) {
	let out = [];
	let seen = {};
	let add = (val) => {
		if (val && !seen[val]) {
			seen[val] = true;
			push(out, val);
		}
	};
	let p = fs.popen('ip -o addr show 2>/dev/null', 'r');
	if (p) {
		let txt = p.read('all') ?? '';
		p.close();
		for (let line in split(txt, '\n')) {
			let m4 = match(line, /[ \t]inet[ \t]+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
			if (m4) { add(m4[1]); continue; }
			let m6 = match(line, /[ \t]inet6[ \t]+([0-9a-fA-F:]+)/);
			if (m6) add(m6[1]);
		}
	}
	// Also include kernel-normalized LAN IPv6/IPv4 prefixes (e.g. delegated global IPv6 /64 on br-lan)
	// so inbound servers with accept_lan=0 cannot reach LAN devices via global IPv6 addresses.
	for (let ifn in (lan_ifaces || [])) {
		let qif = st_mod.shell_quote(ifn);
		for (let fam in [ '-6', '-4' ]) {
			let rp = fs.popen(`ip -o ${fam} route show dev ${qif} 2>/dev/null`, 'r');
			if (!rp) continue;
			let rtxt = rp.read('all') ?? '';
			rp.close();
			for (let line in split(rtxt, '\n')) {
				let mc = match(line, /^([0-9a-fA-F:.]+\/([0-9]+))[ \t]/);
				if (!mc) continue;
				let pfx = +mc[2];
				if (pfx < 8 || match(lc(mc[1]), /^fe80:/)) continue;
				add(mc[1]);
			}
		}
	}
	return out;
}

function find_inode_owner(target_inodes, ignore_pids) {
	for (let e in (fs.lsdir('/proc') || [])) {
		if (!match(e, /^[0-9]+$/)) continue;
		if (ignore_pids && ignore_pids[`${+e}`]) continue;
		for (let fd in (fs.lsdir(`/proc/${e}/fd`) || [])) {
			let link = fs.readlink(`/proc/${e}/fd/${fd}`);
			if (!link) continue;
			let m = match(link, /^socket:\[([0-9]+)\]$/);
			if (m && target_inodes[m[1]]) {
				let comm = trim(fs.readfile(`/proc/${e}/comm`) || `pid ${e}`);
				return { pid: +e, comm };
			}
		}
	}
	return null;
}

function find_port_conflict(port, proto, own_srv_id, live_procs, claimed_ports, enabled_srv_ids) {
	let pnum = +port;
	if (!pnum || pnum < 1 || pnum > 65535)
		return null;
	let l4_list = [ 'tcp' ];
	if (proto == 'hysteria2' || proto == 'tuic')
		l4_list = [ 'udp' ];
	else if (proto == 'shadowsocks' || proto == 'socks' || proto == 'mixed')
		l4_list = [ 'tcp', 'udp' ];

	for (let l4 in l4_list) {
		let key = `${l4}:${pnum}`;
		if (claimed_ports[key])
			return `server "${claimed_ports[key]}" (${l4}/${pnum})`;
	}

	let hex_p = sprintf('%04X', pnum);
	let ignore_pids = {};
	for (let sid, info in (live_procs?.servers || {})) {
		// Ignore own running server AND any disabled/deleted breakfree server procd is about to stop
		if (info?.pid && (sid == own_srv_id || !enabled_srv_ids?.[sid]))
			ignore_pids[`${+info.pid}`] = true;
	}

	for (let l4 in l4_list) {
		let files = (l4 == 'tcp') ? [ '/proc/net/tcp', '/proc/net/tcp6' ] : [ '/proc/net/udp', '/proc/net/udp6' ];
		let inodes = {};
		let any_inode = false;
		for (let f in files) {
			let txt = fs.readfile(f) || '';
			for (let line in split(txt, '\n')) {
				let parts = split(trim(line), /[ \t]+/);
				if (length(parts) < 10) continue;
				if (index(parts[1], `:${hex_p}`) < 0) continue;
				if (l4 == 'tcp' && parts[3] != '0A') continue;
				if (l4 == 'udp' && (parts[3] != '07' || index(parts[2], ':0000') < 0)) continue;
				inodes[parts[9]] = true;
				any_inode = true;
			}
		}
		if (any_inode) {
			let owner = find_inode_owner(inodes, ignore_pids);
			if (owner)
				return `${owner.comm} (pid ${owner.pid}, ${l4}/${pnum})`;
		}
	}
	return null;
}

const ANSI_RE = regexp(`${chr(27)}\\[[0-9;]*[A-Za-z]`, 'g');

function run_sh(cmd) {
	let p = fs.popen(`${cmd} 2>&1`, 'r');
	if (!p)
		return { code: -1, out: 'popen failed' };
	let out = p.read('all') ?? '';
	let code = p.close();
	return { code, out: trim(replace(out, ANSI_RE, '')) };
}

// '' if it cannot be computed; callers must not go on with that
function sha256_file(path) {
	let r = run_sh(`sha256sum ${st_mod.shell_quote(path)}`);
	return (r.code == 0) ? (match(r.out, /^([0-9a-f]{64}) /)?.[1] || '') : '';
}

function expand_geosite(tag, asset_dir, errors, warnings, native_geosite_map, ks_on, rule_id, unknown_tags) {
	let dat = `${asset_dir}/geosite.dat`;
	let dst = fs.stat(dat);
	if (!dst) {
		push(warnings, { rule: rule_id, rule_id, code: 'geosite_dat_missing', params: { tag }, message: `geosite.dat not found at ${dat}; geosite:${tag} skipped` });
		if (unknown_tags) unknown_tags[lc(tag)] = true;
		return null;
	}

	// Native zero-dependency protobuf extraction (no geoview binary needed)
	let nat = native_geosite_map ? native_geosite_map[lc(tag)] : null;
	if (nat && nat.found) {
		let patterns = [];
		for (let d in (nat.domain || []))
			push(patterns, `=${d}`);
		for (let ds in (nat.domain_suffix || []))
			if (ds != '') push(patterns, ds);
		for (let kw in (nat.domain_keyword || []))
			push(patterns, `*${kw}*`);
		if (ks_on && (nat.regex_skipped || 0) > 0)
			push(warnings, { rule: rule_id, rule_id, code: 'geosite_skipped', params: { tag, count: nat.regex_skipped }, message: `geosite:${tag}: ${nat.regex_skipped} regex entries skipped for dnscrypt-proxy` });
		return patterns;
	}
	push(warnings, { rule: rule_id, rule_id, code: 'geosite_not_found', params: { tag }, message: `geosite:${tag} not found in ${dat}; tag skipped` });
	if (unknown_tags) unknown_tags[lc(tag)] = true;
	return null;
}

function rand_hex(nbytes) {
	let fd = fs.open('/dev/urandom', 'r');
	if (!fd)
		return sprintf('%08x%08x%08x%08x', time(), +PID, time() ^ 0x5a5a5a5a, (+PID * 2654435761) & 0xffffffff);
	let raw = fd.read(nbytes);
	fd.close();
	let out = '';
	for (let i = 0; i < length(raw); i++)
		out += sprintf('%02x', ord(raw, i));
	return out;
}

function get_or_create_bridge_secret() {
	let path = `${RUN}/bridge.secret`;
	let cur = st_mod.read_json(path);
	if (cur && type(cur.user) == 'string' && length(cur.user) >= 12 && type(cur.pass) == 'string' && length(cur.pass) >= 16)
		return cur;
	let creds = {
		user: 'bf_' + rand_hex(8),
		pass: rand_hex(16)
	};
	write_atomic(path, sprintf('%.J\n', creds), 0o600);
	return creds;
}

const BRIDGE_FILES = [ 'bridge.json', 'bridge.bin', 'bridge.name', 'bridge.meta.json', 'bridge.secret' ];

function sighup_dnscrypt(old_blocked, new_blocked, allowed_set, warnings, dnscrypt_running) {
	if (dnscrypt_running === false)
		return { probe: null, result: 'not_running', waited_ms: 0, time: time() };
	let listen = st_mod.toml.parse_listen(st_mod.TOML) || { host: '127.0.0.1', port: 5353 };
	// Pick a newly blocked probe domain
	let old_idx = match_mod.pattern_index(old_blocked);
	let probe = null;
	let checked = 0;
	for (let p in new_blocked) {
		if (checked >= 20) break;
		if (match(p, /[*?[]/)) continue;
		let dom = (substr(p, 0, 1) == '=') ? substr(p, 1) : p;
		if (index(dom, '.') < 0 || allowed_set[dom]) continue;
		checked++;
		if (!length(match_mod.index_hits(old_idx, dom, true))) {
			probe = dom;
			break;
		}
	}

	let t0 = time();
	let sig = run_sh(`ubus call service signal '{"name":"dnscrypt-proxy","signal":1}'`);
	if (sig.code != 0)
		return { probe, result: 'not_running', waited_ms: 0, time: t0 };

	let result = 'fixed';
	let waited_ms = 0;
	if (probe) {
		result = 'timeout';
		let deadline = t0 + 5;
		while (true) {
			let q = st_mod.dnscrypt_query(probe, listen.host, listen.port);
			if (q.blocked) {
				result = 'ready';
				waited_ms = (time() - t0) * 1000;
				break;
			}
			if (time() >= deadline) {
				waited_ms = (time() - t0) * 1000;
				break;
			}
			system('sleep 0.1 2>/dev/null || sleep 1');
		}
		if (result == 'timeout')
			push(warnings, { rule_id: null, code: 'reload_timeout', params: { probe, wait_s: 5 }, message: `dnscrypt-proxy did not serve newly blocked "${probe}" within 5 s` });
	}
	else {
		system('sleep 0.25 2>/dev/null || sleep 1');
		waited_ms = 250;
	}

	run_sh('killall -HUP dnsmasq');
	return { probe, result, waited_ms, time: t0 };
}

// Ports of the extra TProxy listeners: proxied, blocked and FakeDNS UDP (see udp_steer_listeners in core.uc)
// and one per MAC-based proxy ACL. The last choice is kept while
// the core runs, because a new port means a core restart; otherwise ports in use are skipped.
function pick_extra_tproxy_ports(cfg, dns_listen, live_procs, mac_acls) {
	let base = +(cfg.globals.tproxy_port || 12345);
	let state = `${RUN}/tproxy-udp.ports`;
	let reserved = {};
	for (let p in [ base, cfg.globals.dns_port || 1053, cfg.globals.socks_port || 1080, dns_listen?.port || 5353, 53 ])
		reserved[`${+p}`] = true;
	for (let s in (cfg.servers || []))
		reserved[`${+s.port}`] = true;
	for (let n in cfg.nodes)
		if (n.awg) reserved[`${n.awg.port}`] = true;
	let usable = (p) => p >= 1024 && p <= 65535 && !reserved[`${p}`]
		&& !(p >= core_mod.BRIDGE_BASE_PORT && p < core_mod.BRIDGE_BASE_PORT + 1000);

	let need = 3 + length(mac_acls);
	let prev = map(split(trim(fs.readfile(state) || ''), ' '), (x) => +x);
	let busy = {};
	for (let f in [ 'tcp', 'tcp6', 'udp', 'udp6' ]) {
		for (let line in split(fs.readfile(`/proc/net/${f}`) || '', '\n')) {
			let m = match(line, /^ *[0-9]+: [0-9A-F]+:([0-9A-F]{4}) [0-9A-F]+:[0-9A-F]{4} ([0-9A-F]{2}) /);
			if (m && (substr(f, 0, 3) == 'udp' || m[2] == '0A')) {
				let p = `${hex(m[1])}`;
				busy[p] ??= {};
				busy[p][split(trim(line), /[ \t]+/)[9]] = true;
			}
		}
	}
	// The running core's own listeners are not a conflict
	let taken = (p) => {
		if (!busy[`${p}`]) return false;
		let owner = find_inode_owner(busy[`${p}`], {});
		return !(owner && index(fs.readfile(`/proc/${owner.pid}/cmdline`) || '', `${RUN}/core.json`) >= 0);
	};
	if (prev[0] == base && length(prev) >= need + 1
		&& !length(filter(slice(prev, 1, need + 1), (p) => !usable(p) || taken(p))))
		return slice(prev, 1, need + 1);
	// Never give a port another role: until the core restarts, the old one still listens there
	for (let p in slice(prev, 1))
		reserved[`${p}`] = true;
	let found = [];
	for (let i = 1; i <= 2000 && length(found) < need; i++) {
		let p = (base < 1024 ? 12345 : base) + i;
		if (p > 65535) p = p - 65535 + 20000;
		if (usable(p) && !taken(p)) push(found, p);
	}
	if (length(found) < need) return null;
	return found;
}

function is_tproxy_listening(port) {
	let tport = +(port || 12345);
	if (!tport || tport < 1 || tport > 65535) return false;
	let hex_p = sprintf('%04X', tport);
	for (let f in [ '/proc/net/tcp', '/proc/net/tcp6' ]) {
		let txt = fs.readfile(f) || '';
		for (let line in split(txt, '\n')) {
			let parts = split(trim(line), /[ \t]+/);
			if (length(parts) >= 4 && index(parts[1], `:${hex_p}`) >= 0 && parts[3] == '0A')
				return true;
		}
	}
	return false;
}

function set_strict_gate(guard_text, engaged, lan_ifaces) {
	return replace(guard_text, /chain strict \{\n([^\n]*oifname[^\n]*\n)?\}/, engaged
		? `chain strict {\n${nft_mod.strict_drop_rule(lan_ifaces)}\n}`
		: 'chain strict {\n}');
}

// Replace the guard table in one transaction. On failure the previous table stays in the kernel. The
// file is also included by fw4 (see ruleset-post/10-breakfree.nft), which brings the table back
// together with the firewall after `firewall stop`. The fw4 lock keeps a firewall reload that has
// already read the old file from loading the old table after the new one.
function apply_guard_table(text, errors) {
	let path = st_mod.shell_quote(st_mod.NFT_GUARD);
	let gate = `${RUN}/fw4.d/15-gate.nft`; // see close-gate in tproxy.sh
	let locked = (cmd) => run_sh(`flock /var/run/fw4.lock sh -c ${st_mod.shell_quote(cmd)}`);
	if (text == '') {
		locked(`rm -f ${path} ${gate}; nft delete table inet breakfree_guard`);
		return true;
	}
	// The kernel copy may differ from the file: logwrap.sh adds the strict drop directly
	let staged = `${RUN}/.guard.nft.${PID}.tmp`;
	if (!write_checked(staged, text)) {
		push(errors, 'kill-switch guard was not applied: not enough space in /var/run');
		return false;
	}
	let changed = (text != fs.readfile(st_mod.NFT_GUARD));
	let res = locked(`nft -f ${st_mod.shell_quote(staged)} && mv -f ${st_mod.shell_quote(staged)} ${path} && rm -f ${gate}`);
	if (res.code != 0) {
		fs.unlink(staged);
		push(errors, `kill-switch guard was not applied: ${res.out}`);
		return false;
	}
	if (changed)
		run_sh(`${LIB}/tproxy.sh flush-offloaded`);
	return true;
}

function guard_table_valid(text, errors) {
	if (text == '') return true;
	let staged = `${RUN}/.guard.nft.${PID}.tmp`;
	if (!write_checked(staged, text)) {
		push(errors, 'not enough space in /var/run for the kill-switch guard');
		return false;
	}
	let res = run_sh(`nft -c -f ${st_mod.shell_quote(staged)}`);
	fs.unlink(staged);
	if (res.code != 0)
		push(errors, `kill-switch guard is not valid: ${res.out}`);
	return res.code == 0;
}

// `fw4 reload` returns 0 even if nft refused the ruleset. So every include starts with a rule without an
// effect whose comment identifies the whole text, and that comment has to be in the kernel.
const FW4_REV = /comment "breakfree: rev ([0-9a-f]+)"/;

function with_revision(text) {
	let body = join('\n', filter(split(text || '', '\n'), (l) => trim(l) != '' && !match(l, FW4_REV)));
	if (body == '') return '';
	// Only has to differ between two texts, and must not need space for a temporary file
	let a = 7, b = 11;
	for (let i = 0; i < length(body); i++) {
		a = (a * 131 + ord(body, i)) % 2147483647;
		b = (b * 137 + ord(body, i)) % 2147483629;
	}
	return `iifname "lo" counter comment "breakfree: rev ${sprintf('%08x%08x', a, b)}"\n${body}\n`;
}

function fw4_has(dst_text, srv_text) {
	for (let c in [ [ 'dstnat', dst_text ], [ 'input_wan', srv_text ] ]) {
		let want = match(c[1], FW4_REV)?.[1];
		let chain = run_sh(`nft list chain inet fw4 ${c[0]}`);
		if (chain.code != 0) {
			// Without a wan zone fw4 has no such chain, and the include has no effect
			if (want && index(run_sh('fw4 print').out, `chain ${c[0]} {`) >= 0) return false;
			continue;
		}
		if (match(chain.out, FW4_REV)?.[1] != want) return false;
		if (!want && index(chain.out, '"breakfree: ') >= 0) return false;
	}
	return true;
}

// For an uninstall: our rules must go even if the firewall cannot be reloaded because of somebody
// else's broken include.
function remove_fw4_rules(errors) {
	for (let p in [ st_mod.NFT_DST, st_mod.NFT_SRV ])
		if (fs.stat(p)) fs.unlink(p);
	if (!fs.stat('/var/run/fw4.state')) return true;
	if (run_sh('fw4 check').code == 0) run_sh('fw4 -q reload');
	for (let c in [ 'dstnat', 'input_wan' ]) {
		for (let line in split(run_sh(`nft -a list chain inet fw4 ${c}`).out, '\n')) {
			let h = match(line, /comment "breakfree: .*# handle ([0-9]+)/);
			if (h) run_sh(`nft delete rule inet fw4 ${c} handle ${h[1]}`);
		}
	}
	if (fw4_has('', '')) return true;
	push(errors, 'breakfree rules are still in the firewall');
	return false;
}

function apply_fw4_includes(dst_text, srv_text, run_reload, errors, prev_fw) {
	dst_text = with_revision(dst_text);
	srv_text = with_revision(srv_text);
	let paths = [
		[ st_mod.NFT_DST, dst_text ],
		[ st_mod.NFT_SRV, srv_text ]
	];
	// Both files must fit before one of them is replaced. The old ones are only renamed, so putting them
	// back needs no space.
	let steps = [];
	for (let item in paths) {
		let p = item[0], txt = item[1] || '';
		if ((fs.readfile(p) || '') == txt) continue;
		let step = { path: p, old: `${temp_name(p)}.old`, had: !!fs.stat(p) };
		if (txt != '') {
			mkdir_p(replace(p, /\/[^\/]+$/, ''));
			step.tmp = temp_name(p);
			if (!write_checked(step.tmp, txt, 0o644)) {
				for (let x in steps) if (x.tmp) fs.unlink(x.tmp);
				push(errors, `cannot write ${p}: not enough space`);
				return { result: 'write_failed', code: 1, time: time() };
			}
		}
		push(steps, step);
	}
	let restore_backups = () => {
		for (let x in steps) {
			if (x.had) fs.rename(x.old, x.path);
			else if (fs.stat(x.path)) fs.unlink(x.path);
		}
	};
	for (let x in steps) {
		if (x.had) fs.rename(x.path, x.old);
		if (x.tmp) fs.rename(x.tmp, x.path);
	}
	let changed = length(steps) > 0;

	// A firewall stopped by the user stays stopped; it loads the checked files when it starts
	let live = run_reload && !!fs.stat('/var/run/fw4.state');
	if (changed || prev_fw?.result != 'ok' || (live && !fw4_has(dst_text, srv_text))) {
		let tail = (t) => length(t) > 400 ? substr(t, length(t) - 400) : t;
		let chk = run_sh('fw4 check');
		if (chk.code != 0) {
			restore_backups();
			push(errors, `fw4 check failed: ${tail(chk.out)}`);
			return { result: 'check_failed', code: chk.code, time: time() };
		}
		if (live) {
			let rel = run_sh('fw4 -q reload');
			if (rel.code != 0 || !fw4_has(dst_text, srv_text)) {
				restore_backups();
				run_sh('fw4 -q reload');
				push(errors, `fw4 reload failed: ${tail(rel.out)}`);
				return { result: 'reload_failed', code: rel.code || 1, time: time() };
			}
		}
	}

	for (let x in steps)
		if (x.had) fs.unlink(x.old);
	return { result: 'ok', code: 0, time: time(), changed };
}

// --- Main execution ---

mkdir_p(DIR);
mkdir_p(RUN);
mkdir_p(`${RUN}/patterns`);
mkdir_p(`${RUN}/servers`);
mkdir_p(`${RUN}/fw4.d`);

finish_interrupted_commit();
for (let f in (fs.glob(`${DIR}/.*.tmp`) || [])) // left by a run that was killed; the caller holds the lock
	fs.unlink(f);

let now = time();
let cfg = st_mod.load_config();
let prev_status = st_mod.read_json(`${RUN}/status.json`);
let warnings = [];
let core_errors = [];
let guard_errors = [];
let server_errors = [];
let zapret_errors = [];
let errors = [];

if (opts.clear) {
	if (fs.stat(`${RUN}/acl-macs.txt`))
		fs.unlink(`${RUN}/acl-macs.txt`);
	let blocked_old = split(fs.readfile(`${DIR}/blocked-names.txt`) || '', '\n');
	let w1 = write_atomic(`${DIR}/blocked-names.txt`, '', 0o644);
	let w2 = write_atomic(`${DIR}/allowed-names.txt`, '', 0o644);
	for (let f in [ 'protected-cidrs.json', 'accepted-guard.json' ])
		if (fs.stat(`${DIR}/${f}`))
			fs.unlink(`${DIR}/${f}`);
	let dnscrypt_reload = null;
	if (!opts.no_signal && (w1.changed || w2.changed))
		dnscrypt_reload = sighup_dnscrypt(blocked_old, [], {}, warnings);
	apply_guard_table('', errors);
	let cleared = remove_fw4_rules(errors);
	let fw = { result: cleared ? 'ok' : 'reload_failed', code: cleared ? 0 : 1, time: time() };
	write_atomic(`${RUN}/firewall.json`, sprintf('%.J\n', fw), 0o644);
	let status_out = {
		version: 1,
		time: now,
		result: 'stopped',
		enabled: cfg.globals.enabled == '1',
		killswitch_enabled: cfg.killswitch.enabled == '1',
		killswitch_mode: cfg.killswitch.mode || 'per_service',
		active_profile: cfg.profile.id,
		patterns_total: 0,
		allowed_total: 0,
		core_changed: false,
		servers_changed: false,
		dnscrypt_reload,
		rules: prev_status?.rules ?? [],
		warnings: prev_status?.warnings ?? [],
		errors
	};
	write_atomic(`${RUN}/status.json`, sprintf('%.J\n', status_out), 0o644);
	exit(cleared ? 0 : 1);
}

// 1. Detect router DNS & collect node allowlist
let dns_info = st_mod.dns.detect();
let listen = dns_info.direct_dns || { host: '127.0.0.1', port: 53, source: 'dnsmasq' };
let allowed_list = [];
let allowed_set = {};
let allowed_pairs = [];
for (let n in cfg.nodes) {
	if (n.enabled != '1') continue;
	let h = lc(core_mod.effective_node_host(n));
	if (match_mod.is_domain(h) && !allowed_set[h]) {
		allowed_set[h] = true;
		push(allowed_list, `=${h}`);
		push(allowed_pairs, `=${h}\t${n.name || n.id}`);
	}
}
sort(allowed_list);
sort(allowed_pairs);

// 2. Process rules, remote rule lists & expand geosite tags (skipped during early boot)
let asset_dir = cfg.globals.v2ray_asset_dir || '/usr/share/v2ray';
let active_prof_id = cfg.profile.id || '';
let needed_list_ids = {};
for (let r in (cfg.rules || [])) {
	if (r.enabled != '1') continue;
	if (r.profile && r.profile != '' && r.profile != active_prof_id) continue;
	let rls = (type(r.remote_list) == 'array') ? r.remote_list : (r.remote_list ? [ r.remote_list ] : []);
	for (let lid in rls)
		needed_list_ids[lid] = true;
}
if (cfg.zapret.enabled == '1') {
	let zls = (type(cfg.zapret.exclude_list) == 'array') ? cfg.zapret.exclude_list : (cfg.zapret.exclude_list ? [ cfg.zapret.exclude_list ] : []);
	for (let lid in zls)
		needed_list_ids[lid] = true;
}
let list_entries_map = {};
let list_name_map = {};
for (let rl in (cfg.rule_lists || [])) {
	list_name_map[rl.id] = rl.name || rl.id;
	if (rl.enabled != '0' && needed_list_ids[rl.id])
		list_entries_map[rl.id] = st_mod.read_rule_list_entries(rl.id);
}
let blocked_map = {};
let pattern_files = {};
let blocked_entries = [];
let direct_exc_candidates = [];
let rule_summaries = [];
let fakedns_rules_for_check = [];
let rule_idx = 0;

function each_parent_suffix(dom, cb) {
	let s = dom;
	while (s && s != '') {
		cb(s);
		let dot = index(s, '.');
		if (dot < 0) break;
		s = substr(s, dot + 1);
	}
}

// Pre-extract all geosite:<tag> domains used by enabled rules in the ACTIVE profile in one pass
let needed_geosite_tags = [];
let seen_geosite_tag = {};
let unknown_geosite_tags = {};
if (!opts.boot) {
	for (let r in cfg.rules) {
		if (r.enabled != '1') continue;
		if (r.profile && r.profile != '' && r.profile != active_prof_id) continue;
		let entries = (type(r.entry) == 'array') ? r.entry : (r.entry ? [ r.entry ] : []);
		for (let raw in entries) {
			let c = match_mod.classify(raw);
			if (c.kind == 'geosite' && c.tag && !seen_geosite_tag[lc(c.tag)]) {
				seen_geosite_tag[lc(c.tag)] = true;
				push(needed_geosite_tags, lc(c.tag));
			}
		}
	}
}
let native_geosite_res = length(needed_geosite_tags)
	? geo_mod.extract_geosite_domains(`${asset_dir}/geosite.dat`, needed_geosite_tags)
	: { ok: true, tags: {} };
let native_geosite_map = native_geosite_res.ok ? native_geosite_res.tags : null;

for (let r in cfg.rules) {
	rule_idx++;
	let in_active_profile = (!r.profile || r.profile == '' || r.profile == active_prof_id);
	let inline_entries = (type(r.entry) == 'array') ? r.entry : (r.entry ? [ r.entry ] : []);
	let rlists = (type(r.remote_list) == 'array') ? r.remote_list : (r.remote_list ? [ r.remote_list ] : []);
	let total_entries = length(inline_entries);
	for (let lid in rlists) {
		let lents = list_entries_map[lid];
		if (type(lents) == 'array')
			total_entries += length(lents);
	}
	let ks_on = (r.kill_switch == '1');
	let enabled = (r.enabled == '1');
	let r_pats = {};
	let rejected = 0;
	let tags = [];
	let has_cidr_or_geoip = false;

	if (enabled && in_active_profile) {
		for (let raw in inline_entries) {
			let c = match_mod.classify(raw);
			if (c.kind == 'skip') continue;
			if (c.kind == 'error') {
				rejected++;
				push(warnings, { rule_id: r.id, code: 'entry_rejected', params: { rule: r.name || r.id, entry: raw, reason: c.reason }, message: `Rule "${r.name || r.id}": entry "${raw}" skipped: ${c.reason}` });
				continue;
			}
			if (c.kind == 'cidr' || c.kind == 'geoip') {
				has_cidr_or_geoip = true;
				continue;
			}
			if (c.kind == 'geosite') {
				push(tags, c.tag);
				if (!opts.boot) {
					let exp = expand_geosite(c.tag, asset_dir, errors, warnings, native_geosite_map, ks_on, r.id, unknown_geosite_tags);
					if (exp != null) {
						for (let p in exp)
							r_pats[p] ??= `geosite:${c.tag}`;
					}
				}
				continue;
			}
			if (c.dnscrypt)
				r_pats[c.dnscrypt] ??= 'entry';
		}
		// Fast-path pre-normalized remote rule lists (ip:, domain:, full:) without per-line regex overhead
		for (let lid in rlists) {
			let lents = list_entries_map[lid];
			if (type(lents) != 'array') continue;
			for (let le in lents) {
				if (substr(le, 0, 3) == 'ip:') {
					has_cidr_or_geoip = true;
					continue;
				}
				if (substr(le, 0, 7) == 'domain:') {
					let dom = lc(substr(le, 7));
					if (dom != '') r_pats[dom] ??= 'entry';
					continue;
				}
				if (substr(le, 0, 5) == 'full:') {
					let dom = lc(substr(le, 5));
					if (dom != '') r_pats[`=${dom}`] ??= 'entry';
					continue;
				}
				let c = match_mod.classify(le);
				if (c.kind == 'skip') continue;
				if (c.kind == 'cidr' || c.kind == 'geoip') {
					has_cidr_or_geoip = true;
					continue;
				}
				if (c.dnscrypt)
					r_pats[c.dnscrypt] ??= 'entry';
			}
		}
	}

	let pat_keys = sort(keys(r_pats));
	if (enabled && ks_on && in_active_profile) {
		for (let p in pat_keys) {
			if (!blocked_map[p]) {
				blocked_map[p] = true;
				push(blocked_entries, { pat: p, idx: rule_idx });
			}
		}
	}
	else if (enabled && in_active_profile && (r.action == 'direct' || r.action == 'zapret') && length(pat_keys)) {
		for (let p in pat_keys)
			push(direct_exc_candidates, { pat: p, label: r.name || r.id, idx: rule_idx });
	}

	// Write per-rule pattern file for domain tracer & LuCI inspection
	if (match_mod.is_section(r.id) && in_active_profile) {
		let lines = map(pat_keys, (p) => `${p}\t${r_pats[p]}`);
		pattern_files[`${RUN}/patterns/${r.id}.txt`] = length(lines) ? (join('\n', lines) + '\n') : '';
	}

	if (enabled && in_active_profile && r.fakedns == '1' && length(pat_keys)) {
		push(fakedns_rules_for_check, {
			id: r.id,
			name: r.name || r.id,
			action: r.action || 'proxy',
			node: r.node || '',
			kill_switch: ks_on,
			fakedns: true,
			patterns: map(pat_keys, (p) => [ p, r_pats[p] ])
		});
	}

	// Compute rule state
	let state = 'active';
	if (!enabled)
		state = 'disabled';
	else if (!in_active_profile)
		state = 'inactive';
	else if (ks_on && r.action == 'direct') {
		state = 'always_blocked';
		push(warnings, { rule_id: r.id, code: 'direct_killswitch', params: { rule: r.name || r.id }, message: `Rule "${r.name || r.id}" has kill_switch=1 with action=direct: it is blocked even while proxy is running.` });
	}
	else if (length(pat_keys) == 0 && !has_cidr_or_geoip)
		state = rejected > 0 ? 'skipped' : 'empty';
	else if (ks_on)
		state = 'protected';

	push(rule_summaries, {
		id: r.id,
		name: r.name || r.id,
		enabled,
		profile: r.profile || '',
		action: r.action || 'proxy',
		node: r.node || '',
		kill_switch: ks_on,
		fakedns: r.fakedns == '1',
		entries: total_entries,
		patterns: length(pat_keys),
		rejected,
		tags,
		state
	});
}

// Warn if any blocked pattern matches an allowed proxy node hostname
let blocked_list = (cfg.killswitch.enabled == '1') ? sort(keys(blocked_map)) : [];
if (cfg.killswitch.enabled != '1') {
	allowed_list = [];
	allowed_set = {};
	allowed_pairs = [];
}
if (length(allowed_list) && length(blocked_list)) {
	let blk_idx = match_mod.pattern_index(blocked_list);
	for (let n in cfg.nodes) {
		let h = lc(core_mod.effective_node_host(n));
		if (!match_mod.is_domain(h)) continue;
		let hits = match_mod.index_hits(blk_idx, h, true);
		if (length(hits))
			push(warnings, { rule_id: null, code: 'node_match', params: { node: n.name || n.id, pattern: blocked_list[hits[0]] }, message: `Node "${n.name || n.id}" matches kill-switch pattern "${blocked_list[hits[0]]}"; automatically exempted via allowed_names.` });
	}
}

// 3. Write dnscrypt lists (skip overwrite on boot so cached lists survive)
// O(N + M) hash-indexed check: only add a direct/zapret pattern to allowed-names.txt if:
//   1. It is shadowed by a LOWER-priority kill_switch=1 rule, AND
//   2. It does NOT cover any HIGHER-priority kill_switch=1 pattern, AND
//   3. No HIGHER-priority kill_switch=1 pattern already covers or overlaps it.
if (cfg.killswitch.enabled == '1' && length(direct_exc_candidates) && length(blocked_entries)) {
	let ks_exact_min = {};
	let ks_exact_max = {};
	let ks_suffix_min = {};
	let ks_suffix_max = {};
	let ks_desc_min = {};
	let ks_globs = [];
	let earliest_glob_idx = 999999999;

	for (let b in blocked_entries) {
		let p = b.pat;
		let idx = b.idx;
		let is_ex = (substr(p, 0, 1) == '=');
		let dom = is_ex ? substr(p, 1) : replace(p, /^\*\./, '');
		if (!is_ex && match(dom, /[*?\[]/)) {
			let fn = match_mod.matcher(p);
			if (fn) {
				push(ks_globs, { fn, idx });
				if (idx < earliest_glob_idx) earliest_glob_idx = idx;
			}
			continue;
		}
		if (is_ex) {
			if (ks_exact_min[dom] == null || idx < ks_exact_min[dom]) ks_exact_min[dom] = idx;
			if (ks_exact_max[dom] == null || idx > ks_exact_max[dom]) ks_exact_max[dom] = idx;
		}
		else {
			if (ks_suffix_min[dom] == null || idx < ks_suffix_min[dom]) ks_suffix_min[dom] = idx;
			if (ks_suffix_max[dom] == null || idx > ks_suffix_max[dom]) ks_suffix_max[dom] = idx;
		}
		each_parent_suffix(dom, (suf) => {
			if (ks_desc_min[suf] == null || idx < ks_desc_min[suf])
				ks_desc_min[suf] = idx;
		});
	}

	for (let c in direct_exc_candidates) {
		let p = c.pat;
		let cidx = c.idx;
		if (allowed_set[p]) continue;

		let is_ex = (substr(p, 0, 1) == '=');
		let dom = is_ex ? substr(p, 1) : replace(p, /^\*\./, '');
		// Never add wildcard/glob direct patterns into allowed-names.txt
		if (!is_ex && match(dom, /[*?\[]/)) continue;

		// 1. Reject if any earlier kill_switch glob/keyword could overlap this direct pattern
		if (!is_ex && earliest_glob_idx < cidx) continue;
		let conflict = false;
		if (is_ex && earliest_glob_idx < cidx) {
			for (let g in ks_globs) {
				if (g.idx < cidx && g.fn(dom)) { conflict = true; break; }
			}
			if (conflict) continue;
		}

		// 2. Reject if this direct pattern covers an earlier kill_switch pattern
		if (is_ex) {
			if (ks_exact_min[dom] != null && ks_exact_min[dom] < cidx) continue;
		}
		else {
			if (ks_desc_min[dom] != null && ks_desc_min[dom] < cidx) continue;
		}

		// 3. Reject if an earlier kill_switch suffix already covers this direct pattern,
		//    and check whether a later kill_switch suffix/exact/glob shadows it.
		let shadowed_later = (is_ex && ks_exact_max[dom] != null && ks_exact_max[dom] > cidx);
		each_parent_suffix(dom, (suf) => {
			if (ks_suffix_min[suf] != null && ks_suffix_min[suf] < cidx)
				conflict = true;
			if (ks_suffix_max[suf] != null && ks_suffix_max[suf] > cidx)
				shadowed_later = true;
		});
		if (conflict) continue;

		if (!shadowed_later && length(ks_globs)) {
			for (let g in ks_globs) {
				if (g.idx > cidx && g.fn(dom)) { shadowed_later = true; break; }
			}
		}
		if (shadowed_later) {
			allowed_set[p] = true;
			push(allowed_list, p);
			push(allowed_pairs, `${p}\t${c.label}`);
		}
	}
}
sort(allowed_list);
sort(allowed_pairs);
let dnscrypt_reload = null;
let lists_changed = false;
let NAME_LISTS = [ `${DIR}/blocked-names.txt`, `${DIR}/allowed-names.txt` ];
let old_name_lists = map(NAME_LISTS, (f) => fs.readfile(f) || '');
let list_lines = (txt) => filter(split(txt, '\n'), (l) => trim(l) != '');
let publish_name_lists = (blocked, allowed) => {
	let before = list_lines(fs.readfile(NAME_LISTS[0]) || '');
	let w_blk = write_atomic(NAME_LISTS[0], length(blocked) ? (join('\n', blocked) + '\n') : '', 0o644);
	let w_alw = write_atomic(NAME_LISTS[1], length(allowed) ? (join('\n', allowed) + '\n') : '', 0o644);
	let changed = w_blk.changed || w_alw.changed;
	lists_changed = lists_changed || changed;
	if (!opts.no_signal && changed) {
		let allow_map = {};
		for (let l in allowed) allow_map[l] = true;
		dnscrypt_reload = sighup_dnscrypt(before, blocked, allow_map, warnings, dns_info.dnscrypt.running);
	}
};
let list_text = (l) => length(l) ? (join('\n', l) + '\n') : '';

// A config is accepted as a whole: core, bridge, servers, TProxy table, guard, fw4 includes and name
// lists. If any check fails, nothing of it is published and the last accepted config keeps working.
// Exceptions are parts that work on their own: an inbound server with an error is skipped, and zapret2
// keeps following UCI.
// accepted.json describes that config. accepted-guard.json survives a reboot and holds what is needed to
// build its guard again, because UCI may hold a rejected config by then. The protected CIDRs and the
// name lists of the accepted config are in /etc/breakfree too.
let ACCEPTED = `${RUN}/accepted.json`;
let SAVED_GUARD = `${DIR}/accepted-guard.json`;
// The exported text includes changes that are set but not committed, like the config loaded above. After
// a reboot only the committed part is left, and then the hash differs.
let uci_text = run_sh('uci -q export breakfree');
let uci_hash = match(run_sh('uci -q export breakfree | sha256sum').out, /^([0-9a-f]{64}) /)?.[1] || '';
if (!opts.guard_only && !opts.boot && (uci_text.code != 0 || index(uci_text.out, `config globals 'main'`) < 0))
	push(core_errors, 'cannot read /etc/config/breakfree: the file is missing or has a syntax error');
let saved = st_mod.read_json(SAVED_GUARD);
if (type(saved?.cfg?.killswitch) != 'object') saved = null;
// After a reboot, or a reinstall from a backup, only the saved description is left
let accepted = st_mod.read_json(ACCEPTED) ?? (saved ? {
	config: saved.config,
	killswitch_enabled: !!saved.killswitch_enabled,
	killswitch_mode: saved.killswitch_mode,
	tproxy_port: saved.tproxy_port
} : null);
// A guard-only run (crash, stop, releasing the strict gate) never reads settings: only a full run may
// accept a config, downloaded lists included
let keep_accepted = opts.guard_only && !opts.boot && accepted != null
	&& (!!saved || !!fs.stat(st_mod.NFT_GUARD));
let on_accept = [];
let later = (fn, ...args) => push(on_accept, [ fn, args ]);

// The host of a new node may be on the blocklist in use, but its address is needed to check the config.
// Exempt only such hosts for now; the new lists are published once the config is accepted.
let node_hosts_exempted = false;
let exempt_new_nodes = (nodes) => {
	let blocked = list_lines(old_name_lists[0]);
	let allowed = list_lines(old_name_lists[1]);
	if (opts.no_signal || cfg.killswitch.enabled != '1' || !length(blocked)) return;
	let idx = match_mod.pattern_index(blocked);
	let extra = filter(uniq(map(nodes, (n) => `=${lc(n.address || '')}`)), (p) => match_mod.is_domain(substr(p, 1))
		&& !(p in allowed) && length(match_mod.index_hits(idx, substr(p, 1), true)));
	if (!length(extra)) return;
	node_hosts_exempted = true;
	publish_name_lists(blocked, [ ...allowed, ...extra ]);
};

// 4. Generate & validate proxy core JSON + TProxy nftables + inbound servers + zapret2
let caps = core_mod.detect_cores();
let lan_ifaces = st_mod.fw4_zone_ifaces('lan');
let wan_ifaces = st_mod.fw4_zone_ifaces('wan');
let core_name = null;
let core_changed = false;
let core_valid = false;
let bridge_core = null;
let bridge_changed = false;
let bridge_nodes = [];
let servers_changed = false;
let awg_changed = false;
let server_statuses = [];
let valid_srv_ids = {};
let fail_closed_acl_ids = {};
let zapret_status = { enabled: cfg.zapret.enabled == '1', ok: true, excluded_nodes: 0 };
let live_procs = st_mod.processes();
let router_ips = collect_router_ips(lan_ifaces);

// Collect local LAN suffix so dns-in routes *.lan / *.<domain> to dnsmasq (:53).
// Bare single-label hostnames are matched via regex in core.uc (no DHCP lease baking into core.json).
let lan_suffixes = [];
{
	let d_res = run_sh('uci -q get dhcp.@dnsmasq[0].domain 2>/dev/null || true');
	let d_dom = lc(trim(d_res.out || ''));
	if (d_dom != '' && match_mod.is_domain(d_dom))
		push(lan_suffixes, d_dom);
}

let expand_geosite_sb = (tag) => {
	let nat = native_geosite_map ? native_geosite_map[lc(tag)] : null;
	if (nat && nat.found) {
		return {
			domain: nat.domain || [],
			domain_suffix: nat.domain_suffix || [],
			domain_keyword: nat.domain_keyword || []
		};
	}
	return null;
};

// Always compute fail-closed device ACLs (even during --guard-only / --boot) so fw4
// never drops block rules for proxy-targeted devices whose destination is missing/disabled.
let enabled_nodes = filter(cfg.nodes, (n) => n.enabled == '1');
let node_map = {};
for (let n in enabled_nodes)
	node_map[n.id] = n;
let bal_has_live_member = (b) => {
	let mems = (type(b.member) == 'array') ? b.member : ((type(b.member) == 'string' && b.member != '') ? [ b.member ] : []);
	for (let m in mems) {
		if (core_mod.parse_iface_dest(m)) return true;
		if (node_map[m] != null) return true;
	}
	return false;
};
let bal_map = {};
for (let b in (cfg.balancers || []))
	if (b.enabled != '0' && bal_has_live_member(b))
		bal_map[b.id] = b;
let dest_valid = (d) => {
	if (!d || d == '') return false;
	if (core_mod.parse_iface_dest(d)) return true;
	let bid = core_mod.parse_bal_dest(d);
	if (bid) return bal_map[bid] != null;
	return node_map[d] != null;
};
// Surface subscription & dynamic balancer filter warnings during generation
for (let sub in (cfg.subscriptions || [])) {
	if (sub._filter_stats?.filter_error) {
		push(warnings, {
			code: 'sub_filter_invalid',
			subscription: sub.id,
			message: `Subscription "${sub.name || sub.id}" has an invalid filter (${sub._filter_stats.filter_error}); matching 0 nodes.`
		});
	}
}
for (let b in (cfg.balancers || [])) {
	if (b.enabled == '0' || !b._dyn) continue;
	if (b._dyn.filter_error) {
		push(warnings, {
			code: 'balancer_filter_invalid',
			balancer: b.id,
			message: `Balancer "${b.name || b.id}" has an invalid subscription filter (${b._dyn.filter_error}); matching 0 subscription nodes.`
		});
	}
	if (length(b._dyn.missing_subs || [])) {
		push(warnings, {
			code: 'balancer_sub_missing',
			balancer: b.id,
			message: `Balancer "${b.name || b.id}" references missing subscription(s): ${join(', ', b._dyn.missing_subs)}.`
		});
	}
	if (b._dyn.truncated) {
		push(warnings, {
			code: 'balancer_truncated',
			balancer: b.id,
			message: `Balancer "${b.name || b.id}" matched ${b._dyn.matched} subscription nodes, capped at ${b._dyn.used}.`
		});
	}
}
let def_node_ok = dest_valid(cfg.profile.default_node);
for (let a in (cfg.acls || [])) {
	if (a.enabled != '1' || a.action != 'proxy') continue;
	if ((a.node && a.node != '' && !dest_valid(a.node)) || ((!a.node || a.node == '') && !def_node_ok))
		fail_closed_acl_ids[a.id] = true;
}

if (!opts.guard_only && !opts.boot) {
	// Plan active nodes first so DNS resolution for TProxy bypass and Zapret2 exclusion
	// only resolves active/used nodes + manual nodes (never hundreds of unused subscription entries).
	let acl_ips_map = st_mod.resolve_acl_ips(cfg.acls);
	let plan = core_mod.plan_engines(cfg.globals.core || 'auto', cfg, caps);
	core_name = plan.main_core;

	// AmneziaWG tunnels. Each node gets the address of its tunnel here, before any core config is made.
	let tunnels = awg_mod.needed_nodes(cfg, cfg.globals.enabled == '1' ? plan.active_nodes : [], core_mod);
	if (length(tunnels) && !awg_mod.installed()) {
		push(warnings, {
			code: 'missing_awg',
			nodes: map(tunnels, (n) => n.id),
			message: 'Install AmneziaWG support (breakfree-awg) to use the AmneziaWG nodes of this profile'
		});
		push(core_errors, 'AmneziaWG support (breakfree-awg) is not installed, but active nodes need it');
	}
	else {
		for (let n in tunnels) {
			let chk = awg_mod.check(n);
			if (!chk.ok) push(core_errors, `Node "${n.name || n.id}": ${chk.error}`);
		}
		let wanted = {};
		let reserved = {};
		for (let p in [ cfg.globals.tproxy_port || 12345, cfg.globals.dns_port || 1053, cfg.globals.socks_port || 1080, listen.port ])
			reserved[+p] = true;
		for (let s in cfg.servers) reserved[+s.port] = true;
		for (let p in split(trim(fs.readfile(`${RUN}/tproxy-udp.ports`) || ''), ' ')) reserved[+p] = true;
		for (let f in awg_mod.plan(tunnels, listen, reserved)) {
			wanted[f.id] = true;
			if (fs.readfile(`${RUN}/awg/${f.id}.running`) != f.text || !live_procs.awg[f.id])
				awg_changed = true;
			later(stage_file, f.path, f.text, 0o600);
		}
		for (let id in live_procs.awg)
			if (!wanted[id]) awg_changed = true;
		for (let fname in (fs.lsdir(`${RUN}/awg`) || [])) {
			let m = match(fname, /^([A-Za-z0-9_]+)\.(json|running|status)$/);
			if (m && !wanted[m[1]]) {
				later(remove_file, `${RUN}/awg/${fname}`);
				awg_changed = true;
			}
		}
		// What worked for nodes that were deleted since
		for (let fname in (fs.lsdir(`${DIR}/awg`) || []))
			if (!node_map[replace(fname, /\.json.*$/, '')]) later(remove_file, `${DIR}/awg/${fname}`);
	}

	let active_node_set = {};
	for (let nid in (plan.active_nodes || [])) {
		active_node_set[nid] = true;
		let cur = node_map[nid];
		let seen_d = {};
		while (cur && cur.detour && cur.detour != '' && node_map[cur.detour] && !seen_d[cur.detour]) {
			seen_d[cur.detour] = true;
			active_node_set[cur.detour] = true;
			cur = node_map[cur.detour];
		}
	}
	let nodes_to_resolve = filter(cfg.nodes, (n) => {
		if (n.enabled != '1') return false;
		if (active_node_set[n.id]) return true;
		return !n.subscription || n.subscription == '';
	});
	let nodes_for_ips = map(nodes_to_resolve, (n) => ({ ...n, address: core_mod.effective_node_host(n) }));
	let node_ips = null;
	let resolve_node_ips = () => {
		if (node_ips) return;
		node_ips = zapret_mod.collect_node_ips(nodes_for_ips, match_mod, listen);
		write_atomic(zapret_mod.NODES_EXCLUDE, node_ips.file_content, 0o644);
		zapret_status.excluded_nodes = length(node_ips.v4) + length(node_ips.v6);
	};
	if (cfg.globals.enabled == '1') {
		if (!core_name) {
			push(core_errors, 'No compatible proxy core installed (install xray-core or sing-box)');
		}
		else if (plan.bridge_core && plan.missing_bridge_core) {
			push(warnings, {
				code: 'missing_bridge_core',
				core: plan.bridge_core,
				count: length(plan.bridge_active_nodes),
				nodes: plan.bridge_active_nodes,
				message: `Install ${plan.bridge_core} to use ${length(plan.bridge_active_nodes)} node(s) in this profile`
			});
			push(core_errors, `Missing ${plan.bridge_core} binary required for ${length(plan.bridge_active_nodes)} active node(s) via engine bridge`);
		}
		else {
			let bridge_map = {};
			let staged_bridge = null;
			let bjson_txt = null;
			let bridge_ok = true;

			if (plan.bridge_core && length(plan.bridge_active_nodes) > 0) {
				let creds = get_or_create_bridge_secret();
				for (let nid in plan.bridge_active_nodes)
					bridge_map[nid] = { port: plan.bridge_ports[nid], user: creds.user, pass: creds.pass };

				let bgen = core_mod.generate_bridge_config(plan.bridge_core, cfg, plan, creds, listen, caps);
				if (bgen.error) {
					bridge_ok = false;
					push(core_errors, bgen.error);
				}
				else {
					let b_naive_err = false;
					let b_json_err = false;
					for (let bw in (bgen.warnings || [])) {
						if (bw.code == 'invalid_custom_json') {
							b_json_err = true;
							push(core_errors, bw.message);
						}
						else {
							if (bw.code == 'naive_unsupported') b_naive_err = true;
							push(warnings, bw);
						}
					}
					if (b_naive_err) {
						bridge_ok = false;
						push(core_errors, 'Active sing-box binary lacks with_naive_outbound build tag; refusing to launch invalid naive bridge config');
					}
					else if (b_json_err) {
						bridge_ok = false;
					}
					else {
						bjson_txt = sprintf('%.J\n', bgen.config);
						let prev_bjson = fs.readfile(`${RUN}/bridge.json`);
						let prev_bcore_chk = trim(fs.readfile(`${RUN}/bridge.name`) || '');
						let skip_bval = !opts.force_core && prev_status?.result != 'failed' && prev_bcore_chk == plan.bridge_core && prev_bjson == bjson_txt;
						staged_bridge = `${RUN}/.bridge.${PID}.tmp.json`;
						if (!write_secret_file(staged_bridge, bjson_txt)) {
							bridge_ok = false;
							push(core_errors, 'not enough space in /var/run for the engine bridge config');
						}
						if (!skip_bval) {
							let bval_cmd = (plan.bridge_core == 'xray')
								? `XRAY_LOCATION_ASSET=${st_mod.shell_quote(asset_dir)} ${st_mod.shell_quote(caps.xray.bin)} run -test -config ${st_mod.shell_quote(staged_bridge)}`
								: `${st_mod.shell_quote(caps['sing-box'].bin)} check -c ${st_mod.shell_quote(staged_bridge)}`;
							let bvr = run_sh(bval_cmd);
							if (bvr.code != 0) {
								fs.unlink(staged_bridge);
								staged_bridge = null;
								bridge_ok = false;
								push(core_errors, `${plan.bridge_core} bridge validation failed: ${scrub_err(bvr.out, cfg)}`);
							}
						}
					}
				}
			}

			// Extract geoip:<tag> CIDRs once from geoip.dat for active rules (used by both
			// nftables all-port @capture_v4/@capture_v6 and sing-box native geoip expansion).
			// A direct or block geoip rule also matters for UDP steering if a later decision differs from it.
			let steer_geoip = {};
			let next_act = cfg.profile?.default_action || 'direct';
			for (let i = length(cfg.rules || []) - 1; i >= 0 && cfg.globals.udp_tproxy == '1'; i--) {
				let r = cfg.rules[i];
				if (r.enabled != '1' || (r.profile && r.profile != '' && r.profile != active_prof_id)) continue;
				let act = (r.action == 'zapret') ? 'direct' : r.action;
				if (next_act != act) {
					steer_geoip[r.id] = true;
					next_act = 'mixed';
				}
			}
			let needed_geoip_tags = [];
			let seen_geoip_tag = {};
			for (let r in (cfg.rules || [])) {
				if (r.enabled != '1') continue;
				if (r.profile && r.profile != '' && r.profile != active_prof_id) continue;
				if (r.action != 'proxy' && r.action != 'block' && core_name != 'sing-box' && !steer_geoip[r.id]) continue;
				let entries = (type(r.entry) == 'array') ? r.entry : (r.entry ? [ r.entry ] : []);
				for (let e in entries) {
					let c = match_mod.classify(e);
					if (c.kind == 'geoip' && c.tag && !seen_geoip_tag[c.tag]) {
						seen_geoip_tag[c.tag] = true;
						push(needed_geoip_tags, c.tag);
					}
				}
			}
			let geoip_res = length(needed_geoip_tags)
				? geo_mod.extract_geoip_cidrs(`${asset_dir}/geoip.dat`, needed_geoip_tags, geo_mod.MAX_GEOIP_CAPTURE)
				: { ok: true, tags: {} };
			let expand_geoip_tag = (tag) => geoip_res.tags[lc(tag || '')] || null;

			let udp_steer = null;
			let core_hash = '';
			let commit_core = null; // moves the staged files in place once the nft table is valid too
			let mac_acls = filter(cfg.acls || [], (a) => a.enabled == '1' && a.action == 'proxy' && a.match_type == 'mac');
			let extra_ports = pick_extra_tproxy_ports(cfg, listen, live_procs, mac_acls);
			if (extra_ports) {
				cfg.globals.tproxy_udp_proxy_port = extra_ports[0];
				cfg.globals.tproxy_udp_block_port = extra_ports[1];
				cfg.globals.tproxy_udp_fake_port = extra_ports[2];
				cfg.globals.tproxy_acl_ports = {};
				for (let i = 0; i < length(mac_acls); i++)
					cfg.globals.tproxy_acl_ports[mac_acls[i].id] = extra_ports[3 + i];
				later(stage_file, `${RUN}/tproxy-udp.ports`, `${+(cfg.globals.tproxy_port || 12345)} ${join(' ', extra_ports)}\n`, 0o644);
			}
			else {
				bridge_ok = false;
				push(core_errors, 'No free ports for the extra transparent proxy listeners; change Transparent proxy port');
			}

			if (bridge_ok) {
				let gen_opts = {
					lan_suffixes,
					expand_geosite: expand_geosite_sb,
					expand_geoip: expand_geoip_tag,
					unknown_geosite_tags,
					bridge_map, list_entries_map, caps
				};
				let gen = (core_name == 'xray')
					? core_mod.generate_xray(cfg, match_mod, listen, acl_ips_map, gen_opts)
					: core_mod.generate_singbox(cfg, match_mod, listen, caps, acl_ips_map, gen_opts);
				if (cfg.globals.udp_tproxy == '1')
					udp_steer = core_mod.udp_steer_classes(core_name, gen.config, expand_geoip_tag);
				for (let w in gen.warnings) {
					if (w.code == 'invalid_custom_json')
						push(core_errors, w.message);
					else
						push(warnings, w);
				}

				let has_naive_err = length(filter(gen.warnings, (w) => w.code == 'naive_unsupported')) > 0;
				let has_json_err = length(filter(gen.warnings, (w) => w.code == 'invalid_custom_json')) > 0;
				let json_txt = sprintf('%.J\n', gen.config);
				let prev_json_txt = fs.readfile(`${RUN}/core.json`);
				let prev_core_chk = trim(fs.readfile(`${RUN}/core.name`) || '');
				let skip_core_val = !opts.force_core && !has_naive_err && !has_json_err
					&& prev_status?.core_valid == true && prev_status?.result != 'failed'
					&& prev_core_chk == core_name && prev_json_txt == json_txt;
				let staged = `${RUN}/.core.${PID}.tmp.json`;
				let staged_ok = write_secret_file(staged, json_txt);
				if (!staged_ok) push(core_errors, 'not enough space in /var/run for the proxy core config');

				let vr = { code: 0, out: '' };
				if (!skip_core_val && !has_naive_err && !has_json_err) {
					let val_cmd = (core_name == 'xray')
						? `XRAY_LOCATION_ASSET=${st_mod.shell_quote(asset_dir)} ${st_mod.shell_quote(caps.xray.bin)} run -test -config ${st_mod.shell_quote(staged)}`
						: `${st_mod.shell_quote(caps['sing-box'].bin)} check -c ${st_mod.shell_quote(staged)}`;
					vr = run_sh(val_cmd);
				}

				if (has_naive_err) {
					fs.unlink(staged);
					if (staged_bridge) fs.unlink(staged_bridge);
					push(core_errors, 'Active sing-box binary lacks with_naive_outbound build tag; refusing to launch invalid naive config');
				}
				else if (has_json_err) {
					fs.unlink(staged);
					if (staged_bridge) fs.unlink(staged_bridge);
				}
				else if (!staged_ok) {
					if (staged_bridge) fs.unlink(staged_bridge);
				}
				else if (vr.code != 0) {
					fs.unlink(staged);
					if (staged_bridge) fs.unlink(staged_bridge);
					// Generated DNS config needs sing-box 1.12+; OpenWrt 23.05 ships 1.11.
					let sbv = (core_name == 'sing-box') ? match(caps['sing-box'].version || '', /^([0-9]+)\.([0-9]+)/) : null;
					if (sbv && +sbv[1] == 1 && +sbv[2] < 12)
						push(core_errors, `sing-box ${caps['sing-box'].version} is too old: breakfree needs 1.12 or newer. Update it in Settings -> Updates.`);
					else
						push(core_errors, `${core_name} config validation failed: ${scrub_err(vr.out, cfg)}`);
				}
				else {
					core_valid = true;
					// Written by the wrapper of the process, so it is true even if an earlier reload was interrupted
					let run_hash = trim(fs.readfile(`${RUN}/core.running.sha256`) || '');
					let new_hash = sha256_file(staged);
					core_hash = new_hash;
					if (new_hash == '') push(core_errors, 'cannot compute the checksum of the proxy core config');
					let prev_core = trim(fs.readfile(`${RUN}/core.name`) || '');
					let prev_ks_strict = (trim(fs.readfile(`${RUN}/core.running.strict`) || '') == '1');
					let cur_ks_strict = (cfg.killswitch.enabled == '1' && cfg.killswitch.mode == 'strict');
					core_changed = opts.force_core || !live_procs.core || (run_hash != new_hash) || (prev_core != core_name) || (prev_ks_strict != cur_ks_strict);
					commit_core = () => {
						let ok = publish_file(staged, `${RUN}/core.json`);
						ok = stage_file(`${RUN}/core.sha256`, `${new_hash}\n`, 0o644) && ok;
						ok = stage_file(`${RUN}/core.name`, `${core_name}\n`, 0o644) && ok;
						ok = stage_file(`${RUN}/core.bin`, `${caps[core_name].bin}\n`, 0o644) && ok;

						if (staged_bridge && bjson_txt != null) {
							let run_bhash = trim(fs.readfile(`${RUN}/bridge.running.sha256`) || '');
							let new_bhash = sha256_file(staged_bridge);
							let prev_bcore = trim(fs.readfile(`${RUN}/bridge.name`) || '');
							bridge_changed = opts.force_core || !live_procs.bridge || (run_bhash != new_bhash) || (prev_bcore != plan.bridge_core);
							bridge_core = plan.bridge_core;
							bridge_nodes = plan.bridge_active_nodes;
							publish_file(staged_bridge, `${RUN}/bridge.json`);
							ok = stage_file(`${RUN}/bridge.sha256`, `${new_bhash}\n`, 0o644) && ok;
							ok = stage_file(`${RUN}/bridge.name`, `${plan.bridge_core}\n`, 0o644) && ok;
							ok = stage_file(`${RUN}/bridge.bin`, `${caps[plan.bridge_core].bin}\n`, 0o644) && ok;
							ok = stage_file(`${RUN}/bridge.meta.json`, sprintf('%.J\n', {
								core: plan.bridge_core,
								nodes: plan.bridge_active_nodes,
								ports: plan.bridge_ports
							}), 0o644) && ok;
						}
						else {
							if (live_procs.bridge) bridge_changed = true;
							for (let f in BRIDGE_FILES) {
								if (!fs.stat(`${RUN}/${f}`)) continue;
								remove_file(`${RUN}/${f}`);
								bridge_changed = true;
							}
						}
						return ok;
					};
				}
			}

			// Collect explicit IP/CIDR entries, geoip:<tag> subnets, and remote IP lists from active proxy rules
			// so nftables captures all TCP/UDP ports for those subnets without forcing global capture_udp_mode=all,
			// and expand captured TCP/UDP ports with any custom ports explicitly defined in active proxy/block rules.
			let capture_cidrs = { v4: [], v6: [] };
			let capture_ports = { tcp: [], udp: [] };
			let all_ports_captured = (cfg.globals.capture_tcp_mode == 'all' && cfg.globals.capture_udp_mode == 'all');
			let push_cap_cidr = (raw_entry, rule_obj) => {
				let c = (substr(raw_entry, 0, 3) == 'ip:')
					? { kind: 'cidr', value: substr(raw_entry, 3) }
					: match_mod.classify(raw_entry);
				if (c.kind == 'cidr' && c.value) {
					let v = lc(trim(c.value));
					let v6 = (index(v, ':') >= 0);
					if (substr(v, -2) != '/0')
						push(v6 ? capture_cidrs.v6 : capture_cidrs.v4, v);
					else if (!rule_obj?.ports) {
						// Everything on all ports. An nft interval set needs /0 as two halves.
						if (v6) push(capture_cidrs.v6, '::/1', '8000::/1');
						else push(capture_cidrs.v4, '0.0.0.0/1', '128.0.0.0/1');
					}
					return;
				}
				if (c.kind == 'geoip' && c.tag) {
					let g = expand_geoip_tag(c.tag);
					if (g && g.found && !g.too_large) {
						for (let c4 in (g.v4 || [])) push(capture_cidrs.v4, c4);
						for (let c6 in (g.v6 || [])) push(capture_cidrs.v6, c6);
					}
					else if (!all_ports_captured && rule_obj) {
						if (g && g.too_large) {
							push(warnings, {
								code: 'geoip_capture_limit',
								rule: rule_obj.id,
								tag: c.tag,
								message: `Rule "${rule_obj.name || rule_obj.id}" uses geoip:${c.tag} (exceeds ${geo_mod.MAX_GEOIP_CAPTURE} CIDRs for automatic all-port capture); non-web ports will use Settings -> Network capture ports.`
							});
						}
						else if (!geoip_res.ok) {
							push(warnings, {
								code: 'geoip_dat_missing',
								rule: rule_obj.id,
								tag: c.tag,
								message: `Rule "${rule_obj.name || rule_obj.id}" uses geoip:${c.tag}, but geoip.dat is missing; non-web ports will use Settings -> Network capture ports.`
							});
						}
					}
				}
			};
			for (let r in (cfg.rules || [])) {
				if (r.enabled != '1') continue;
				if (r.profile && r.profile != '' && r.profile != active_prof_id) continue;
				if (r.action == 'proxy' || r.action == 'block') {
					let rp = trim(r.ports || '');
					if (rp != '') {
						let rnet = lc(trim(r.network || 'tcp,udp'));
						if (rnet != 'udp') push(capture_ports.tcp, rp);
						if (rnet != 'tcp') push(capture_ports.udp, rp);
					}
				}
				// Block rules need the capture too, otherwise the address stays reachable on other ports
				if (r.action != 'proxy' && r.action != 'block') continue;
				let entries = (type(r.entry) == 'array') ? r.entry : (r.entry ? [ r.entry ] : []);
				for (let e in entries) push_cap_cidr(e, r);
				let rlists = (type(r.remote_list) == 'array') ? r.remote_list : (r.remote_list ? [ r.remote_list ] : []);
				for (let lid in rlists) {
					for (let le in (list_entries_map[lid] || [])) push_cap_cidr(le, null);
				}
			}

			// TProxy nftables generation + syntax validation (skip nft -c -f if byte-identical to last valid table)
			if (commit_core)
				exempt_new_nodes(nodes_for_ips);
			resolve_node_ips();
			let has_k_ipv6 = fs.stat('/proc/net/if_inet6') != null;
			let tproxy_nft = `# core ${core_hash}\n` + nft_mod.render_tproxy_table(cfg, lan_ifaces, node_ips.v4, node_ips.v6, fail_closed_acl_ids, capture_cidrs, capture_ports, has_k_ipv6, udp_steer);
			let prev_tproxy = fs.readfile(`${RUN}/tproxy.nft`);
			if (commit_core && (opts.force_core || prev_status?.result == 'failed' || prev_tproxy != tproxy_nft)) {
				let staged_nft = `${RUN}/.tproxy.nft.${PID}.tmp`;
				let nchk = write_checked(staged_nft, tproxy_nft)
					? run_sh(`nft -c -f ${st_mod.shell_quote(staged_nft)}`)
					: { code: 1, out: 'not enough space in /var/run' };
				if (nchk.code == 0) {
					later(publish_file, staged_nft, `${RUN}/tproxy.nft`);
				}
				else {
					fs.unlink(staged_nft);
					commit_core = null;
					core_valid = false;
					core_changed = false;
					push(core_errors, `tproxy nftables validation failed: ${nchk.out}`);
				}
			}
			if (commit_core)
				later(commit_core);
		}
	}
	resolve_node_ips();

	// Inbound VPN servers generation + port conflict guard + orphan pruning + REALITY dest FakeDNS safety check
	let fakedns_prep = match_mod.prepare({ rules: fakedns_rules_for_check, allowed: [] });
	let active_srv_ids = {};
	let enabled_srv_ids = {};
	for (let s in cfg.servers)
		if (s.enabled == '1') enabled_srv_ids[s.id] = true;
	let claimed_srv_ports = {};
	for (let srv in cfg.servers) {
		if (srv.enabled != '1') {
			if (fs.stat(`${RUN}/servers/${srv.id}.json`)) {
				later(remove_file, `${RUN}/servers/${srv.id}.json`);
				later(remove_file, `${RUN}/servers/${srv.id}.bin`);
				servers_changed = true;
			}
			push(server_statuses, { id: srv.id, name: srv.name || srv.id, protocol: srv.protocol, port: +srv.port, enabled: false, valid: true });
			continue;
		}
		active_srv_ids[srv.id] = true;

		let conflict = find_port_conflict(srv.port, srv.protocol, srv.id, live_procs, claimed_srv_ports, enabled_srv_ids);
		if (conflict) {
			if (fs.stat(`${RUN}/servers/${srv.id}.json`)) {
				later(remove_file, `${RUN}/servers/${srv.id}.json`);
				later(remove_file, `${RUN}/servers/${srv.id}.bin`);
				servers_changed = true;
			}
			let cerr = `Port ${srv.port} is already in use by ${conflict}; server skipped and WAN port NOT opened`;
			push(server_errors, `Server "${srv.name || srv.id}": ${cerr}`);
			push(server_statuses, { id: srv.id, name: srv.name || srv.id, protocol: srv.protocol, port: +srv.port, enabled: true, valid: false, error: cerr });
			continue;
		}

		let rw = srv_mod.check_reality_dest(srv, fakedns_prep, match_mod);
		if (rw)
			push(warnings, rw);

		let sg = srv_mod.generate_server(srv, cfg.users, caps, {
			core_mod,
			node_map,
			bal_map,
			dnscrypt_listen: listen,
			router_ips,
			socks_port: +(cfg.globals.socks_port || 1080)
		});
		if (sg.error) {
			push(server_errors, `Server "${srv.name || srv.id}": ${sg.error}`);
			push(server_statuses, { id: srv.id, name: srv.name || srv.id, protocol: srv.protocol, port: +srv.port, enabled: true, valid: false, error: sg.error });
			continue;
		}
		let srv_json_err = false;
		for (let sw in (sg.warnings || [])) {
			if (sw.code == 'invalid_custom_json') {
				push(server_errors, sw.message);
				srv_json_err = true;
			}
			else {
				push(warnings, sw);
			}
		}
		if (srv_json_err) {
			push(server_statuses, { id: srv.id, name: srv.name || srv.id, protocol: srv.protocol, port: +srv.port, core: sg.core, enabled: true, valid: false, error: 'invalid custom JSON' });
			continue;
		}

		let stxt = sprintf('%.J\n', sg.config);
		let old_stxt = fs.readfile(`${RUN}/servers/${srv.id}.json`);
		let old_sbin = trim(fs.readfile(`${RUN}/servers/${srv.id}.bin`) || '');
		let skip_srv_val = !opts.force_core && old_stxt == stxt && old_sbin == caps[sg.core].bin;
		let stmp = `${RUN}/servers/.${srv.id}.${PID}.tmp.json`;
		let svr = { code: 0, out: '' };
		if (!skip_srv_val) {
			write_secret_file(stmp, stxt);
			let sv_cmd = (sg.core == 'xray')
				? `XRAY_LOCATION_ASSET=${st_mod.shell_quote(asset_dir)} ${st_mod.shell_quote(caps.xray.bin)} run -test -config ${st_mod.shell_quote(stmp)}`
				: `${st_mod.shell_quote(caps['sing-box'].bin)} check -c ${st_mod.shell_quote(stmp)}`;
			svr = run_sh(sv_cmd);
		}
		if (svr.code != 0) {
			fs.unlink(stmp);
			let serr = scrub_err(svr.out, cfg);
			push(server_errors, `Server "${srv.name || srv.id}" validation failed: ${serr}`);
			push(server_statuses, { id: srv.id, name: srv.name || srv.id, protocol: srv.protocol, port: +srv.port, core: sg.core, enabled: true, valid: false, error: serr });
		}
		else {
			valid_srv_ids[srv.id] = true;
			let l4s = (srv.protocol == 'hysteria2' || srv.protocol == 'tuic') ? [ 'udp' ]
				: ((srv.protocol == 'shadowsocks' || srv.protocol == 'socks' || srv.protocol == 'mixed') ? [ 'tcp', 'udp' ] : [ 'tcp' ]);
			for (let l4 in l4s) claimed_srv_ports[`${l4}:${+srv.port}`] = srv.name || srv.id;

			let srv_hash = sha256_file(skip_srv_val ? `${RUN}/servers/${srv.id}.json` : stmp);
			if (srv_hash == '' || trim(fs.readfile(`${RUN}/servers/${srv.id}.running`) || '') != srv_hash
				|| old_sbin != caps[sg.core].bin || !live_procs.servers[srv.id]?.running)
				servers_changed = true;
			if (!skip_srv_val) {
				later(publish_file, stmp, `${RUN}/servers/${srv.id}.json`);
			}
			later(stage_file, `${RUN}/servers/${srv.id}.bin`, `${caps[sg.core].bin}\n`, 0o644);
			push(server_statuses, {
				id: srv.id,
				name: srv.name || srv.id,
				protocol: srv.protocol,
				port: +srv.port,
				core: sg.core,
				enabled: true,
				valid: true,
				cert_pin: srv.protocol == 'hysteria2' ? srv_mod.cert_pin_sha256(srv.tls_cert) : null
			});
		}
	}
	// A server that still runs although it must not: its files may be gone since an interrupted reload
	for (let sid, info in (live_procs.servers || {}))
		if (info?.running && !valid_srv_ids[sid]) servers_changed = true;
	// Prune deleted/orphaned server files so procd never respawns deleted servers
	for (let fname in (fs.lsdir(`${RUN}/servers`) || [])) {
		let m = match(fname, /^([A-Za-z0-9_]+)\.(json|bin)$/);
		if (m && !valid_srv_ids[m[1]]) {
			later(remove_file, `${RUN}/servers/${fname}`);
			servers_changed = true;
		}
	}
	// Persist validated server specs (port + protocol) so --guard-only never opens an unvalidated edited port
	let valid_srv_specs = {};
	for (let ss in server_statuses) {
		if (ss.valid && valid_srv_ids[ss.id])
			valid_srv_specs[ss.id] = { port: +ss.port, protocol: ss.protocol };
	}
	later(stage_file, `${RUN}/valid-servers.json`, sprintf('%.J\n', valid_srv_specs), 0o644);

	// Zapret2 validation + artifacts (skip list conversion when zapret is disabled)
	if (cfg.zapret.enabled == '1') {
		let z_excl_hosts = (type(cfg.zapret.exclude_hosts) == 'array') ? cfg.zapret.exclude_hosts : (cfg.zapret.exclude_hosts ? [ cfg.zapret.exclude_hosts ] : []);
		let z_excl_ips = (type(cfg.zapret.exclude_ips) == 'array') ? cfg.zapret.exclude_ips : (cfg.zapret.exclude_ips ? [ cfg.zapret.exclude_ips ] : []);
		let z_excl_lists = (type(cfg.zapret.exclude_list) == 'array') ? cfg.zapret.exclude_list : (cfg.zapret.exclude_list ? [ cfg.zapret.exclude_list ] : []);
		let z_ipset_files = [];
		for (let lid in z_excl_lists) {
			if (!match_mod.is_section(lid)) continue;
			let raw_entries = list_entries_map[lid] || st_mod.read_rule_list_entries(lid);
			let plain_cidrs = [];
			for (let e in raw_entries) {
				if (substr(e, 0, 3) == 'ip:') {
					let v = substr(e, 3);
					if (v != '') push(plain_cidrs, v);
					continue;
				}
				let c = match_mod.classify(e);
				if ((c.kind == 'cidr' || c.kind == 'ip') && c.value)
					push(plain_cidrs, c.value);
			}
			if (length(plain_cidrs)) {
				let zlp = `${RUN}/zapret-list-${lid}.txt`;
				write_atomic(zlp, join('\n', plain_cidrs) + '\n', 0o644);
				push(z_ipset_files, zlp);
			}
		}
		write_atomic(zapret_mod.HOSTS_EXCLUDE, length(z_excl_hosts) ? (join('\n', z_excl_hosts) + '\n') : '', 0o644);
		write_atomic(zapret_mod.IPS_EXCLUDE, length(z_excl_ips) ? (join('\n', z_excl_ips) + '\n') : '', 0o644);

		let zres = zapret_mod.validate_and_render(cfg.zapret, wan_ifaces, node_ips, z_ipset_files);
		for (let w in zres.warnings) push(warnings, w);
		if (!zres.ok) {
			zapret_status.ok = false;
			for (let e in zres.errors) push(zapret_errors, e);
		}
		else if (!zres.bin) {
			zapret_status.ok = false;
			push(zapret_errors, 'zapret2 enabled, but nfqws2 binary not found');
		}
		else if (zres.pending_wan) {
			// WAN is not up yet (e.g. PPPoE dialing at boot); wait for hotplug without failing
			zapret_status.ok = true;
			zapret_status.pending_wan = true;
			if (fs.stat(`${RUN}/zapret.nft`)) fs.unlink(`${RUN}/zapret.nft`);
		}
		else {
			let prev_znft = fs.readfile(`${RUN}/zapret.nft`);
			let zok = true;
			if (opts.force_core || prev_status?.zapret?.ok === false || prev_znft != zres.nft) {
				let znft_tmp = `${RUN}/.zapret.nft.${PID}.tmp`;
				fs.writefile(znft_tmp, zres.nft);
				let zchk = run_sh(`nft -c -f ${st_mod.shell_quote(znft_tmp)}`);
				if (zchk.code != 0) {
					fs.unlink(znft_tmp);
					zapret_status.ok = false;
					zok = false;
					push(zapret_errors, `zapret2 nftables check failed: ${zchk.out}`);
				}
				else {
					fs.rename(znft_tmp, `${RUN}/zapret.nft`);
				}
			}
			if (zok) {
				write_atomic(`${RUN}/zapret.args`, `${zres.nfqws_args}\n`, 0o644);
				write_atomic(`${RUN}/zapret.bin`, `${zres.bin}\n`, 0o644);
			}
		}
	}

	// Maintain tiny MAC ACL index for /etc/hotplug.d/dhcp/90-breakfree-acl (<1 ms DHCP lease hook)
	let acl_macs = [];
	if (cfg.globals.enabled == '1') {
		for (let a in (cfg.acls || [])) {
			if (a.enabled == '1' && a.match_type == 'mac' && trim(a.target || '') != '')
				push(acl_macs, lc(trim(a.target)));
		}
	}
	if (length(acl_macs))
		write_atomic(`${RUN}/acl-macs.txt`, join('\n', acl_macs) + '\n', 0o644);
	else if (fs.stat(`${RUN}/acl-macs.txt`))
		fs.unlink(`${RUN}/acl-macs.txt`);
}

// Collect IP/CIDR entries from active kill_switch=1 proxy rules so fw4 forward blocks them when proxy stops.
// Persist to /etc/breakfree/protected-cidrs.json so early boot guard protects CIDRs before WAN traffic flows.
// `any` holds /0 rules, which would not fit an address set: { v6: bool, network, ports }.
let protected_cidrs = { v4: [], v6: [], any: [] };
let stage_protected = () => (length(protected_cidrs.v4) || length(protected_cidrs.v6) || length(protected_cidrs.any))
	? stage_file(`${DIR}/protected-cidrs.json`, sprintf('%.J\n', protected_cidrs), 0o644)
	: remove_file(`${DIR}/protected-cidrs.json`);
let ks_partial_rules = {};
let ks_has_protected_cidr = {};
let load_protected = () => {
	let old = st_mod.read_json(`${DIR}/protected-cidrs.json`);
	return {
		v4: (type(old?.v4) == 'array') ? old.v4 : [],
		v6: (type(old?.v6) == 'array') ? old.v6 : [],
		any: (type(old?.any) == 'array') ? old.any : []
	};
};
if (opts.boot)
	protected_cidrs = load_protected();
if (cfg.killswitch.enabled == '1') {
	if (!opts.boot) {
		let ks_geoip_tags = [];
		let seen_ks_geo = {};
		for (let r in (cfg.rules || [])) {
			if (r.enabled != '1' || r.kill_switch != '1' || r.action != 'proxy') continue;
			if (r.profile && r.profile != '' && r.profile != active_prof_id) continue;
			let entries = (type(r.entry) == 'array') ? r.entry : (r.entry ? [ r.entry ] : []);
			for (let e in entries) {
				let c = match_mod.classify(e);
				if (c.kind == 'geoip' && c.tag && !seen_ks_geo[lc(c.tag)]) {
					seen_ks_geo[lc(c.tag)] = true;
					push(ks_geoip_tags, lc(c.tag));
				}
			}
		}
		let ks_geo_res = length(ks_geoip_tags)
			? geo_mod.extract_geoip_cidrs(`${asset_dir}/geoip.dat`, ks_geoip_tags, geo_mod.MAX_GEOIP_CAPTURE)
			: { ok: true, tags: {} };
		let add_prot_cidr = (raw, rule_obj) => {
			let c = (substr(raw, 0, 3) == 'ip:')
				? { kind: 'cidr', value: substr(raw, 3) }
				: match_mod.classify(raw);
			let v = lc(trim(c.value || ''));
			if ((c.kind == 'cidr' || c.kind == 'ip') && v != '') {
				let v6 = (index(v, ':') >= 0);
				if (substr(v, -2) == '/0')
					push(protected_cidrs.any, { v6, network: rule_obj?.network || 'tcp,udp', ports: rule_obj?.ports || '' });
				else
					push(v6 ? protected_cidrs.v6 : protected_cidrs.v4, v);
				if (rule_obj) ks_has_protected_cidr[rule_obj.id] = true;
			}
			else if (c.kind == 'geoip' && c.tag) {
				let g = ks_geo_res.tags[lc(c.tag)];
				if (g && g.found && !g.too_large) {
					for (let c4 in (g.v4 || [])) push(protected_cidrs.v4, c4);
					for (let c6 in (g.v6 || [])) push(protected_cidrs.v6, c6);
					if (rule_obj && (length(g.v4 || []) || length(g.v6 || [])))
						ks_has_protected_cidr[rule_obj.id] = true;
				}
				else if (rule_obj) {
					ks_partial_rules[rule_obj.id] = true;
					if (g && g.too_large) {
						push(warnings, {
							rule: rule_obj.id,
							rule_id: rule_obj.id,
							code: 'killswitch_cidr_limit',
							params: { rule: rule_obj.name || rule_obj.id, tag: c.tag, limit: geo_mod.MAX_GEOIP_CAPTURE },
							message: `Rule "${rule_obj.name || rule_obj.id}": geoip:${c.tag} exceeds ${geo_mod.MAX_GEOIP_CAPTURE} CIDRs and cannot be blocked in fw4 when proxy stops.`
						});
					}
					else if (!ks_geo_res.ok || !g || !g.found) {
						push(warnings, {
							rule: rule_obj.id,
							rule_id: rule_obj.id,
							code: 'killswitch_geoip_missing',
							params: { rule: rule_obj.name || rule_obj.id, tag: c.tag },
							message: `Rule "${rule_obj.name || rule_obj.id}": geoip:${c.tag} could not be expanded for IP leak protection.`
						});
					}
				}
			}
		};
		for (let r in (cfg.rules || [])) {
			if (r.enabled != '1' || r.kill_switch != '1' || r.action != 'proxy') continue;
			if (r.profile && r.profile != '' && r.profile != active_prof_id) continue;
			let entries = (type(r.entry) == 'array') ? r.entry : (r.entry ? [ r.entry ] : []);
			for (let e in entries) add_prot_cidr(e, r);
			let rlists = (type(r.remote_list) == 'array') ? r.remote_list : (r.remote_list ? [ r.remote_list ] : []);
			for (let lid in rlists)
				for (let le in (list_entries_map[lid] || [])) add_prot_cidr(le, r);
		}
		for (let rs in rule_summaries) {
			if (ks_partial_rules[rs.id] && rs.state == 'protected')
				rs.state = (rs.patterns > 0 || ks_has_protected_cidr[rs.id]) ? 'partial' : 'unprotected';
		}
	}
}

// Resolve validated server IDs strictly: never open WAN ports for unvalidated, conflicted, or port-edited servers on --guard-only or --boot
let srv_wan_ids = {};
if (opts.boot) {
	srv_wan_ids = {};
}
else if (opts.guard_only) {
	let persisted = st_mod.read_json(`${RUN}/valid-servers.json`);
	if (type(persisted) == 'object' && persisted != null) {
		for (let s in (cfg.servers || [])) {
			let spec = persisted[s.id];
			if (spec && match_mod.is_section(s.id) && fs.stat(`${RUN}/servers/${s.id}.json`) &&
				+spec.port == +s.port && spec.protocol == s.protocol)
				srv_wan_ids[s.id] = true;
		}
	}
}
else {
	srv_wan_ids = valid_srv_ids;
}

// 5. Guard + fw4 includes, then publish the accepted config
let is_strict = (ks) => (ks.enabled == '1' && ks.mode == 'strict');
// The strict gate may open only if the running core, the table in the kernel and the accepted config
// belong together, and never while the service is being stopped
let swap_complete = () => {
	let active = fs.readfile(`${RUN}/fw4.d/20-tproxy.nft`);
	let running = trim(fs.readfile(`${RUN}/core.running.sha256`) || '');
	return active != null && !fs.stat(`${RUN}/tproxy-pending`) && !fs.stat(`${RUN}/stopping`) && active == fs.readfile(`${RUN}/tproxy.nft`)
		&& running != '' && index(active, `# core ${running}\n`) == 0 && st_mod.has_nft_table('breakfree');
};
let engaged_for = (strict, port) => strict && (opts.strict_engaged ||
	!(live_procs.core && is_tproxy_listening(port) && swap_complete()));
let fw = prev_status?.firewall ?? { result: 'ok', code: 0, time: now };
let rejected = keep_accepted || length(core_errors) > 0;
let describe_accepted = (port) => ({
	config: uci_hash,
	killswitch_enabled: cfg.killswitch.enabled == '1',
	killswitch_mode: cfg.killswitch.mode || 'per_service',
	tproxy_port: +(port || 12345)
});
let stage_accepted = (info) => stage_file(ACCEPTED, sprintf('%.J\n', info), 0o644)
	&& stage_file(SAVED_GUARD, sprintf('%.J\n', {
		...info,
		lan_ifaces,
		server_rules: nft_mod.render_server_wan(cfg.servers, srv_wan_ids),
		fail_closed: fail_closed_acl_ids,
		cfg: {
			killswitch: cfg.killswitch,
			globals: { fakedns_v4: cfg.globals.fakedns_v4, fakedns_v6: cfg.globals.fakedns_v6 },
			acls: filter(cfg.acls || [], (a) => a.enabled == '1')
		}
	}), 0o600);
// What the init script has to restart after this full run. Guard-only runs do not touch it.
let stage_run_result = () => stage_file(`${RUN}/run.json`, sprintf('%.J\n', {
	time: now, pid: PID, core_valid, core_changed, bridge_changed, servers_changed, awg_changed
}), 0o644);
// Name lists, protected CIDRs and diagnostics of this config
let stage_lists = () => {
	let ok = stage_file(NAME_LISTS[0], list_text(blocked_list), 0o644) && stage_file(NAME_LISTS[1], list_text(allowed_list), 0o644)
		&& stage_file(`${RUN}/allowed-nodes.txt`, list_text(allowed_pairs), 0o644) && stage_protected();
	for (let path, text in pattern_files)
		ok = ok && stage_file(path, text, 0o644);
	return ok;
};
// Exists from before the name lists change until dnscrypt-proxy has loaded them
const DNS_PENDING = `${RUN}/dns-pending`;
let commit_lists = () => {
	let before = list_lines(fs.readfile(NAME_LISTS[0]) || '');
	let changed = length(filter(file_steps, (x) => x.path == NAME_LISTS[0] || x.path == NAME_LISTS[1])) > 0;
	if (changed && !opts.no_signal) fs.writefile(DNS_PENDING, '');
	let ok = commit_files();
	lists_changed = lists_changed || changed;
	if (!opts.no_signal && (changed || node_hosts_exempted)) {
		let allow_map = {};
		for (let l in allowed_list) allow_map[l] = true;
		dnscrypt_reload = sighup_dnscrypt(before, blocked_list, allow_map, warnings, dns_info.dnscrypt.running);
		fs.unlink(DNS_PENDING);
	}
	return ok;
};

// Guard and DNS intercept of the accepted config, built from accepted-guard.json. If UCI asks for strict
// mode, a boot stays closed until that config is checked when breakfree starts.
let apply_saved_guard = (want_strict, srv_text, run_reload) => {
	let old = saved.cfg;
	let ks = want_strict ? { ...old.killswitch, enabled: '1', mode: 'strict' } : old.killswitch;
	let ok = apply_guard_table(nft_mod.render_guard_table({ ...old, killswitch: ks }, saved.lan_ifaces,
		engaged_for(is_strict(ks), saved.tproxy_port), saved.fail_closed || {}, load_protected()), guard_errors);
	fw = apply_fw4_includes(nft_mod.render_guard_dstnat(old, saved.lan_ifaces), srv_text, run_reload, guard_errors, prev_status?.firewall);
	return ok;
};

// Exists while the guard in the kernel may belong to a config that is not accepted yet. If a run finds it,
// an earlier one was killed at that point, and the guard is built from the accepted description again.
const GUARD_CHANGING = `${RUN}/guard-changing`;
let guard_unsure = !!fs.stat(GUARD_CHANGING);

if (opts.boot) {
	let strict = is_strict(cfg.killswitch);
	let ok = false;
	if (!saved || saved.config == uci_hash)
		ok = apply_guard_table(nft_mod.render_guard_table(cfg, lan_ifaces, engaged_for(strict, cfg.globals.tproxy_port), fail_closed_acl_ids, protected_cidrs), guard_errors);
	if (ok) {
		fw = apply_fw4_includes(nft_mod.render_guard_dstnat(cfg, lan_ifaces), '', false, guard_errors, prev_status?.firewall);
	}
	else {
		rejected = true;
		if (saved) ok = apply_saved_guard(strict, '', false);
		if (!ok && strict)
			apply_guard_table(nft_mod.render_minimal_guard(lan_ifaces), guard_errors);
	}
	if (accepted) {
		write_atomic(ACCEPTED, sprintf('%.J\n', accepted), 0o644);
		cfg.killswitch.enabled = accepted.killswitch_enabled ? '1' : '0';
		cfg.killswitch.mode = accepted.killswitch_mode;
	}
}
else if (!keep_accepted && !(rejected && accepted)) {
	// Everything is checked before the guard in force is touched. The guard is replaced last.
	let guard_text = nft_mod.render_guard_table(cfg, lan_ifaces,
		engaged_for(is_strict(cfg.killswitch), cfg.globals.tproxy_port), fail_closed_acl_ids, protected_cidrs);
	let old_includes = map([ st_mod.NFT_DST, st_mod.NFT_SRV ], (f) => fs.readfile(f) || '');
	let valid = guard_table_valid(guard_text, guard_errors);
	fs.writefile(GUARD_CHANGING, '');
	let ok = valid && stage_lists();
	if (!rejected && !opts.guard_only) {
		for (let step in on_accept)
			ok = ok && step[0](...step[1]);
		ok = ok && stage_accepted(describe_accepted(cfg.globals.tproxy_port)) && stage_run_result();
	}
	ok = ok && prepare_commit();
	if (valid && !ok)
		push(guard_errors, 'not enough free space on the router to save this config');
	if (ok) {
		fw = apply_fw4_includes(nft_mod.render_guard_dstnat(cfg, lan_ifaces), nft_mod.render_server_wan(cfg.servers, srv_wan_ids),
			true, guard_errors, prev_status?.firewall);
		ok = (fw.result == 'ok');
	}
	if (ok && !apply_guard_table(guard_text, guard_errors)) {
		ok = false;
		apply_fw4_includes(old_includes[0], old_includes[1], true, guard_errors);
	}
	if (!ok) {
		rejected = true;
		drop_files();
		// The guard in force was not touched, or was not replaced
		if (!guard_unsure) fs.unlink(GUARD_CHANGING);
		// Nothing accepted yet (first start with a broken config): protect what this config asks for
		if (!accepted && !(valid && apply_guard_table(guard_text, guard_errors)) && is_strict(cfg.killswitch))
			apply_guard_table(nft_mod.render_minimal_guard(lan_ifaces), guard_errors);
	}
}
// Closes the strict gate without the generator: the moment the core dies, or when /var/run is full
write_atomic(`${RUN}/strict-drop.nft`, nft_mod.render_strict_drop(lan_ifaces), 0o644);
if (!opts.boot && rejected && accepted) {
	// The last accepted config stays in force, only its strict gate follows the core
	let text = fs.readfile(st_mod.NFT_GUARD) || '';
	let strict = accepted.killswitch_enabled && accepted.killswitch_mode == 'strict';
	if (guard_unsure && saved) {
		if (apply_saved_guard(false, saved.server_rules ?? fs.readfile(st_mod.NFT_SRV), true)) fs.unlink(GUARD_CHANGING);
	}
	else if (text != '')
		apply_guard_table(set_strict_gate(text, engaged_for(strict, accepted.tproxy_port), lan_ifaces), guard_errors);
	else if (saved)
		apply_saved_guard(false, fs.readfile(st_mod.NFT_SRV), true);
	if (node_hosts_exempted)
		publish_name_lists(list_lines(old_name_lists[0]), list_lines(old_name_lists[1]));
	core_changed = bridge_changed = servers_changed = awg_changed = false;
	// The accepted guard and includes are in force, whatever failed for the rejected config
	if (keep_accepted) fw = { result: 'ok', code: 0, time: now };
	if (!fs.stat(ACCEPTED))
		write_atomic(ACCEPTED, sprintf('%.J\n', accepted), 0o644);
	cfg.killswitch.enabled = accepted.killswitch_enabled ? '1' : '0';
	cfg.killswitch.mode = accepted.killswitch_mode;
}
else if (!opts.boot) {
	// The lists in /etc must survive a boot untouched: geosite categories are not expanded that early.
	// A refused first config has nothing staged any more, but its lists still protect more than none.
	if (rejected && !length(file_steps)) stage_lists();
	if (commit_lists()) fs.unlink(GUARD_CHANGING);
	else push(guard_errors, 'some files of this config could not be saved');
}
for (let f in (fs.glob(`${DIR}/.*.${PID}.tmp*`, `${RUN}/patterns/.*.${PID}.tmp*`, `${RUN}/.*.${PID}.tmp*`, `${RUN}/servers/.*.${PID}.tmp*`) || []))
	fs.unlink(f);
write_atomic(`${RUN}/firewall.json`, sprintf('%.J\n', fw), 0o644);
if (!opts.boot && !opts.no_signal && fs.stat(DNS_PENDING)) {
	// An earlier run was killed between changing the name lists and telling dnscrypt-proxy
	let allow_map = {};
	for (let l in list_lines(fs.readfile(NAME_LISTS[1]) || '')) allow_map[l] = true;
	dnscrypt_reload = sighup_dnscrypt([], list_lines(fs.readfile(NAME_LISTS[0]) || ''), allow_map, warnings, dns_info.dnscrypt.running);
	fs.unlink(DNS_PENDING);
}

// Preserve core/rule warnings, errors, and core state across --guard-only runs (e.g. Strict gate release or failure fallback)
if (opts.guard_only && prev_status) {
	if (type(prev_status.warnings) == 'array') {
		let seen_w = {};
		for (let w in warnings) seen_w[`${w.code || ''}:${w.rule || w.rule_id || ''}:${w.message || ''}`] = true;
		for (let pw in prev_status.warnings) {
			if (pw.code == 'reload_timeout' || pw.code == 'node_match') continue;
			let wk = `${pw.code || ''}:${pw.rule || pw.rule_id || ''}:${pw.message || ''}`;
			if (!seen_w[wk]) {
				seen_w[wk] = true;
				push(warnings, pw);
			}
		}
	}
	if (type(prev_status.errors) == 'array') {
		for (let pe in prev_status.errors) {
			if (fw.result == 'ok' && match(pe, /^(fw4 (check|reload) failed:|cannot write \/usr\/share\/nftables\.d\/)/))
				continue;
			push(errors, pe);
		}
	}
	if (!core_name && prev_status.core)
		core_name = prev_status.core;
	if (!core_valid && prev_status.core_valid)
		core_valid = true;
	if (type(prev_status.servers) == 'array' && length(server_statuses) == 0)
		server_statuses = prev_status.servers;
	if (type(prev_status.zapret) == 'object' && prev_status.zapret != null)
		zapret_status = prev_status.zapret;
}

const TABLE_REFUSED = 'nftables refused the transparent proxy table; the proxy core is stopped until it can be loaded';
errors = filter(errors, (e) => e != TABLE_REFUSED);
if (fs.stat(`${RUN}/table-refused`)) push(errors, TABLE_REFUSED);

// 6. Deduplicate identical error messages and write atomic status.json
for (let arr in [ core_errors, guard_errors, server_errors, zapret_errors ])
	for (let e in arr)
		push(errors, e);
let dedup_errors = [];
let seen_err = {};
for (let e in errors) {
	if (!seen_err[e]) {
		seen_err[e] = true;
		push(dedup_errors, e);
	}
}
errors = dedup_errors;

// Statistics describe the accepted config, not a refused one
let in_force = rejected && accepted != null;
let fatal_core = (length(core_errors) > 0 || length(guard_errors) > 0);
let prev_failed = (opts.guard_only && prev_status?.result == 'failed');
let result = (length(errors) == 0) ? 'ok' : ((!fatal_core && !prev_failed && (core_valid || cfg.globals.enabled != '1' || opts.boot)) ? 'partial' : 'failed');
let status_out = {
	version: 1,
	time: now,
	run_id: `${now}-${PID}`,
	result,
	last_success: (result == 'ok' || result == 'partial') ? now : (prev_status?.last_success ?? null),
	enabled: cfg.globals.enabled == '1',
	killswitch_enabled: cfg.killswitch.enabled == '1',
	killswitch_mode: cfg.killswitch.mode || 'per_service',
	active_profile: cfg.profile.id,
	active_profile_name: cfg.profile.name,
	core: core_name,
	core_valid,
	core_rejected: keep_accepted ? !!prev_status?.core_rejected : rejected,
	core_changed,
	bridge_core,
	bridge_changed,
	bridge_nodes,
	direct_dns: listen,
	servers_changed,
	awg_changed,
	lists_changed,
	patterns_total: in_force ? length(list_lines(old_name_lists[0])) : length(blocked_list),
	allowed_total: in_force ? length(list_lines(old_name_lists[1])) : length(allowed_list),
	dnscrypt_reload,
	firewall: fw,
	zapret: zapret_status,
	servers: server_statuses,
	rules: in_force ? (prev_status?.rules ?? rule_summaries) : rule_summaries,
	warnings,
	errors
};
write_atomic(`${RUN}/status.json`, sprintf('%.J\n', status_out), 0o644);

if (fatal_core)
	exit(1);
if (length(errors) > 0)
	exit(2);
exit(0);
