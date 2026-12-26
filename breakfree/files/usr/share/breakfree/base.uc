// Small helpers without other modules, and the short guard run: it happens at every crash, stop and release of
// the strict gate, and must not wait for the configuration, lists and geodata to load.

'use strict';

import * as fs from 'fs';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const DIR = getenv('BREAKFREE_DIR') || '/etc/breakfree';
const RUN = getenv('BREAKFREE_RUN') || '/var/run/breakfree';
const PID = fs.readlink('/proc/self') || `${time()}`;
const NFT_GUARD = `${RUN}/fw4.d/10-guard.nft`;
const ACCEPTED = `${RUN}/accepted.json`;
// Survives a reboot, see generate.uc
const SAVED_GUARD = `${DIR}/accepted-guard.json`;
// Exists while the guard in the kernel may belong to a config that is not accepted yet. If a run finds it,
// an earlier one was killed at that point, and the guard is built from the accepted description again.
const GUARD_CHANGING = `${RUN}/guard-changing`;
// Exists from before the name lists change until dnscrypt-proxy has loaded them
const DNS_PENDING = `${RUN}/dns-pending`;
const TABLE_REFUSED = 'nftables refused the transparent proxy table; the proxy core is stopped until it can be loaded';
const JOURNALS = [ `${DIR}/.journal.json`, `${RUN}/.journal.json` ];
const ANSI_RE = regexp(`${chr(27)}\\[[0-9;]*[A-Za-z]`, 'g');

function shell_quote(s) {
	return "'" + replace(sprintf('%s', s ?? ''), "'", "'\\''") + "'";
}

function read_json(path) {
	let txt = fs.readfile(path);
	if (txt == null)
		return null;
	try {
		return json(txt);
	}
	catch (e) {
		return null;
	}
}

function run_sh(cmd) {
	let p = fs.popen(`${cmd} 2>&1`, 'r');
	if (!p)
		return { code: -1, out: 'popen failed' };
	let out = p.read('all') ?? '';
	let code = p.close();
	return { code, out: trim(replace(out, ANSI_RE, '')) };
}

// rpcd keeps the modules loaded, so results of slow work stay in memory until one of their files changes.
// A path that ends with / means every file in that directory. Returns null (do not cache) when a file
// changed in the last two seconds: a second change in the same second could look the same.
function files_stamp(paths) {
	let out = [], now = time();
	for (let p in paths) {
		let dir = (substr(p, -1) == '/');
		for (let f in (dir ? map(sort(fs.lsdir(p) || []), (n) => p + n) : [ p ])) {
			let st = fs.stat(f);
			if (st && max(st.mtime, st.ctime) > now - 2) return null;
			push(out, st ? `${f}:${st.inode}:${st.size}:${st.mtime}:${st.ctime}` : `${f}:-`);
		}
	}
	return join('|', out);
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

function run_steps(steps) {
	let ok = true;
	for (let s in steps) {
		if (s.tmp) ok = (!fs.stat(s.tmp) || fs.rename(s.tmp, s.path)) && ok;
		else if (fs.stat(s.path)) ok = fs.unlink(s.path) && ok;
	}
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

function tcp_listening(port) {
	let want = sprintf('%04X', +(port || 12345));
	for (let f in [ '/proc/net/tcp', '/proc/net/tcp6' ])
		for (let line in split(fs.readfile(f) || '', '\n'))
			if (index(line, `:${want} `) >= 0 && match(line, /^ *[0-9]+: [0-9A-F]+:([0-9A-F]+) [0-9A-F]+:[0-9A-F]+ 0A /)?.[1] == want)
				return true;
	return false;
}

// PID of the engine that runs with this config file, not of its wrapper
function engine_pid(cfg_path) {
	for (let e in (fs.lsdir('/proc') || [])) {
		if (!match(e, /^[0-9]/)) continue;
		let raw = fs.readfile(`/proc/${e}/cmdline`);
		if (raw && index(raw, cfg_path) >= 0 && match(split(raw, '\0', 2)[0], /(^|\/)(xray|sing-box)$/))
			return +e;
	}
	return null;
}

function fw4_zone_ifaces(zone) {
	let p = fs.popen(`fw4 -q zone ${shell_quote(zone)} 2>/dev/null`, 'r');
	if (!p)
		return [];
	let out = p.read('all') ?? '';
	p.close();
	return filter(map(split(out, '\n'), (l) => trim(l)), (l) => l != '');
}

function has_nft_table(name) {
	return system(`nft -t list table inet ${shell_quote(name)} >/dev/null 2>&1`) == 0;
}

// The strict gate may open only if the running core, the table in the kernel and the accepted config
// belong together, and never while the service is being stopped
function swap_complete() {
	let active = fs.readfile(`${RUN}/fw4.d/20-tproxy.nft`);
	let running = trim(fs.readfile(`${RUN}/core.running.sha256`) || '');
	return active != null && !fs.stat(`${RUN}/tproxy-pending`) && !fs.stat(`${RUN}/stopping`) && active == fs.readfile(`${RUN}/tproxy.nft`)
		&& running != '' && index(active, `# core ${running}\n`) == 0 && has_nft_table('breakfree');
}

function nft_ifset(ifaces) {
	let clean = filter(map(ifaces ?? [], (x) => replace(trim(x), /[^A-Za-z0-9_.-]/g, '')), (x) => x != '');
	if (!length(clean))
		return '{ "br-lan" }';
	return `{ ${join(', ', map(clean, (x) => `"${x}"`))} }`;
}

function strict_drop_rule(lan_ifaces) {
	let ifset = nft_ifset(lan_ifaces);
	return `iifname ${ifset} oifname != ${ifset} counter drop comment "breakfree: strict killswitch"`;
}

function set_strict_gate(guard_text, engaged, drop_rule) {
	return replace(guard_text, /chain strict \{\n([^\n]*oifname[^\n]*\n)?\}/, engaged
		? `chain strict {\n${drop_rule}\n}`
		: 'chain strict {\n}');
}

// Replace the guard table in one transaction. On failure the previous table stays in the kernel. The
// file is also included by fw4 (see ruleset-post/10-breakfree.nft), which brings the table back
// together with the firewall after `firewall stop`. The fw4 lock keeps a firewall reload that has
// already read the old file from loading the old table after the new one.
// need_pid: replace it only while this process is there, checked under the lock. Returns null if it is gone.
function apply_guard_table(text, errors, need_pid) {
	let path = shell_quote(NFT_GUARD);
	let gate = `${RUN}/fw4.d/15-gate.nft`; // see close-gate in tproxy.sh
	let locked = (cmd) => run_sh(`flock /var/run/fw4.lock sh -c ${shell_quote(cmd)}`);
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
	let changed = (text != fs.readfile(NFT_GUARD));
	let res = locked(`${need_pid ? `[ -d /proc/${need_pid} ] || exit 77; ` : ''}nft -f ${shell_quote(staged)} && mv -f ${shell_quote(staged)} ${path} && rm -f ${gate}`);
	if (need_pid && (res.code == 77 || res.code == 77 * 256)) {
		fs.unlink(staged);
		return null;
	}
	if (res.code != 0) {
		fs.unlink(staged);
		push(errors, `kill-switch guard was not applied: ${res.out}`);
		return false;
	}
	if (changed)
		run_sh(`${LIB}/tproxy.sh flush-offloaded`);
	return true;
}

// Puts the guard with this text into the kernel again, with the strict gate open only while the core works.
// gate: { strict, engaged: close it in any case, drop_rule, port }
function apply_gate(text, gate, errors) {
	let closed = set_strict_gate(text, true, gate.drop_rule), open = set_strict_gate(text, false, gate.drop_rule);
	if (!gate.strict) return apply_guard_table(open, errors);
	if (gate.engaged) return apply_guard_table(closed, errors);
	// When the core dies, logwrap.sh closes the gate under the firewall lock, and only after the process is gone.
	// So if the process is still there under that lock, a gate opened now is closed again afterwards.
	let try_open = () => {
		let pid = engine_pid(`${RUN}/core.json`);
		return (pid && tcp_listening(gate.port) && swap_complete()) ? apply_guard_table(open, errors, pid) : null;
	};
	let done = try_open();
	if (done != null) return done;
	if (!apply_guard_table(closed, errors)) return false;
	// tproxy.sh does not wait for the lock of generate.uc. If it has loaded the table since the look above, the
	// reload may have looked at the gate before it was closed here, and nobody else would open it.
	try_open();
	return !length(errors);
}

// generate.uc --guard-only while an accepted config is in force: that config stays, only its strict gate follows
// the core. Returns the exit code, or null if something is missing or unfinished and the full run must decide.
function guard_run(strict_engaged) {
	finish_interrupted_commit();
	if (fs.stat(GUARD_CHANGING) || fs.stat(DNS_PENDING)) return null;
	let accepted = read_json(ACCEPTED), saved = read_json(SAVED_GUARD), prev = read_json(`${RUN}/status.json`);
	let text = fs.readfile(NFT_GUARD) || '';
	let drop_rule = match(fs.readfile(`${RUN}/strict-drop.nft`) || '', /^add rule inet breakfree_guard strict ([^\n]+)\n$/)?.[1];
	if (!accepted || type(saved?.cfg?.killswitch) != 'object' || accepted.config != saved.config
		|| type(prev) != 'object' || prev == null || !prev.run_id || !drop_rule || index(text, 'chain strict {') < 0)
		return null;

	let strict = accepted.killswitch_enabled && accepted.killswitch_mode == 'strict';
	// The drop rule names the LAN interfaces, and they may be others by now
	if (strict && drop_rule != strict_drop_rule(fw4_zone_ifaces('lan'))) return null;
	let guard_errors = [];
	apply_gate(text, { strict, engaged: strict_engaged, drop_rule, port: accepted.tproxy_port }, guard_errors);

	let now = time();
	let fw = { result: 'ok', code: 0, time: now };
	let errors = filter(prev.errors || [], (e) => e != TABLE_REFUSED
		&& !match(e, /^(fw4 (check|reload) failed:|cannot write \/usr\/share\/nftables\.d\/)/));
	if (fs.stat(`${RUN}/table-refused`)) push(errors, TABLE_REFUSED);
	push(errors, ...guard_errors);
	errors = uniq(errors); // logwrap.sh repeats this run several times a second while it fails
	let result = !length(errors) ? 'ok'
		: ((!length(guard_errors) && prev.result != 'failed' && (prev.core_valid || !prev.enabled)) ? 'partial' : 'failed');
	let out = {
		...prev,
		time: now,
		run_id: `${now}-${PID}`,
		result,
		last_success: (result != 'failed') ? now : (prev.last_success ?? null),
		killswitch_enabled: !!accepted.killswitch_enabled,
		killswitch_mode: accepted.killswitch_mode,
		core_changed: false, bridge_changed: false, servers_changed: false, awg_changed: false, lists_changed: false,
		dnscrypt_reload: null,
		firewall: fw,
		warnings: filter(prev.warnings || [], (w) => w?.code != 'reload_timeout'),
		errors
	};
	for (let f in [ [ `${RUN}/firewall.json`, fw ], [ `${RUN}/status.json`, out ] ]) {
		let tmp = temp_name(f[0]);
		if (write_checked(tmp, sprintf('%.J\n', f[1]), 0o644)) fs.rename(tmp, f[0]);
	}
	return length(guard_errors) ? 1 : (length(errors) ? 2 : 0);
}

return {
	NFT_GUARD, ACCEPTED, SAVED_GUARD, GUARD_CHANGING, DNS_PENDING, TABLE_REFUSED, JOURNALS,
	shell_quote, read_json, run_sh, files_stamp, write_checked, temp_name, run_steps, finish_interrupted_commit,
	tcp_listening, engine_pid, fw4_zone_ifaces, has_nft_table, swap_complete, nft_ifset, strict_drop_rule, apply_guard_table, apply_gate, guard_run
};
