// AmneziaWG nodes. Each tunnel is a breakfree-awg process that keeps the tunnel inside itself and offers it
// to the proxy core as a SOCKS5 server on 127.0.0.1. There is no network interface and no route, so when the
// tunnel or its process is gone, the core gets "connection refused" and nothing can go out directly.

'use strict';

import * as fs from 'fs';

const BIN = getenv('BREAKFREE_AWG_BIN') || '/usr/bin/breakfree-awg';
const RUN = getenv('BREAKFREE_RUN') || '/var/run/breakfree';
const DIR = getenv('BREAKFREE_DIR') || '/etc/breakfree';
const BASE_PORT = 18200;
const CORE_MARK = 255; // as in core.uc: the packets of the tunnel go to WAN, not through the proxy or zapret
const WARP_API = getenv('BREAKFREE_WARP_API') || 'https://api.cloudflareclient.com/v0a5641';
const WARP_HOST = 'engage.cloudflareclient.com';

function is_awg(node) {
	return node?.protocol == 'amneziawg';
}

function installed() {
	return fs.access(BIN, 'x') == true;
}

function quote(s) {
	return "'" + replace(`${s ?? ''}`, "'", "'\\''") + "'";
}

function read_json(path) {
	try { return json(fs.readfile(path)); }
	catch (e) { return null; }
}

function write_secret(path, text) {
	let fd = fs.open(path, 'w', 0o600);
	if (!fd) return false;
	let ok = (fd.write(text) == length(text));
	ok = fd.close() && ok;
	fs.chmod(path, 0o600);
	return ok;
}

function rand_hex(n) {
	let fd = fs.open('/dev/urandom', 'r');
	let raw = fd ? fd.read(n) : null;
	if (fd) fd.close();
	if (length(raw) != n) return null;
	return join('', map(split(raw, ''), (c) => sprintf('%02x', ord(c))));
}

// Runs the tool with a file argument and returns its JSON answer
function tool(cmd, path, stdin) {
	let p = fs.popen(`${quote(BIN)} ${cmd} ${stdin ? '<' : ''} ${path ? quote(path) : ''} 2>/dev/null`, 'r');
	let out = p ? p.read('all') : null;
	if (p) p.close();
	try { return json(out); }
	catch (e) { return { ok: false, error: 'breakfree-awg did not answer' }; }
}

function with_temp(text, cb) {
	let path = `/tmp/.breakfree-awg-${rand_hex(8)}`;
	let res = write_secret(path, text) ? cb(path) : { ok: false, error: 'not enough space in /tmp' };
	fs.unlink(path);
	return res;
}

function csv(v) {
	return filter(split(replace(`${v ?? ''}`, /[ \t\r\n]+/g, ','), ','), (x) => x != '');
}

// The config file of one tunnel. `local` is { port, user, pass } of its SOCKS5 server.
function run_config(node, local, resolver, id) {
	let host = trim(node.address || '');
	return {
		private_key: trim(node.wg_private_key || ''),
		public_key: trim(node.wg_public_key || ''),
		preshared_key: trim(node.wg_preshared_key || ''),
		address: map(csv(node.wg_address), (a) => split(a, '/')[0]),
		dns: csv(node.wg_dns),
		mtu: +(node.wg_mtu || 1280),
		// The core decides what goes into the tunnel
		allowed_ips: [ '0.0.0.0/0', '::/0' ],
		host: match(host, /^\[.*\]$/) ? substr(host, 1, length(host) - 2) : host,
		port: +(node.port || 0),
		keepalive: trim(node.wg_keepalive || ''),
		params: (!node.awg_mask || node.awg_mask == 'custom') ? (node.awg_params || '') : '',
		warp: node.warp == '1',
		mask: node.awg_mask || (node.warp == '1' ? 'auto' : ''),
		client_mask: true,
		listen: `127.0.0.1:${local.port}`,
		user: local.user,
		pass: local.pass,
		mark: CORE_MARK,
		resolver: (index(resolver.host, ':') >= 0 ? '[' + resolver.host + ']' : resolver.host) + ':' + (+resolver.port),
		status: `${RUN}/awg/${id}.status`,
		choice: `${DIR}/awg/${id}.json`
	};
}

function check(node) {
	if (!installed()) return { ok: false, missing: true, error: 'AmneziaWG support is not installed' };
	let c = run_config(node, { port: 9, user: '-', pass: '-' }, { host: '127.0.0.1', port: 53 }, 'check');
	let res = with_temp(sprintf('%.J\n', c), (path) => tool('check', path));
	if (res?.ok && node.warp != '1' && index([ 'auto', 'quic', 'simple', 'strong' ], node.awg_mask) >= 0 && res.client_mask !== true)
		return { ok: false, error: 'Update AmneziaWG (breakfree-awg) to 1.1.0 or newer to use packet presets on WireGuard nodes' };
	return res;
}

// Ports that something listens on, or that belong to a tunnel
function used_ports() {
	let used = {};
	for (let f in [ '/proc/net/tcp', '/proc/net/tcp6' ])
		for (let l in split(fs.readfile(f) || '', '\n')) {
			let m = match(l, /^ *[0-9]+: [0-9A-F]+:([0-9A-F]{4}) [0-9A-F:]+ 0A /);
			if (m) used[hex(m[1])] = true;
		}
	return used;
}

function local_of(c) {
	let m = match(c?.listen || '', /:([0-9]+)$/);
	return (m && c.user && c.pass) ? { port: +m[1], user: c.user, pass: c.pass } : null;
}

function new_local(used) {
	let port = BASE_PORT;
	while (used[port]) port++;
	used[port] = true;
	return { port, user: `bf_${rand_hex(8)}`, pass: rand_hex(16) };
}

// Nodes that need a tunnel: everything the active rules use (with parents of chains), and what VPN servers
// of this router use as their exit.
function needed_nodes(cfg, active_ids, core_mod) {
	let by_id = {}, need = {};
	for (let n in cfg.nodes)
		if (n.enabled == '1') by_id[n.id] = n;
	let add = (id) => {
		for (let seen = {}; id && by_id[id] && !seen[id]; id = by_id[id].detour) {
			seen[id] = true;
			if (is_awg(by_id[id])) {
				need[id] = true;
				break; // a tunnel does not go through another node
			}
		}
	};
	for (let id in active_ids) add(id);
	for (let s in (cfg.servers || [])) {
		if (s.enabled != '1' || s.outbound_mode != 'node') continue;
		let bid = core_mod.parse_bal_dest(s.outbound_node);
		if (!bid) add(s.outbound_node);
		for (let b in (bid ? cfg.balancers : []))
			if (b.id == bid && b.enabled != '0')
				for (let m in (type(b.member) == 'array' ? b.member : [ b.member ])) add(m);
	}
	return filter(cfg.nodes, (n) => need[n.id]);
}

// Gives each node its local SOCKS5 address: the one it already has, so that neither the tunnel nor the core
// restarts without a reason. Returns the config files to write.
//   reserved: { port: true } of everything else in the new config
function plan(nodes, resolver, reserved) {
	let used = { ...used_ports(), ...reserved }, files = [], old = {};
	for (let n in nodes) {
		let l = local_of(read_json(`${RUN}/awg/${n.id}.json`));
		if (!l || reserved[l.port]) continue;
		old[n.id] = l;
		used[l.port] = true;
	}
	for (let n in nodes) {
		n.awg = old[n.id] ?? new_local(used);
		push(files, { id: n.id, path: `${RUN}/awg/${n.id}.json`, text: sprintf('%.J\n', run_config(n, n.awg, resolver, n.id)) });
	}
	return files;
}

// Running tunnels, for the nodes that have one. The same key must not be used twice at the same time: the
// server would jump between the two. So a test of a node uses its running tunnel.
function attach_running(nodes, procs) {
	let by_key = {};
	for (let id in (procs?.awg || {})) {
		let c = read_json(`${RUN}/awg/${id}.json`);
		if (c?.private_key) by_key[c.private_key] = { id, local: local_of(c) };
	}
	for (let n in nodes) {
		let r = is_awg(n) ? by_key[trim(n.wg_private_key || '')] : null;
		if (r && r.id == n.id) n.awg = r.local;
		else if (r) n.awg_key_used = true;
	}
}

function status(id) {
	return read_json(`${RUN}/awg/${id}.status`);
}

// Starts a tunnel for a test. Returns { ok, stop() }; node.awg is set.
//   wait: seconds to wait for the server, on_state(status): progress, cancelled(): stop waiting
function start_temporary(node, resolver, opts) {
	let c = check(node);
	if (!c.ok) return { ...c, stop: () => null };
	let id = `test-${rand_hex(6)}`;
	let base = `${RUN}/awg/${id}`;
	fs.mkdir(RUN, 0o755);
	fs.mkdir(`${RUN}/awg`, 0o700);
	node.awg = new_local(used_ports());
	let conf = run_config(node, node.awg, resolver, id);
	if (node.id) conf.choice = `${DIR}/awg/${node.id}.json`;
	if (opts?.no_choice) conf.choice = '';
	conf.lifetime = (opts?.wait || 15) + 120; // ends on its own if this test is killed
	if (opts?.on_start) opts.on_start(base);
	let stop = () => {
		let pid = trim(fs.readfile(`${base}.pid`) || '');
		if (match(pid, /^[0-9]+$/)) system(`kill ${pid} 2>/dev/null`);
		for (let ext in [ 'json', 'pid', 'status', 'status.tmp' ]) fs.unlink(`${base}.${ext}`);
	};
	if (!write_secret(`${base}.json`, sprintf('%.J\n', conf))) {
		stop();
		return { ok: false, error: 'not enough space in /var/run', stop: () => null };
	}
	system(`start-stop-daemon -S -b -m -p ${quote(base + '.pid')} -x ${quote(BIN)} -- run ${quote(base + '.json')} </dev/null >/dev/null 2>&1`);
	let until = time() + (opts?.wait || 15), last = null;
	while (time() < until && !(opts?.cancelled && opts.cancelled())) {
		let st = status(id);
		if (st && opts?.on_state && `${st}` != last) {
			last = `${st}`;
			opts.on_state(st);
		}
		if (st?.state == 'connected') return { ok: true, status: st, stop };
		if (st?.state == 'error' || (opts?.one_round && st?.state == 'no_answer')) break;
		sleep(200);
	}
	let st = status(id);
	stop();
	return { ok: false, status: st, error: st?.error || (st?.state == 'resolving' ? 'the server address did not resolve' : 'the server did not answer'), stop: () => null };
}

// Tunnels for tests of these nodes and of the nodes they go through. Returns a function that stops them.
function open_for(nodes, node_map, resolver, procs, opts) {
	let all = [], errors = {}, stops = [];
	for (let n in nodes) {
		if (is_awg(n)) push(all, n);
		else if (n.detour && is_awg(node_map?.[n.detour])) push(all, node_map[n.detour]);
	}
	attach_running(all, procs);
	for (let n in all) {
		if (n.awg) continue;
		if (n.awg_key_used) {
			errors[n.id] = 'AmneziaWG: another node with the same key is connected; one key works only once at a time';
			continue;
		}
		let call_opts = opts;
		if (opts?.auto_wait === true && !opts?.wait && (n.awg_mask == 'auto' || (n.warp == '1' && !n.awg_mask)))
			call_opts = { ...(opts || {}), wait: n.warp == '1' ? 120 : 55, one_round: true };
		let r = start_temporary(n, resolver, call_opts);
		push(stops, r.stop);
		if (!r.ok) errors[n.id] = r.missing ? 'AmneziaWG support is not installed' : `AmneziaWG: ${r.error}`;
	}
	return {
		error: (n) => errors[n.id] ?? (is_awg(n) ? null : errors[n.detour]),
		stop: () => { for (let s in stops) s(); }
	};
}

function tunnel_to_node(t) {
	let n = {
		protocol: 'amneziawg',
		address: t.host,
		port: `${t.port}`,
		wg_private_key: t.private_key,
		wg_public_key: t.public_key,
		wg_address: join(', ', t.address),
		wg_mtu: `${t.mtu}`
	};
	if (t.preshared_key) n.wg_preshared_key = t.preshared_key;
	if (length(t.dns)) n.wg_dns = join(', ', t.dns);
	if (t.keepalive) n.wg_keepalive = t.keepalive;
	if (t.params) n.awg_params = t.params;
	if (t.warp) {
		n.warp = '1';
		n.awg_mask = t.params ? 'custom' : 'auto';
	} else {
		n.awg_mask = t.params ? 'custom' : 'none';
	}
	return n;
}

function import_text(text) {
	if (!installed()) return { ok: false, missing: true, error: 'AmneziaWG support is not installed' };
	if (type(text) != 'string' || length(text) > 65536) return { ok: false, error: 'the config is too large' };
	let r = with_temp(text, (path) => tool('import', path, true));
	return r.ok ? { ok: true, node: tunnel_to_node(r.tunnel) } : r;
}

// One request to the WARP API, with the settings of the official Android app. The file with the token is gone
// as soon as curl has opened it, and the answer never touches a file.
function warp_request(method, path, body, token) {
	let conf = `/tmp/.breakfree-awg-${rand_hex(8)}`;
	let hdrs = [ 'CF-Client-Version: a-6.38.9-5641', 'Content-Type: application/json; charset=UTF-8' ];
	if (token) push(hdrs, `Authorization: Bearer ${token}`);
	let text = join('\n', [
		`url = "${WARP_API}${path}"`, `request = "${method}"`, 'user-agent = "1.1.1.1/6.38.9-5641 (Android 16.0.0)"',
		`data-raw = "${replace(sprintf('%J', body), '"', '\\"')}"`, 'write-out = "\\n%{http_code}"',
		'max-time = 20', 'connect-timeout = 8', 'max-filesize = 65536', 'http1.1', 'tls-max = "1.2"', 'silent',
		...map(hdrs, (h) => `header = "${h}"`)
	]) + '\n';
	if (!write_secret(conf, text)) {
		fs.unlink(conf);
		return { ok: false, error: 'not enough space in /tmp' };
	}
	let p = fs.popen(`{ rm -f ${quote(conf)}; curl -q -K - 2>/dev/null; } < ${quote(conf)}`, 'r');
	let out = p ? (p.read('all') || '') : '';
	if (p) p.close();
	fs.unlink(conf);
	let m = match(out, /^(.*)\n([0-9]+)$/), data = null;
	let code = m ? +m[2] : 0;
	try { data = json(m[1]); }
	catch (e) { data = null; }
	if (code >= 200 && code < 300 && type(data) == 'object') return { ok: true, data };
	if (code == 429) return { ok: false, code: 'warp_busy', error: 'Cloudflare refuses new WARP configs for now; try again later' };
	if (code) return { ok: false, code: 'warp_refused', error: `Cloudflare refused the request (HTTP ${code})` };
	return { ok: false, code: 'warp_unreachable', error: 'Cloudflare cannot be reached' };
}

// A new WARP config. The private key is made here and never leaves the router.
function warp_register() {
	let k = tool('genkey');
	if (!k.ok) return k;
	let now = gmtime();
	let stamp = sprintf('%04d-%02d-%02dT%02d:%02d:%02d.000Z', now.year, now.mon, now.mday, now.hour, now.min, now.sec);
	let r = warp_request('POST', '/reg', {
		key: k.public_key, install_id: '', fcm_token: '', tos: stamp, model: 'PC', type: 'Android', locale: 'en_US'
	});
	if (!r.ok) return r;
	let id = r.data.id, token = r.data.token;
	if (!match(id || '', /^[A-Za-z0-9.-]{1,80}$/) || !match(token || '', /^[A-Za-z0-9._-]{1,200}$/))
		return { ok: false, code: 'warp_refused', error: 'Cloudflare sent an unexpected answer' };
	let conf = r.data.config;
	let on = warp_request('PATCH', `/reg/${id}`, { warp_enabled: true }, token);
	if (!on.ok) on = warp_request('PATCH', `/reg/${id}`, { warp_enabled: true }, token);
	if (!on.ok) return on;
	conf = on.data.config ?? conf;
	let addrs = conf?.interface?.addresses, key = conf?.peers?.[0]?.public_key;
	let v4 = split(addrs?.v4 || '', '/')[0], v6 = split(addrs?.v6 || '', '/')[0];
	if (!match(v4, /^[0-9.]{7,15}$/) || !match(key || '', /^[A-Za-z0-9+\/]{43}=$/) || (v6 && !match(v6, /^[0-9a-f:]+$/)))
		return { ok: false, code: 'warp_refused', error: 'Cloudflare sent an unexpected answer' };
	let node = {
		protocol: 'amneziawg', warp: '1', awg_mask: 'auto', address: WARP_HOST, port: '2408',
		wg_private_key: k.private_key, wg_public_key: key, wg_address: v6 ? `${v4}, ${v6}` : v4,
		wg_dns: '1.1.1.1, 1.0.0.1', wg_mtu: '1280'
	};
	if (!check(node).ok) return { ok: false, code: 'warp_refused', error: 'Cloudflare sent an unexpected answer' };
	return { ok: true, node };
}

// The button "Add WARP": registers, then looks for a port and a masking that work here.
function warp_add(params, resolver, on_phase, cancelled) {
	if (params?.accept_terms !== true) return { ok: false, error: 'the terms of Cloudflare WARP are not accepted' };
	if (!installed()) return { ok: false, missing: true, error: 'AmneziaWG support is not installed' };
	let mask = params?.mask || 'auto';
	if (!(mask in [ 'auto', 'simple', 'quic', 'strong', 'custom' ]))
		return { ok: false, error: 'unknown packet option' };
	let custom_params = '';
	if (mask == 'custom') {
		if (type(params?.params) != 'string')
			return { ok: false, code: 'missing_params', error: 'AmneziaWG parameters are required' };
		if (length(params.params) > 65536)
			return { ok: false, code: 'invalid_params', error: 'the config is too large' };
		custom_params = trim(replace(replace(params.params, '\r\n', '\n'), '\r', '\n'));
		let has_param = length(filter(split(custom_params, '\n'), (l) => {
			let s = trim(l);
			return s != '' && substr(s, 0, 1) != '#' && substr(s, 0, 1) != ';';
		})) > 0;
		if (!has_param)
			return { ok: false, code: 'missing_params', error: 'AmneziaWG parameters are required' };
		let chk = check({
			protocol: 'amneziawg',
			warp: '1',
			awg_mask: 'custom',
			awg_params: custom_params,
			address: WARP_HOST,
			port: '2408',
			wg_private_key: b64enc('0123456789abcdef0123456789abcdef'),
			wg_public_key: b64enc('fedcba9876543210fedcba9876543210'),
			wg_address: '172.16.0.2',
			wg_mtu: '1280'
		});
		if (!chk.ok)
			return chk.missing ? chk : { ok: false, code: 'invalid_params', error: chk.error || 'AmneziaWG parameters are invalid' };
	}
	on_phase('register', null);
	let r = warp_register();
	if (!r.ok) return r;
	let node = r.node;
	node.awg_mask = mask;
	if (mask == 'custom') node.awg_params = custom_params;
	on_phase('connect', null);
	let t = start_temporary({ ...node }, resolver, {
		wait: 240, one_round: true, no_choice: true, cancelled, on_state: (st) => on_phase('connect', st)
	});
	t.stop();
	if (t.ok) node.port = `${t.status.port}`;
	return { ok: true, node, connected: t.ok, mask: t.status?.mask, port: t.status?.port };
}

return {
	BIN, is_awg, installed, check, needed_nodes, plan, attach_running, open_for, start_temporary, status, import_text, warp_add
};
