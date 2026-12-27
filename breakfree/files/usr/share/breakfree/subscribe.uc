#!/usr/bin/ucode -S
// Multi-format VPN subscription parser & diff-aware updater for breakfree.
// Supports:
//   - Plain share-link lists (vless://, hysteria2://, hy2://, naive+https://, trojan://, socks5://)
//   - Base64-encoded share-link lists (standard & URL-safe)
//   - Clash / mihomo YAML `proxies:` blocks (both block-style and inline `{ ... }` flow items)
//
// Usage:
//   ucode subscribe.uc update <sub_id> [--file <path>] [--dry-run] [--apply]

'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const PID = fs.readlink('/proc/self') || `${time()}`;
const load = loadfile(`${LIB}/load.uc`)();
const st_mod = load('status');
const core_mod = st_mod.core;
const subfilter_mod = st_mod.subfilter;
const SUBS_DIR = st_mod.SUBS_DIR || '/etc/breakfree/subs';
const PREVIEW_DIR = `${st_mod.RUN || '/var/run/breakfree'}/sub-preview`;
const PREVIEW_TTL_SEC = 600;
const HWID_FILE = `${st_mod.DIR || '/etc/breakfree'}/hwid`;

function write_sub_cache(sub_id, nodes_arr) {
	if (!fs.stat(st_mod.DIR)) fs.mkdir(st_mod.DIR, 0o755);
	if (!fs.stat(SUBS_DIR)) fs.mkdir(SUBS_DIR, 0o700);
	fs.chmod(SUBS_DIR, 0o700);
	let dest = `${SUBS_DIR}/${sub_id}.json`;
	let tmp = `${SUBS_DIR}/.${sub_id}.${PID}.tmp`;
	let content = sprintf('%.J\n', nodes_arr);
	if (fs.readfile(dest) == content) return true; // spare the flash
	let fd = fs.open(tmp, 'w', 0o600);
	if (!fd) return false;
	let ok = (fd.write(content) == length(content));
	ok = fd.close() && ok;
	if (ok) fs.chmod(tmp, 0o600);
	if (!ok || !fs.rename(tmp, dest)) {
		fs.unlink(tmp);
		return false;
	}
	fs.chmod(dest, 0o600);
	return true;
}

function write_sub_meta(sub_id, meta) {
	if (!fs.stat(st_mod.DIR)) fs.mkdir(st_mod.DIR, 0o755);
	if (!fs.stat(SUBS_DIR)) fs.mkdir(SUBS_DIR, 0o700);
	fs.chmod(SUBS_DIR, 0o700);
	let dest = `${SUBS_DIR}/${sub_id}.meta.json`;
	let tmp = `${SUBS_DIR}/.${sub_id}.meta.${PID}.tmp`;
	let content = sprintf('%.J\n', meta);
	if (fs.readfile(dest) == content) return true; // spare the flash
	let fd = fs.open(tmp, 'w', 0o600);
	if (!fd) return false;
	let ok = (fd.write(content) == length(content));
	ok = fd.close() && ok;
	if (ok) fs.chmod(tmp, 0o600);
	if (!ok || !fs.rename(tmp, dest)) {
		fs.unlink(tmp);
		return false;
	}
	fs.chmod(dest, 0o600);
	return true;
}

function read_sub_meta(sub_id) {
	return st_mod.read_json(`${SUBS_DIR}/${sub_id}.meta.json`) || {};
}

const SUBS_LOCK_DIR = '/var/lock/breakfree-subs.lock.d';
const SUBPROBE_LOCK_DIR = '/var/lock/breakfree-subprobe.lock.d';

function acquire_dir_lock(ldir, max_wait_ms, cancel_path) {
	if (!fs.stat('/var/lock')) fs.mkdir('/var/lock', 0o755);
	let tries = int((max_wait_ms || 10000) / 100);
	if (tries < 1) tries = 1;
	for (let i = 0; i < tries; i++) {
		if (cancel_path && fs.stat(cancel_path)) return false;
		if (fs.mkdir(ldir, 0o700)) {
			fs.writefile(`${ldir}/pid`, `${PID}\n`);
			return true;
		}
		let lp = trim(fs.readfile(`${ldir}/pid`) || '');
		if (lp != '' && (!match(lp, /^[0-9]+$/) || !fs.stat(`/proc/${lp}`))) {
			fs.unlink(`${ldir}/pid`);
			fs.rmdir(ldir);
			continue;
		}
		sleep(100);
	}
	return false;
}

function release_dir_lock(ldir) {
	let lp = trim(fs.readfile(`${ldir}/pid`) || '');
	if (lp == '' || lp == PID) {
		fs.unlink(`${ldir}/pid`);
		fs.rmdir(ldir);
	}
}

function acquire_subs_lock(cancel_path) {
	return acquire_dir_lock(SUBS_LOCK_DIR, 10000, cancel_path);
}

function release_subs_lock() {
	release_dir_lock(SUBS_LOCK_DIR);
}

function acquire_subprobe_lock(max_wait_ms, cancel_path) {
	return acquire_dir_lock(SUBPROBE_LOCK_DIR, max_wait_ms || 5000, cancel_path);
}

function release_subprobe_lock() {
	release_dir_lock(SUBPROBE_LOCK_DIR);
}

function delete_sub_nodes(ids) {
	let want = {};
	let n_want = 0;
	for (let id in (ids || [])) {
		if (st_mod.match.is_section(id)) {
			want[id] = true;
			n_want++;
		}
	}
	if (n_want == 0)
		return { ok: true, removed: 0 };
	if (!acquire_subs_lock())
		return { ok: false, error: 'Subscription cache lock is busy; try again.' };
	let removed = 0;
	for (let fn in (fs.lsdir(SUBS_DIR) || [])) {
		if (substr(fn, -5) != '.json' || substr(fn, -10) == '.meta.json') continue;
		let p = `${SUBS_DIR}/${fn}`;
		let arr = st_mod.read_json(p);
		if (type(arr) != 'array') continue;
		let kept = filter(arr, (n) => !want[n.id]);
		if (length(kept) != length(arr)) {
			removed += (length(arr) - length(kept));
			let tmp = `${p}.${PID}.tmp`;
			let fd = fs.open(tmp, 'w', 0o600);
			if (fd) {
				let body = sprintf('%.J\n', kept);
				let ok = (fd.write(body) == length(body));
				ok = fd.close() && ok;
				if (ok) {
					fs.chmod(tmp, 0o600);
					fs.rename(tmp, p);
					fs.chmod(p, 0o600);
				}
				else {
					fs.unlink(tmp);
				}
			}
		}
	}
	release_subs_lock();
	return { ok: true, removed };
}

function delete_subscription_cache(sub_id) {
	if (!st_mod.match.is_section(sub_id)) return false;
	if (!acquire_subs_lock()) return false;
	for (let p in [ `${SUBS_DIR}/${sub_id}.json`, `${SUBS_DIR}/${sub_id}.meta.json` ])
		if (fs.stat(p)) fs.unlink(p);
	release_subs_lock();
	return true;
}

function stable_id(sub_id, key) {
	let s = `${sub_id}\0${lc(trim(key || ''))}`;
	let h1 = 0x811c9dc5;
	let h2 = 0x01000193;
	for (let i = 0; i < length(s); i++) {
		let c = ord(s, i);
		h1 = ((h1 ^ c) * 16777619) & 0x7fffffff;
		h2 = (((h2 << 5) - h2) ^ c) & 0x7fffffff;
	}
	return sprintf('sub_%05x%05x', h1 & 0xfffff, h2 & 0xfffff);
}

function unquote(v) {
	if (type(v) != 'string')
		return '';
	let s = trim(v);
	if (length(s) >= 2) {
		let first = substr(s, 0, 1);
		let last = substr(s, -1);
		if ((first == '"' && last == '"') || (first == "'" && last == "'"))
			return substr(s, 1, length(s) - 2);
	}
	return s;
}

function strip_comment(line) {
	let in_sq = false;
	let in_dq = false;
	for (let i = 0; i < length(line); i++) {
		let c = substr(line, i, 1);
		if (c == "'" && !in_dq) in_sq = !in_sq;
		else if (c == '"' && !in_sq) in_dq = !in_dq;
		else if (c == '#' && !in_sq && !in_dq && (i == 0 || substr(line, i - 1, 1) == ' ' || substr(line, i - 1, 1) == '\t'))
			return substr(line, 0, i);
	}
	return line;
}

function parse_mbps(v) {
	if (v == null) return '';
	let m = match(`${v}`, /([0-9]+)/);
	return m ? m[1] : '';
}

function is_truthy(v) {
	let s = lc(trim(`${v ?? ''}`));
	return s == 'true' || s == '1' || s == 'yes';
}

// Parse a YAML flow mapping like `{ name: "A", type: hysteria2, reality-opts: { public-key: x } }`
function parse_flow_map(text) {
	let s = trim(text);
	if (substr(s, 0, 1) != '{' || substr(s, -1) != '}')
		return null;
	s = substr(s, 1, length(s) - 2);

	let pairs = [];
	let cur = '';
	let depth = 0;
	let in_sq = false;
	let in_dq = false;
	for (let i = 0; i < length(s); i++) {
		let c = substr(s, i, 1);
		if (c == "'" && !in_dq) in_sq = !in_sq;
		else if (c == '"' && !in_sq) in_dq = !in_dq;
		else if (!in_sq && !in_dq) {
			if (c == '{' || c == '[') depth++;
			else if (c == '}' || c == ']') depth--;
			else if (c == ',' && depth == 0) {
				push(pairs, cur);
				cur = '';
				continue;
			}
		}
		cur += c;
	}
	if (trim(cur) != '')
		push(pairs, cur);

	let obj = {};
	for (let pair in pairs) {
		let col = index(pair, ':');
		if (col < 0) continue;
		let k = unquote(substr(pair, 0, col));
		let val = trim(substr(pair, col + 1));
		if (substr(val, 0, 1) == '{' && substr(val, -1) == '}')
			obj[k] = parse_flow_map(val);
		else
			obj[k] = unquote(val);
	}
	return obj;
}

// Parse Clash/mihomo YAML `proxies:` block into an array of raw proxy maps.
function parse_clash_proxies(text) {
	let lines = split(replace(text, /\r\n/g, '\n'), '\n');
	let in_proxies = false;
	let base_indent = -1;
	let items = [];
	let cur = null;
	let cur_subkey = null;
	let cur_subsubkey = null;
	let cur_sub_indent = -1;
	let item_indent = -1;

	for (let raw in lines) {
		let clean = strip_comment(raw);
		if (trim(clean) == '')
			continue;

		let m_ind = match(clean, /^([ ]*)/);
		let ind = m_ind ? length(m_ind[1]) : 0;
		let body = trim(clean);

		if (!in_proxies) {
			if (match(clean, /^proxies:[ \t]*$/)) {
				in_proxies = true;
				base_indent = ind;
			}
			continue;
		}

		// Leaving top-level `proxies:` section
		if (ind <= base_indent && substr(body, 0, 1) != '-')
			break;

		// New list item
		if (substr(body, 0, 2) == '- ' || body == '-') {
			if (cur) push(items, cur);
			cur = null;
			cur_subkey = null;
			cur_subsubkey = null;
			cur_sub_indent = -1;
			item_indent = ind;
			let rest = trim(substr(body, 1));
			if (substr(rest, 0, 1) == '{') {
				let fm = parse_flow_map(rest);
				if (fm) push(items, fm);
				continue;
			}
			cur = {};
			if (rest != '') {
				let col = index(rest, ':');
				if (col > 0) {
					let k = unquote(substr(rest, 0, col));
					let v = trim(substr(rest, col + 1));
					if (v == '') cur_subkey = k;
					else if (substr(v, 0, 1) == '{') cur[k] = parse_flow_map(v);
					else cur[k] = unquote(v);
				}
			}
			continue;
		}

		if (!cur)
			continue;

		let col = index(body, ':');
		if (col <= 0)
			continue;
		let k = unquote(substr(body, 0, col));
		let v = trim(substr(body, col + 1));

		if (cur_subkey && cur_subsubkey && ind > cur_sub_indent) {
			if (type(cur[cur_subkey][cur_subsubkey]) != 'object')
				cur[cur_subkey][cur_subsubkey] = {};
			cur[cur_subkey][cur_subsubkey][k] = unquote(v);
		}
		else if (cur_subkey && ind > item_indent + 2) {
			cur_subsubkey = null;
			if (type(cur[cur_subkey]) != 'object')
				cur[cur_subkey] = {};
			if (v == '') {
				cur_subsubkey = k;
				cur_sub_indent = ind;
				cur[cur_subkey][k] = {};
			}
			else if (substr(v, 0, 1) == '{')
				cur[cur_subkey][k] = parse_flow_map(v);
			else
				cur[cur_subkey][k] = unquote(v);
		}
		else {
			cur_subkey = null;
			cur_subsubkey = null;
			if (v == '') {
				cur_subkey = k;
				cur[k] = {};
			}
			else if (substr(v, 0, 1) == '{') {
				cur[k] = parse_flow_map(v);
			}
			else {
				cur[k] = unquote(v);
			}
		}
	}
	if (cur)
		push(items, cur);
	return items;
}

function normalize_clash_proxy(p) {
	let proto = lc(p.type || '');
	let host = trim(`${p.server || ''}`);
	let port = trim(`${p.port || ''}`);
	if (!host || !port || !match(port, /^[0-9]+$/))
		return null;

	let name = trim(`${p.name || ''}`) || `${proto} ${host}`;
	let base = {
		name,
		address: host,
		port,
		domain_strategy: 'UseIPv4'
	};

	if (proto == 'hysteria2' || proto == 'hy2') {
		let up = parse_mbps(p.up || p['up-mbps']);
		let down = parse_mbps(p.down || p['down-mbps']);
		return {
			...base,
			protocol: 'hysteria2',
			core: 'auto',
			password: `${p.password || ''}`,
			sni: `${p.sni || p.servername || host}`,
			insecure: is_truthy(p['skip-cert-verify']) ? '1' : '0',
			pin_sha256: `${p.fingerprint || p.pinSHA256 || ''}`,
			obfs_type: `${p.obfs || ''}`,
			obfs_password: `${p['obfs-password'] || ''}`,
			hop_ports: `${p.ports || ''}`,
			up_mbps: up || '50',
			down_mbps: down || '100'
		};
	}

	if (proto == 'vless') {
		let ro = (type(p['reality-opts']) == 'object') ? p['reality-opts'] : {};
		let wo = (type(p['ws-opts']) == 'object') ? p['ws-opts'] : {};
		let go = (type(p['grpc-opts']) == 'object') ? p['grpc-opts'] : {};
		let xo = (type(p['xhttp-opts']) == 'object') ? p['xhttp-opts'] : {};
		let sec = ro['public-key'] ? 'reality' : (is_truthy(p.tls) ? 'tls' : 'none');
		let net = lc(`${p.network || 'tcp'}`);
		return {
			...base,
			protocol: 'vless',
			core: 'auto',
			uuid: `${p.uuid || ''}`,
			flow: `${p.flow || ''}`,
			security: sec,
			transport: net,
			sni: `${p.servername || p.sni || host}`,
			fingerprint: `${p['client-fingerprint'] || 'chrome'}`,
			insecure: is_truthy(p['skip-cert-verify']) ? '1' : '0',
			reality_pbk: `${ro['public-key'] || ''}`,
			reality_sid: `${ro['short-id'] || ''}`,
			ws_path: `${wo.path || ''}`,
			ws_host: `${wo.headers?.Host || wo.headers?.host || ''}`,
			grpc_service: `${go['grpc-service-name'] || ''}`,
			xhttp_host: `${xo.host || ''}`,
			xhttp_path: `${xo.path || ''}`,
			xhttp_mode: `${xo.mode || ''}`
		};
	}

	if (proto == 'trojan') {
		let wo = (type(p['ws-opts']) == 'object') ? p['ws-opts'] : {};
		let go = (type(p['grpc-opts']) == 'object') ? p['grpc-opts'] : {};
		let net = lc(`${p.network || 'tcp'}`);
		return {
			...base,
			protocol: 'trojan',
			core: 'auto',
			password: `${p.password || ''}`,
			transport: net,
			sni: `${p.sni || p.servername || host}`,
			fingerprint: `${p['client-fingerprint'] || ''}`,
			insecure: is_truthy(p['skip-cert-verify']) ? '1' : '0',
			ws_path: `${wo.path || ''}`,
			ws_host: `${wo.headers?.Host || wo.headers?.host || ''}`,
			grpc_service: `${go['grpc-service-name'] || ''}`
		};
	}

	if (proto == 'vmess') {
		let wo = (type(p['ws-opts']) == 'object') ? p['ws-opts'] : {};
		let go = (type(p['grpc-opts']) == 'object') ? p['grpc-opts'] : {};
		let net = lc(`${p.network || 'tcp'}`);
		return {
			...base,
			protocol: 'vmess',
			core: 'auto',
			uuid: `${p.uuid || ''}`,
			vmess_security: `${p.cipher || 'auto'}`,
			security: is_truthy(p.tls) ? 'tls' : 'none',
			transport: net,
			sni: `${p.servername || p.sni || host}`,
			fingerprint: `${p['client-fingerprint'] || ''}`,
			insecure: is_truthy(p['skip-cert-verify']) ? '1' : '0',
			ws_path: `${wo.path || ''}`,
			ws_host: `${wo.headers?.Host || wo.headers?.host || ''}`,
			grpc_service: `${go['grpc-service-name'] || ''}`
		};
	}

	if (proto == 'tuic') {
		return {
			...base,
			protocol: 'tuic',
			core: 'sing-box',
			uuid: `${p.uuid || ''}`,
			password: `${p.password || ''}`,
			sni: `${p.sni || p.servername || host}`,
			congestion_control: `${p['congestion-controller'] || 'bbr'}`,
			udp_relay_mode: `${p['udp-relay-mode'] || 'native'}`,
			insecure: is_truthy(p['skip-cert-verify']) ? '1' : '0'
		};
	}

	if (proto == 'anytls') {
		return {
			...base,
			protocol: 'anytls',
			core: 'sing-box',
			password: `${p.password || ''}`,
			sni: `${p.sni || p.servername || host}`,
			fingerprint: `${p['client-fingerprint'] || ''}`,
			insecure: is_truthy(p['skip-cert-verify']) ? '1' : '0'
		};
	}

	if (proto == 'wireguard') {
		let addrs = [];
		if (p.ip) push(addrs, index(`${p.ip}`, '/') >= 0 ? `${p.ip}` : `${p.ip}/32`);
		if (p.ipv6) push(addrs, index(`${p.ipv6}`, '/') >= 0 ? `${p.ipv6}` : `${p.ipv6}/128`);
		return {
			...base,
			protocol: 'wireguard',
			core: 'auto',
			wg_private_key: `${p['private-key'] || ''}`,
			wg_public_key: `${p['public-key'] || ''}`,
			wg_preshared_key: `${p['pre-shared-key'] || ''}`,
			wg_address: length(addrs) ? join(',', addrs) : '10.0.0.2/32',
			wg_mtu: `${p.mtu || 1280}`
		};
	}

	if (proto == 'ss' || proto == 'shadowsocks') {
		return {
			...base,
			protocol: 'shadowsocks',
			core: 'auto',
			method: `${p.cipher || '2022-blake3-aes-128-gcm'}`,
			password: `${p.password || ''}`,
			udp_over_tcp: is_truthy(p['udp-over-tcp']) ? '1' : '0'
		};
	}

	if (proto == 'http') {
		return {
			...base,
			protocol: 'http',
			core: 'auto',
			username: `${p.username || ''}`,
			password: `${p.password || ''}`,
			security: is_truthy(p.tls) ? 'tls' : 'none',
			sni: `${p.sni || host}`
		};
	}

	if (proto == 'naive') {
		return {
			...base,
			protocol: 'naive',
			core: 'sing-box',
			username: `${p.username || ''}`,
			password: `${p.password || ''}`,
			sni: `${p.sni || p.servername || host}`
		};
	}

	if (proto == 'socks5') {
		return {
			...base,
			protocol: 'socks',
			core: 'auto',
			username: `${p.username || ''}`,
			password: `${p.password || ''}`
		};
	}

	return null;
}

function try_b64_decode(raw) {
	let s = replace(raw, /[ \t\r\n]/g, '');
	if (length(s) < 12 || !match(s, /^[A-Za-z0-9+/_=-]+$/))
		return null;
	s = replace(replace(s, /-/g, '+'), /_/g, '/');
	while (length(s) % 4 != 0)
		s += '=';
	let dec = b64dec(s);
	if (!dec)
		return null;
	if (match(dec, /(vless|vmess|hysteria2|hy2|naive\+https|trojan|ss|tuic|anytls|http|https|socks5):\/\//i))
		return dec;
	return null;
}

function sb_extract_ech(tls) {
	if (type(tls?.ech) != 'object' || !tls.ech.enabled)
		return '';
	let cfg = tls.ech.config;
	if (type(cfg) == 'array' && length(cfg) > 0)
		return trim(join('\n', cfg));
	if (type(cfg) == 'string')
		return trim(cfg);
	return '';
}

function sb_bool(v) {
	return (v === true);
}

function sb_str(v) {
	return (type(v) == 'string') ? trim(v) : '';
}

function sb_host(v) {
	let s = sb_str(v);
	if (s == '' || match(s, /[ \t\r\n]/))
		return null;
	return s;
}

function sb_port(v) {
	if (type(v) == 'int')
		return (v >= 1 && v <= 65535) ? `${v}` : null;
	if (type(v) == 'string' && match(trim(v), /^[0-9]+$/)) {
		let p = +trim(v);
		return (p >= 1 && p <= 65535) ? `${p}` : null;
	}
	return null;
}

function sb_parse_server_ports(raw) {
	let toks = [];
	if (type(raw) == 'array') {
		for (let r in raw) {
			if (type(r) != 'string' && type(r) != 'int') return null;
			let s = trim(`${r}`);
			if (s != '') push(toks, s);
		}
	}
	else if (type(raw) == 'string') {
		for (let r in split(raw, ',')) {
			let s = trim(r);
			if (s != '') push(toks, s);
		}
	}
	else {
		return null;
	}
	if (!length(toks)) return null;
	let norm = [];
	let first_port = null;
	for (let tok in toks) {
		let m = match(tok, /^([0-9]+)([:-]([0-9]+))?$/);
		if (!m) return null;
		let a = +m[1];
		let b = m[3] ? +m[3] : a;
		if (a < 1 || b > 65535 || a > b) return null;
		if (first_port == null) first_port = `${a}`;
		push(norm, m[3] ? `${a}-${b}` : `${a}`);
	}
	return { hop_ports: join(',', norm), first_port };
}

function normalize_singbox_outbound(o) {
	if (type(o) != 'object' || o == null)
		return null;
	let t = lc(sb_str(o.type));
	if (!(t in [ 'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic', 'anytls', 'naive', 'http', 'socks', 'wireguard' ]))
		return null;

	let name = sb_str(o.tag);
	if (t == 'wireguard') {
		let peer = (type(o.peers) == 'array' && length(o.peers) > 0 && type(o.peers[0]) == 'object') ? o.peers[0] : null;
		let addr = sb_host(peer ? peer.address : o.server);
		let port = sb_port(peer ? peer.port : o.server_port);
		let priv = sb_str(o.private_key);
		let pub = sb_str(peer ? peer.public_key : o.peer_public_key);
		if (!addr || !port || priv == '' || pub == '') return null;
		let local_raw = (o.address != null) ? o.address : o.local_address;
		let local_addr = '10.0.0.2/32';
		if (type(local_raw) == 'array' && length(local_raw)) {
			let parts = filter(map(local_raw, (x) => sb_str(x)), (x) => x != '');
			if (length(parts)) local_addr = join(', ', parts);
		}
		else if (sb_str(local_raw) != '') {
			local_addr = sb_str(local_raw);
		}
		let resv = peer ? peer.reserved : o.reserved;
		let resv_str = (type(resv) == 'array') ? join(',', map(resv, (x) => `${x}`)) : sb_str(resv);
		let mtu = (type(o.mtu) == 'int' && o.mtu >= 576 && o.mtu <= 9000) ? `${o.mtu}` : '1280';
		let keep = peer ? peer.persistent_keepalive_interval : o.persistent_keepalive_interval;
		return {
			name: name || `WG ${addr}`,
			protocol: 'wireguard',
			core: 'auto',
			address: addr,
			port,
			wg_private_key: priv,
			wg_public_key: pub,
			wg_preshared_key: sb_str(peer ? peer.pre_shared_key : o.pre_shared_key),
			wg_address: local_addr,
			wg_reserved: resv_str,
			wg_mtu: mtu,
			wg_keepalive: (type(keep) == 'int' && keep > 0) ? `${keep}` : '',
			udp_fragment: sb_bool(o.udp_fragment) ? '1' : '0',
			domain_strategy: 'UseIPv4'
		};
	}

	let addr = sb_host(o.server);
	let port = sb_port(o.server_port);
	let hy2_hops = null;
	if (t == 'hysteria2' && o.server_ports != null) {
		hy2_hops = sb_parse_server_ports(o.server_ports);
		if (!hy2_hops) return null;
		if (!port) port = hy2_hops.first_port;
	}
	if (!addr || !port)
		return null;

	let n = {
		name: name || `${uc(t)} ${addr}`,
		protocol: t,
		core: (t in [ 'tuic', 'anytls', 'naive' ]) ? 'sing-box' : 'auto',
		address: addr,
		port,
		domain_strategy: 'UseIPv4'
	};
	if (sb_bool(o.tcp_fast_open)) n.tcp_fast_open = '1';
	if (sb_bool(o.tcp_multi_path)) n.tcp_mptcp = '1';
	if (sb_bool(o.udp_fragment)) n.udp_fragment = '1';

	if (o.tls != null && type(o.tls) != 'object')
		return null;
	let tls = (type(o.tls) == 'object') ? o.tls : null;
	if (tls && tls.enabled != null && type(tls.enabled) != 'bool')
		return null;
	if (tls && tls.enabled === true) {
		if (tls.insecure != null && type(tls.insecure) != 'bool')
			return null;
		if (tls.disable_sni != null && type(tls.disable_sni) != 'bool')
			return null;
		if (tls.reality != null && type(tls.reality) != 'object')
			return null;
		if (tls.reality && tls.reality.enabled != null && type(tls.reality.enabled) != 'bool')
			return null;
		n.sni = sb_str(tls.server_name) || addr;
		if (type(tls.alpn) == 'array' && length(tls.alpn)) {
			let alpn = filter(map(tls.alpn, (x) => sb_str(x)), (x) => x != '');
			if (length(alpn)) n.alpn = join(',', alpn);
		}
		if (tls.insecure === true) n.insecure = '1';
		if (tls.disable_sni === true) n.disable_sni = '1';
		if (type(tls.utls) == 'object' && sb_str(tls.utls.fingerprint) != '')
			n.fingerprint = sb_str(tls.utls.fingerprint);
		let ech = sb_extract_ech(tls);
		if (ech != '') n.ech_config = ech;
		if (tls.reality?.enabled === true) {
			let pbk = sb_str(tls.reality.public_key);
			if (pbk == '') return null;
			n.security = 'reality';
			n.reality_pbk = pbk;
			n.reality_sid = sb_str(tls.reality.short_id);
		}
		else {
			n.security = 'tls';
		}
	}
	else if (t in [ 'vless', 'vmess', 'trojan', 'http' ]) {
		n.security = 'none';
	}

	if (o.transport != null && type(o.transport) != 'object')
		return null;
	let tr = (type(o.transport) == 'object') ? o.transport : null;
	if (tr && (t in [ 'vless', 'vmess', 'trojan' ])) {
		let trt = lc(sb_str(tr.type) || 'tcp');
		if (trt == 'ws') {
			n.transport = 'ws';
			n.ws_path = sb_str(tr.path) || '/';
			if (type(tr.headers) == 'object' && sb_str(tr.headers.Host) != '')
				n.ws_host = sb_str(tr.headers.Host);
			if (type(tr.max_early_data) == 'int' && tr.max_early_data > 0)
				n.ws_max_early_data = `${tr.max_early_data}`;
			if (sb_str(tr.early_data_header_name) != '')
				n.ws_early_header = sb_str(tr.early_data_header_name);
		}
		else if (trt == 'grpc') {
			n.transport = 'grpc';
			n.grpc_service = sb_str(tr.service_name);
		}
		else if (trt == 'httpupgrade') {
			n.transport = 'httpupgrade';
			n.ws_path = sb_str(tr.path) || '/';
			if (sb_str(tr.host) != '') n.ws_host = sb_str(tr.host);
		}
		else if (trt == 'http') {
			n.transport = 'tcp';
			n.tcp_header_type = 'http';
			n.ws_path = sb_str(tr.path) || '/';
			if (type(tr.host) == 'array' && length(tr.host)) {
				let hosts = filter(map(tr.host, (x) => sb_str(x)), (x) => x != '');
				if (length(hosts)) n.ws_host = join(',', hosts);
			}
			else if (sb_str(tr.host) != '') {
				n.ws_host = sb_str(tr.host);
			}
		}
		else if (trt == 'tcp' || trt == 'raw') {
			n.transport = 'tcp';
		}
		else {
			return null;
		}
	}
	else if (t in [ 'vless', 'vmess', 'trojan' ]) {
		n.transport = 'tcp';
	}

	if (type(o.multiplex) == 'object' && sb_bool(o.multiplex.enabled) && (t in [ 'vless', 'vmess', 'trojan', 'shadowsocks' ])) {
		n.mux = '1';
		if (sb_str(o.multiplex.protocol) != '') n.mux_protocol = sb_str(o.multiplex.protocol);
		if (type(o.multiplex.max_connections) == 'int' && o.multiplex.max_connections > 0)
			n.mux_concurrency = `${o.multiplex.max_connections}`;
		if (sb_bool(o.multiplex.padding)) n.mux_padding = '1';
	}

	if (t == 'vless') {
		let uuid = sb_str(o.uuid);
		if (uuid == '') return null;
		n.uuid = uuid;
		if (sb_str(o.flow) != '') n.flow = sb_str(o.flow);
		if (sb_str(o.packet_encoding) != '') n.packet_encoding = sb_str(o.packet_encoding);
	}
	else if (t == 'vmess') {
		let uuid = sb_str(o.uuid);
		if (uuid == '') return null;
		n.uuid = uuid;
		n.vmess_security = sb_str(o.security) || 'auto';
		if (sb_bool(o.global_padding)) n.vmess_global_padding = '1';
		if (sb_bool(o.authenticated_length)) n.vmess_auth_len = '1';
		if (sb_str(o.packet_encoding) != '') n.packet_encoding = sb_str(o.packet_encoding);
	}
	else if (t == 'trojan') {
		let pw = sb_str(o.password);
		if (pw == '') return null;
		n.password = pw;
	}
	else if (t == 'shadowsocks') {
		let method = sb_str(o.method);
		let pw = sb_str(o.password);
		if (method == '' || pw == '') return null;
		n.method = method;
		n.password = pw;
		if (sb_str(o.plugin) != '') n.ss_plugin = sb_str(o.plugin);
		if (sb_str(o.plugin_opts) != '') n.ss_plugin_opts = sb_str(o.plugin_opts);
		if (o.udp_over_tcp === true || (type(o.udp_over_tcp) == 'object' && sb_bool(o.udp_over_tcp.enabled))) {
			n.udp_over_tcp = '1';
			if (type(o.udp_over_tcp) == 'object' && type(o.udp_over_tcp.version) == 'int')
				n.uot_version = `${o.udp_over_tcp.version}`;
		}
	}
	else if (t == 'hysteria2') {
		let pw = sb_str(o.password);
		if (pw == '') return null;
		n.password = pw;
		if (type(o.up_mbps) == 'int' && o.up_mbps > 0) n.up_mbps = `${o.up_mbps}`;
		if (type(o.down_mbps) == 'int' && o.down_mbps > 0) n.down_mbps = `${o.down_mbps}`;
		if (type(o.obfs) == 'object' && sb_str(o.obfs.type) != '') {
			n.obfs_type = sb_str(o.obfs.type);
			n.obfs_password = sb_str(o.obfs.password);
		}
		if (hy2_hops) n.hop_ports = hy2_hops.hop_ports;
		if (sb_str(o.hop_interval) != '') n.hop_interval = sb_str(o.hop_interval);
	}
	else if (t == 'tuic') {
		let uuid = sb_str(o.uuid);
		let pw = sb_str(o.password);
		if (uuid == '' || pw == '') return null;
		n.uuid = uuid;
		n.password = pw;
		n.congestion_control = sb_str(o.congestion_control) || 'bbr';
		n.udp_relay_mode = sb_str(o.udp_relay_mode) || 'native';
		if (sb_bool(o.zero_rtt_handshake)) n.tuic_zero_rtt = '1';
		if (sb_str(o.heartbeat) != '') n.tuic_heartbeat = sb_str(o.heartbeat);
	}
	else if (t == 'anytls') {
		let pw = sb_str(o.password);
		if (pw == '') return null;
		n.password = pw;
		if (sb_str(o.idle_session_check_interval) != '') n.anytls_idle_check = sb_str(o.idle_session_check_interval);
		if (sb_str(o.idle_session_timeout) != '') n.anytls_idle_timeout = sb_str(o.idle_session_timeout);
		if (type(o.min_idle_session) == 'int' && o.min_idle_session > 0) n.anytls_min_idle = `${o.min_idle_session}`;
	}
	else if (t == 'naive') {
		let user = sb_str(o.username);
		let pw = sb_str(o.password);
		if (user == '' || pw == '') return null;
		n.username = user;
		n.password = pw;
		if (type(o.insecure_concurrency) == 'int' && o.insecure_concurrency > 0) n.insecure_concurrency = `${o.insecure_concurrency}`;
		if (sb_bool(o.quic)) n.naive_quic = '1';
		if (sb_str(o.quic_congestion_control) != '') n.naive_quic_cc = sb_str(o.quic_congestion_control);
		if (sb_bool(o.udp_over_tcp)) n.udp_over_tcp = '1';
		if (type(o.extra_headers) == 'object' && o.extra_headers != null)
			n.http_headers = sprintf('%J', o.extra_headers);
	}
	else if (t == 'http') {
		n.username = sb_str(o.username);
		n.password = sb_str(o.password);
		if (sb_str(o.path) != '') n.ws_path = sb_str(o.path);
		if (type(o.headers) == 'object' && o.headers != null)
			n.http_headers = sprintf('%J', o.headers);
	}
	else if (t == 'socks') {
		n.username = sb_str(o.username);
		n.password = sb_str(o.password);
		if (sb_str(o.version) != '') n.socks_version = sb_str(o.version);
		if (sb_bool(o.udp_over_tcp)) n.udp_over_tcp = '1';
	}

	return n;
}

function parse_singbox_json(obj) {
	let nodes = [];
	let skipped = 0;
	let skip_types = { direct: true, block: true, dns: true, selector: true, urltest: true };
	for (let arr in [ obj.outbounds, obj.endpoints ]) {
		if (type(arr) != 'array') continue;
		for (let it in arr) {
			if (type(it) != 'object' || it == null) continue;
			let t = lc(it.type || '');
			if (skip_types[t]) continue;
			let n = normalize_singbox_outbound(it);
			if (n) push(nodes, n);
			else skipped++;
		}
	}
	return { format: 'singbox_json', nodes, skipped };
}

function parse_payload(raw) {
	if (type(raw) != 'string' || trim(raw) == '')
		return { format: 'empty', nodes: [], skipped: 0 };

	// 1. sing-box JSON config ({ "outbounds": [...] } / { "endpoints": [...] })
	let trimmed = trim(raw);
	if (substr(trimmed, 0, 1) == '{') {
		let j = null;
		try { j = json(trimmed); } catch (e) { j = null; }
		if (type(j) == 'object' && j != null && (type(j.outbounds) == 'array' || type(j.endpoints) == 'array'))
			return parse_singbox_json(j);
	}

	// 2. Clash / mihomo YAML detection
	if (match(raw, /(^|\n)proxies:[ \t]*(\r?\n)/)) {
		let items = parse_clash_proxies(raw);
		let nodes = [];
		let skipped = 0;
		for (let it in items) {
			let n = normalize_clash_proxy(it);
			if (n) push(nodes, n);
			else skipped++;
		}
		return { format: 'clash_yaml', nodes, skipped };
	}

	// 3. Base64-encoded URI list or plain URI list
	let text = raw;
	let fmt = 'plain_uri';
	let dec = try_b64_decode(raw);
	if (dec) {
		text = dec;
		fmt = 'base64_uri';
	}

	let nodes = [];
	let skipped = 0;
	for (let line in split(replace(text, /\r\n/g, '\n'), '\n')) {
		let l = trim(line);
		if (l == '' || substr(l, 0, 1) == '#')
			continue;
		let r = core_mod.parse_share_link(l);
		if (r && r.node)
			push(nodes, r.node);
		else
			skipped++;
	}
	return { format: fmt, nodes, skipped };
}

function resolve_user_agents(sub) {
	let mode = sub.user_agent || 'auto';
	if (mode == 'custom' && trim(sub.custom_user_agent || '') != '')
		return [ trim(sub.custom_user_agent) ];
	if (mode == 'v2ray') return [ 'v2rayN/9.99' ];
	if (mode == 'clash') return [ 'clash-verge/v2.2.0' ];
	if (mode == 'singbox') return [ 'SFA/1.11' ];
	// 'auto': try standard client User-Agents in order until one returns supported nodes
	return [ 'v2rayN/9.99', 'clash-verge/v2.2.0', 'SFA/1.11' ];
}

function make_private_workdir(prefix) {
	let rf = fs.open('/dev/urandom', 'r');
	for (let i = 0; i < 8; i++) {
		let b = rf ? rf.read(8) : null;
		let hex = '';
		if (b && length(b) == 8) {
			for (let j = 0; j < 8; j++)
				hex += sprintf('%02x', ord(b, j));
		}
		else {
			hex = `${PID}-${time()}-${i}`;
		}
		let d = `/tmp/${prefix}-${hex}`;
		if (fs.mkdir(d, 0o700)) {
			if (rf) rf.close();
			fs.chmod(d, 0o700);
			return d;
		}
	}
	if (rf) rf.close();
	return null;
}

function detect_device_info() {
	let ver = '25.12';
	let rel = fs.readfile('/etc/openwrt_release') || '';
	let vm = match(rel, /DISTRIB_RELEASE=['"]?([^'"\r\n]+)['"]?/);
	if (vm && trim(vm[1]) != '')
		ver = substr(subfilter_mod.strip_ctrl(trim(vm[1])), 0, 48);
	let model = trim(fs.readfile('/tmp/sysinfo/model') || '');
	if (model == '')
		model = 'OpenWrt Router';
	else
		model = substr(subfilter_mod.strip_ctrl(model), 0, 64);
	return { os: 'OpenWrt', ver, model };
}

function get_or_create_auto_hwid() {
	let existing = trim(fs.readfile(HWID_FILE) || '');
	if (match(existing, /^[A-Za-z0-9=-]{10,64}$/))
		return existing;

	let seed = trim(fs.readfile('/etc/machine-id') || '');
	if (seed == '') seed = trim(fs.readfile('/sys/class/net/br-lan/address') || '');
	if (seed == '') seed = trim(fs.readfile('/sys/class/net/eth0/address') || '');
	if (seed == '') {
		let rf = fs.open('/dev/urandom', 'r');
		let raw = rf ? rf.read(16) : null;
		if (rf) rf.close();
		if (raw && length(raw) == 16) {
			for (let i = 0; i < 16; i++)
				seed += sprintf('%02x', ord(raw, i));
		}
		else {
			seed = `${PID}-${time()}`;
		}
	}
	let p = fs.popen(`printf '%s' ${st_mod.shell_quote(`breakfree-hwid-v1:${seed}`)} | sha256sum`, 'r');
	let out = p ? trim(p.read('all') || '') : '';
	if (p) p.close();
	let h = substr(split(out, /[ \t]+/)[0] || '', 0, 32);
	if (!match(h, /^[0-9a-f]{32}$/))
		return null;

	if (!fs.stat(st_mod.DIR)) fs.mkdir(st_mod.DIR, 0o755);
	let tmp = `${HWID_FILE}.${PID}.tmp`;
	let fd = fs.open(tmp, 'w', 0o600);
	if (fd) {
		fd.write(`${h}\n`);
		fd.close();
		fs.chmod(tmp, 0o600);
		if (!fs.rename(tmp, HWID_FILE))
			fs.unlink(tmp);
		else
			fs.chmod(HWID_FILE, 0o600);
	}
	return h;
}

function clean_hdr_val(s, max_len) {
	let v = trim(subfilter_mod.strip_ctrl(`${s ?? ''}`));
	return (max_len && length(v) > max_len) ? substr(v, 0, max_len) : v;
}

function escape_curl_cfg(s) {
	let out = replace(`${s ?? ''}`, /\\/g, '\\\\');
	return replace(out, /"/g, '\\"');
}

function has_ctrl_or_space(s) {
	let n = length(s);
	for (let i = 0; i < n; i++) {
		let c = ord(s, i);
		if (c <= 0x20 || c == 0x7f) return true;
	}
	return false;
}

function url_host_scheme(u) {
	let s = trim(`${u || ''}`);
	if (s == '' || index(s, '\\') >= 0 || has_ctrl_or_space(s))
		return null;
	let m = match(s, /^(https?):\/\/([^\/?#]+)/i);
	if (!m) return null;
	let scheme = lc(m[1]);
	let auth = m[2];
	// Reject userinfo (`user:pass@host`) and ambiguous authority characters completely
	if (auth == '' || index(auth, '@') >= 0 || index(auth, '\\') >= 0)
		return null;
	let host = '';
	let port = '';
	if (substr(auth, 0, 1) == '[') {
		let rb = index(auth, ']');
		if (rb <= 1) return null;
		host = lc(substr(auth, 1, rb - 1));
		let rest = substr(auth, rb + 1);
		if (rest != '') {
			let pm = match(rest, /^:([0-9]{1,5})$/);
			if (!pm) return null;
			let pn = +pm[1];
			if (pn < 1 || pn > 65535) return null;
			port = `${pn}`;
		}
		if (!match(host, /^[0-9a-f:.]+$/)) return null;
	}
	else {
		let col = index(auth, ':');
		if (col >= 0) {
			host = lc(substr(auth, 0, col));
			let rest = substr(auth, col + 1);
			if (!match(rest, /^[0-9]{1,5}$/)) return null;
			let pn = +rest;
			if (pn < 1 || pn > 65535) return null;
			port = `${pn}`;
		}
		else {
			host = lc(auth);
		}
		if (host == '' || index(host, ':') >= 0 || index(host, '[') >= 0 || index(host, ']') >= 0)
			return null;
	}
	if (port == '')
		port = (scheme == 'https') ? '443' : '80';
	return { scheme, host, port };
}

function resolve_redirect_url(base_url, loc) {
	let l = clean_hdr_val(loc, 2048);
	if (l == '' || index(l, '\\') >= 0) return null;
	if (match(l, /^https?:\/\//i))
		return url_host_scheme(l) ? l : null;
	let bm = match(base_url, /^(https?:\/\/[^\/?#]+)/i);
	if (!bm) return null;
	if (substr(l, 0, 2) == '//') {
		let sc = match(base_url, /^(https?):/i);
		if (!sc) return null;
		let cand = `${lc(sc[1])}:${l}`;
		return url_host_scheme(cand) ? cand : null;
	}
	if (substr(l, 0, 1) == '/')
		return `${bm[1]}${l}`;
	let base_no_q = split(split(base_url, '#')[0], '?')[0];
	let slash = rindex(base_no_q, '/');
	let prefix = (slash > 8) ? substr(base_no_q, 0, slash + 1) : `${bm[1]}/`;
	return `${prefix}${l}`;
}

function decode_profile_title(raw) {
	let v = clean_hdr_val(raw, 512);
	if (v == '') return null;
	if (lc(substr(v, 0, 7)) == 'base64:') {
		let b = replace(trim(substr(v, 7)), /[ \t\r\n]+/g, '');
		b = replace(replace(b, /-/g, '+'), /_/g, '/');
		while (length(b) % 4 != 0) b += '=';
		let dec = b64dec(b);
		if (type(dec) != 'string' || dec == '') return null;
		v = clean_hdr_val(dec, 80);
	}
	else {
		v = substr(v, 0, 80);
	}
	return (v != '') ? v : null;
}

function parse_userinfo_header(raw) {
	let v = clean_hdr_val(raw, 256);
	if (v == '') return null;
	let out = {};
	let any = false;
	for (let part in split(v, ';')) {
		let eq = index(part, '=');
		if (eq <= 0) continue;
		let k = lc(trim(substr(part, 0, eq)));
		let val = trim(substr(part, eq + 1));
		if (!(k in [ 'upload', 'download', 'total', 'expire' ])) continue;
		if (val == '' || !match(val, /^[0-9]+(\.[0-9]+)?$/)) continue;
		let num = +val;
		if (k == 'expire' && num > 100000000000)
			num = int(num / 1000);
		out[k] = num;
		any = true;
	}
	return any ? out : null;
}

function parse_response_headers(hdr_txt) {
	let blocks = [];
	let cur = {};
	let status_code = 0;
	for (let line in split(replace(hdr_txt || '', /\r\n/g, '\n'), '\n')) {
		let hm = match(line, /^HTTP\/[0-9.]+[ \t]+([0-9]{3})/i);
		if (hm) {
			cur = { _code: +hm[1] };
			status_code = +hm[1];
			push(blocks, cur);
			continue;
		}
		let col = index(line, ':');
		if (col > 0 && length(blocks) > 0) {
			let k = lc(trim(substr(line, 0, col)));
			let v = trim(substr(line, col + 1));
			cur[k] = v;
		}
	}
	let last = length(blocks) ? blocks[length(blocks) - 1] : {};
	let meta = {
		http_code: status_code,
		location: last['location'] || null,
		title: decode_profile_title(last['profile-title'] || ''),
		userinfo: parse_userinfo_header(last['subscription-userinfo'] || ''),
		provider_interval_hours: null,
		hwid_state: null
	};
	let piv = trim(last['profile-update-interval'] || '');
	if (match(piv, /^[0-9]+$/)) {
		let h = +piv;
		if (h >= 1 && h <= 720) meta.provider_interval_hours = h;
	}
	if (last['x-hwid-max-devices-reached'] != null || last['x-hwid-limit'] != null)
		meta.hwid_state = 'limit_reached';
	else if (last['x-hwid-not-supported'] != null)
		meta.hwid_state = 'required';
	return meta;
}

function map_curl_error(rc) {
	if (rc == 5) return 'Could not resolve proxy host.';
	if (rc == 6) return 'Could not resolve subscription host.';
	if (rc == 7) return 'Could not connect to subscription server.';
	if (rc == 28) return 'Subscription download timed out.';
	if (rc == 35 || rc == 60) return 'TLS handshake or certificate verification failed.';
	if (rc == 56) return 'Connection reset while downloading subscription.';
	if (rc == 63) return 'Subscription exceeds 8 MB safety limit.';
	if (rc == 97) return 'Proxy tunnel rejected subscription connection.';
	return `Subscription download failed (curl exit ${rc}).`;
}

function build_hwid_headers(sub, url) {
	if (sub.send_hwid != '1') return { ok: true, headers: [] };
	let hs = url_host_scheme(url);
	if (!hs || hs.scheme != 'https')
		return { ok: false, error: 'HWID device headers require an https:// subscription URL.' };

	let hv = clean_hdr_val(sub.hwid || '', 64);
	if (hv != '') {
		if (!match(hv, /^[A-Za-z0-9=-]{10,64}$/))
			return { ok: false, error: 'Custom HWID must be 10-64 characters matching A-Za-z0-9=-.' };
	}
	else {
		hv = get_or_create_auto_hwid();
		if (!hv)
			return { ok: false, error: 'Failed to generate automatic device HWID.' };
	}
	let dev = detect_device_info();
	let dos = clean_hdr_val(sub.device_os || dev.os, 48) || dev.os;
	let vos = clean_hdr_val(sub.ver_os || dev.ver, 48) || dev.ver;
	let dmod = clean_hdr_val(sub.device_model || dev.model, 64) || dev.model;
	return {
		ok: true,
		headers: [
			`x-hwid: ${hv}`,
			`x-device-os: ${dos}`,
			`x-ver-os: ${vos}`,
			`x-device-model: ${dmod}`
		]
	};
}

const DEVICE_HEADER_PREFIXES = [ 'x-hwid:', 'x-device-os:', 'x-ver-os:', 'x-device-model:' ];

function is_device_header(h) {
	let low = lc(`${h || ''}`);
	for (let p in DEVICE_HEADER_PREFIXES)
		if (substr(low, 0, length(p)) == p) return true;
	return false;
}

function fetch_url(url, ua, opts) {
	opts ??= {};
	let clean_url = trim(url || '');
	let orig_hs = url_host_scheme(clean_url);
	if (!orig_hs || !match(clean_url, /^https?:\/\/[^ \t\r\n]+$/i))
		return { ok: false, fatal: true, error: 'Invalid subscription URL (must start with http:// or https:// without userinfo).' };

	let clean_ua = clean_hdr_val(ua || 'v2rayN/9.99', 160) || 'v2rayN/9.99';
	let work = make_private_workdir('bf-sub');
	if (!work)
		return { ok: false, fatal: true, error: 'Failed to create temporary directory.' };

	let curl_pid_path = `${work}/curl.pid`;
	let register_child = () => {
		if (!opts.child_path) return;
		try {
			let cur = st_mod.read_json(opts.child_path) || {};
			cur.work_dir = work;
			cur.curl_pid_path = curl_pid_path;
			fs.writefile(opts.child_path, sprintf('%.J\n', cur));
		} catch (e) {}
	};
	let unregister_child = () => {
		if (!opts.child_path) return;
		try {
			let cur = st_mod.read_json(opts.child_path);
			if (cur && cur.work_dir == work) {
				delete cur.work_dir;
				if (cur.curl_pid_path == curl_pid_path) delete cur.curl_pid_path;
				fs.writefile(opts.child_path, sprintf('%.J\n', cur));
			}
		} catch (e) {}
	};

	let cleanup = () => {
		system(`rm -rf ${st_mod.shell_quote(work)}`);
		unregister_child();
	};
	let max_bytes = 8388608;
	let cur_url = clean_url;
	let base_headers = opts.headers || [];
	let max_time = +(opts.max_time || 20);
	if (max_time < 3) max_time = 3;
	if (max_time > 30) max_time = 30;
	let attempt_deadline = time() + max_time;

	let body = null;
	let meta = null;
	let final_rc = 0;

	register_child();

	// Manual redirect loop (up to 5 hops) so ALL device/HWID headers are restricted
	// strictly to the original HTTPS origin and total wall-clock timeout is enforced across hops.
	for (let hop = 0; hop < 6; hop++) {
		if (opts.cancel_path && fs.stat(opts.cancel_path)) {
			cleanup();
			return { ok: false, fatal: true, error: 'Cancelled.' };
		}
		let rem = attempt_deadline - time();
		if (rem <= 0) {
			cleanup();
			return { ok: false, fatal: true, rc: 28, meta, error: map_curl_error(28) };
		}
		let hop_time = (rem < 2) ? 2 : rem;
		let conn_time = (hop_time < 8) ? hop_time : 8;

		let cfg_p = `${work}/curl.cfg`;
		let hdr_p = `${work}/resp.hdr`;
		let body_p = `${work}/resp.body`;
		fs.unlink(hdr_p);
		fs.unlink(body_p);

		let cur_hs = url_host_scheme(cur_url);
		if (!cur_hs) {
			cleanup();
			return { ok: false, fatal: true, meta, error: 'Subscription redirected to an unsupported URL.' };
		}
		let same_https_origin = (orig_hs.scheme == 'https' && cur_hs.scheme == 'https' && cur_hs.host == orig_hs.host && cur_hs.port == orig_hs.port);

		let lines = [
			`url = "${escape_curl_cfg(cur_url)}"`,
			`user-agent = "${escape_curl_cfg(clean_ua)}"`,
			`connect-timeout = ${conn_time}`,
			`max-time = ${hop_time}`,
			`max-filesize = ${max_bytes}`,
			`proto = "=http,https"`,
			`proto-redir = "=http,https"`,
			`max-redirs = 0`,
			`dump-header = "${escape_curl_cfg(hdr_p)}"`,
			`output = "${escape_curl_cfg(body_p)}"`
		];
		if (opts.socks_port) {
			push(lines, `proxy = "socks5h://127.0.0.1:${opts.socks_port}"`);
			push(lines, `noproxy = ""`);
		}
		else if (opts.iface) {
			push(lines, `interface = "${escape_curl_cfg(opts.iface)}"`);
		}
		for (let h in base_headers) {
			if (is_device_header(h) && !same_https_origin) continue;
			push(lines, `header = "${escape_curl_cfg(h)}"`);
		}

		let fd = fs.open(cfg_p, 'w', 0o600);
		if (!fd) {
			cleanup();
			return { ok: false, fatal: true, error: 'Failed to write curl configuration.' };
		}
		fd.write(join('\n', lines) + '\n');
		fd.close();
		fs.chmod(cfg_p, 0o600);

		// -q MUST be first to disable ~/.curlrc; --globoff prevents []/{} URL globbing.
		let rc = system(`sh -c 'echo $$ > "$1"; exec curl -q -sS --globoff -K "$2" </dev/null >/dev/null 2>&1' -- ${st_mod.shell_quote(curl_pid_path)} ${st_mod.shell_quote(cfg_p)}`);
		fs.unlink(curl_pid_path);
		final_rc = rc;
		if (opts.cancel_path && fs.stat(opts.cancel_path)) {
			cleanup();
			return { ok: false, fatal: true, error: 'Cancelled.' };
		}
		let hdr_txt = fs.readfile(hdr_p) || '';
		meta = parse_response_headers(hdr_txt);

		if (rc != 0) {
			let fatal = (rc in [ 5, 6, 7, 28, 35, 56, 60, 63, 97 ]);
			cleanup();
			return { ok: false, fatal, rc, meta, error: map_curl_error(rc) };
		}

		if (meta.http_code in [ 301, 302, 303, 307, 308 ] && meta.location) {
			if (hop >= 5) {
				cleanup();
				return { ok: false, fatal: true, meta, error: 'Too many redirects while downloading subscription.' };
			}
			let next_url = resolve_redirect_url(cur_url, meta.location);
			if (!next_url || !match(next_url, /^https?:\/\/[^ \t\r\n]+$/i)) {
				cleanup();
				return { ok: false, fatal: true, meta, error: 'Subscription redirected to an unsupported URL.' };
			}
			cur_url = next_url;
			continue;
		}

		// Inspect HWID rejection headers BEFORE HTTP status (panels vary between 200 and 403/404)
		if (meta.hwid_state == 'limit_reached') {
			cleanup();
			return { ok: false, fatal: true, meta, error: 'Device limit reached at the provider.' };
		}
		if (meta.hwid_state == 'required') {
			cleanup();
			return { ok: false, fatal: true, meta, error: 'Provider requires device identification (enable Send HWID).' };
		}

		if (meta.http_code < 200 || meta.http_code >= 300) {
			cleanup();
			return { ok: false, fatal: false, meta, error: `Subscription server returned HTTP ${meta.http_code || 'error'}.` };
		}

		let st = fs.stat(body_p);
		if (!st || st.size > max_bytes) {
			cleanup();
			return { ok: false, fatal: true, meta, error: 'Subscription exceeds 8 MB safety limit.' };
		}
		body = fs.readfile(body_p);
		break;
	}

	cleanup();
	if (body == null)
		return { ok: false, fatal: false, meta, error: 'Empty subscription response.' };
	return { ok: true, body, meta };
}

function resolve_fetch_via_candidates(via, cfg) {
	let v = trim(`${via || 'direct'}`);
	if (v == '' || v == 'direct')
		return { mode: 'direct' };
	let ifn = core_mod.parse_iface_dest(v);
	if (ifn)
		return { mode: 'iface', iface: ifn };

	let enabled_nodes = {};
	for (let n in (cfg.nodes || []))
		if (n.enabled == '1') enabled_nodes[n.id] = n;
	let bal_map = {};
	for (let b in (cfg.balancers || []))
		if (b.enabled != '0') bal_map[b.id] = b;

	let collect_dest = (dest) => {
		if (!dest || dest == '') return [];
		let d_ifn = core_mod.parse_iface_dest(dest);
		if (d_ifn) return [ { mode: 'iface', iface: d_ifn } ];
		let bid = core_mod.parse_bal_dest(dest);
		if (bid && bal_map[bid]) {
			let out = [];
			for (let m in subfilter_mod.to_arr(bal_map[bid].member)) {
				if (length(out) >= 3) break;
				let m_ifn = core_mod.parse_iface_dest(m);
				if (m_ifn) push(out, { mode: 'iface', iface: m_ifn });
				else if (enabled_nodes[m]) push(out, { mode: 'node', node: enabled_nodes[m] });
			}
			return out;
		}
		if (enabled_nodes[dest]) return [ { mode: 'node', node: enabled_nodes[dest] } ];
		return [];
	};

	if (v == 'active') {
		let list = collect_dest(cfg.profile?.default_node || '');
		if (!length(list)) {
			for (let r in (cfg.rules || [])) {
				if (r.enabled != '1' || r.action != 'proxy') continue;
				if (r.profile && r.profile != '' && r.profile != cfg.profile?.id) continue;
				list = collect_dest(r.node || '');
				if (length(list)) break;
			}
		}
		if (!length(list))
			return { mode: 'error', error: 'No active proxy destination available for subscription download.' };
		return { mode: 'candidates', candidates: list };
	}

	let list = collect_dest(v);
	if (!length(list))
		return { mode: 'error', error: 'Selected download proxy node or balancer is unavailable.' };
	return { mode: 'candidates', candidates: list };
}

function fetch_and_parse_sub(sub, cfg, opts) {
	opts ??= {};
	let url = trim(sub.url || '');
	if (!url)
		return { ok: false, error: 'Subscription has no URL.' };

	let hdr_r = build_hwid_headers(sub, url);
	if (!hdr_r.ok)
		return { ok: false, error: hdr_r.error };

	let uas = resolve_user_agents(sub);
	let deadline = time() + 75;

	let try_uas = (extra_fetch_opts) => {
		let last_err = null;
		let last_parsed = null;
		let last_meta = null;
		let saw_network_err = false;
		for (let ua in uas) {
			if (time() >= deadline) {
				last_err = 'Subscription download timed out.';
				saw_network_err = true;
				break;
			}
			if (opts.cancel_path && fs.stat(opts.cancel_path))
				return { ok: false, fatal: true, error: 'Cancelled.' };
			let rem = deadline - time();
			let f = fetch_url(url, ua, {
				...extra_fetch_opts,
				headers: hdr_r.headers,
				cancel_path: opts.cancel_path,
				child_path: opts.child_path,
				max_time: (rem < 20) ? rem : 20
			});
			last_meta = f.meta || last_meta;
			if (!f.ok) {
				last_err = f.error;
				if (f.fatal) {
					saw_network_err = true;
					break;
				}
				continue;
			}
			let p = parse_payload(f.body);
			last_parsed = p;
			if (length(p.nodes) > 0)
				return { ok: true, parsed: p, meta: f.meta || {}, ua };
			last_err = 'No supported proxy nodes found in subscription.';
		}
		return {
			ok: false,
			network_failed: saw_network_err,
			format: last_parsed?.format || 'empty',
			skipped: last_parsed?.skipped || 0,
			meta: last_meta,
			error: last_err || 'No supported proxy nodes found in subscription.'
		};
	};

	let plan = resolve_fetch_via_candidates(sub.fetch_via, cfg);
	if (plan.mode == 'direct') {
		let r = try_uas({});
		return { ...r, via: 'direct' };
	}
	if (plan.mode == 'iface') {
		let r = try_uas({ iface: plan.iface });
		if (r.ok || sub.fetch_fallback_direct != '1')
			return { ...r, via: `iface:${plan.iface}` };
		let fb = try_uas({});
		return { ...fb, via: fb.ok ? 'direct_fallback' : `iface:${plan.iface}` };
	}
	if (plan.mode == 'error') {
		if (sub.fetch_fallback_direct == '1') {
			let fb = try_uas({});
			return { ...fb, via: fb.ok ? 'direct_fallback' : 'direct' };
		}
		return { ok: false, error: plan.error, via: sub.fetch_via };
	}

	let probe_mod = load('probe');
	let last_res = null;
	for (let cand in plan.candidates) {
		if (time() >= deadline) break;
		if (cand.mode == 'iface') {
			let r = try_uas({ iface: cand.iface });
			if (r.ok) return { ...r, via: `iface:${cand.iface}` };
			last_res = r;
			if (r.meta?.hwid_state) return { ...r, via: `iface:${cand.iface}` };
			continue;
		}
		let r = probe_mod.with_ephemeral_socks(cand.node, st_mod, (ctx) => {
			return try_uas({ socks_port: ctx.port });
		}, { cfg, cancel_path: opts.cancel_path, child_path: opts.child_path, extra_secrets: [ url, sub.hwid || '' ] });
		if (r?.ok)
			return { ...r, via: `node:${cand.node.id}` };
		last_res = r;
		if (r?.meta?.hwid_state)
			return { ...r, via: `node:${cand.node.id}` };
	}

	if (sub.fetch_fallback_direct == '1' && time() < deadline) {
		let fb = try_uas({});
		if (fb.ok)
			return { ...fb, via: 'direct_fallback' };
		last_res = fb;
	}
	return {
		ok: false,
		format: last_res?.format || 'empty',
		skipped: last_res?.skipped || 0,
		meta: last_res?.meta || null,
		via: sub.fetch_via || 'proxy',
		error: last_res?.error || 'Subscription download via proxy failed.'
	};
}

const NODE_FIELDS = [
	'name', 'protocol', 'core', 'address', 'port', 'domain_strategy',
	'uuid', 'username', 'password', 'method', 'sni', 'alpn', 'insecure', 'pin_sha256',
	'tls_verify_name', 'ech_config', 'disable_sni', 'disable_mtu_discovery',
	'up_mbps', 'down_mbps', 'obfs_type', 'obfs_password', 'hop_ports', 'hop_interval',
	'hy2_congestion', 'hy2_bbr_profile', 'hy2_idle_timeout', 'hy2_keepalive',
	'security', 'vmess_security', 'vmess_global_padding', 'vmess_auth_len', 'packet_encoding',
	'transport', 'tcp_header_type', 'flow', 'vless_encryption', 'fingerprint',
	'reality_pbk', 'reality_sid', 'reality_spx', 'reality_pqv',
	'ws_path', 'ws_host', 'ws_max_early_data', 'ws_early_header', 'ws_heartbeat',
	'grpc_service', 'grpc_multi_mode', 'grpc_authority', 'grpc_idle_timeout', 'grpc_health_timeout', 'grpc_initial_window',
	'xhttp_host', 'xhttp_path', 'xhttp_mode', 'xhttp_extra',
	'congestion_control', 'udp_relay_mode', 'tuic_zero_rtt', 'tuic_heartbeat',
	'anytls_idle_check', 'anytls_idle_timeout', 'anytls_min_idle',
	'insecure_concurrency', 'naive_quic', 'naive_quic_cc',
	'ss_plugin', 'ss_plugin_opts', 'udp_over_tcp', 'uot_version',
	'socks_version', 'http_headers',
	'mux', 'mux_concurrency', 'mux_xudp_concurrency', 'mux_xudp_udp443', 'mux_protocol', 'mux_padding',
	'tls_fragment',
	'happy_eyeballs', 'he_try_delay_ms', 'he_interleave', 'he_max_concurrent_try', 'he_prioritize_ipv6',
	'tcp_fast_open', 'tcp_mptcp', 'udp_fragment',
	'tcp_keepalive_interval', 'tcp_keepalive_idle', 'tcp_user_timeout', 'tcp_congestion',
	'wg_private_key', 'wg_public_key', 'wg_preshared_key', 'wg_address', 'wg_reserved', 'wg_mtu',
	'wg_keepalive', 'wg_no_kernel_tun'
];

function node_differs(existing, desired) {
	for (let k in NODE_FIELDS) {
		let a = `${existing[k] ?? ''}`;
		let b = `${desired[k] ?? ''}`;
		if (a != b)
			return true;
	}
	return false;
}

const PROBE_FIELDS = [
	'protocol', 'core', 'address', 'port', 'domain_strategy',
	'uuid', 'username', 'password', 'method', 'sni', 'alpn', 'insecure', 'pin_sha256',
	'tls_verify_name', 'ech_config', 'disable_sni',
	'obfs_type', 'obfs_password', 'hop_ports',
	'security', 'vmess_security', 'vmess_global_padding', 'vmess_auth_len', 'packet_encoding',
	'transport', 'tcp_header_type', 'flow', 'vless_encryption', 'fingerprint',
	'reality_pbk', 'reality_sid', 'reality_spx', 'reality_pqv',
	'ws_path', 'ws_host', 'ws_max_early_data', 'ws_early_header',
	'grpc_service', 'grpc_multi_mode', 'grpc_authority',
	'xhttp_host', 'xhttp_path', 'xhttp_mode', 'xhttp_extra',
	'congestion_control', 'udp_relay_mode', 'tuic_zero_rtt',
	'naive_quic', 'naive_quic_cc', 'ss_plugin', 'ss_plugin_opts', 'udp_over_tcp', 'uot_version',
	'socks_version', 'http_headers', 'mux', 'mux_protocol', 'tls_fragment',
	'wg_private_key', 'wg_public_key', 'wg_preshared_key', 'wg_address', 'wg_reserved', 'wg_mtu',
	'detour'
];

function probe_fields_differ(a, b) {
	if (!a || !b) return true;
	for (let k in PROBE_FIELDS) {
		if (`${a[k] ?? ''}` != `${b[k] ?? ''}`)
			return true;
	}
	return false;
}

function sanitize_preview_label(raw, max_len) {
	let s = trim(subfilter_mod.strip_ctrl(`${raw ?? ''}`));
	if (s == '') return '';
	try {
		let red = load('redact');
		s = red.redact_text(s, []);
	}
	catch (e) {}
	return (max_len && length(s) > max_len) ? substr(s, 0, max_len) : s;
}

function sub_config_sig(sec) {
	if (type(sec) != 'object' || sec == null) return '';
	return sprintf('%J', {
		url: `${sec.url || ''}`,
		liveness_method: `${sec.liveness_method || ''}`,
		name_match: `${sec.name_match || ''}`,
		include: subfilter_mod.to_arr(sec.include),
		exclude: subfilter_mod.to_arr(sec.exclude),
		filter_proto: subfilter_mod.to_arr(sec.filter_proto),
		filter_transport: subfilter_mod.to_arr(sec.filter_transport),
		filter_security: subfilter_mod.to_arr(sec.filter_security),
		filter_info_nodes: `${sec.filter_info_nodes ?? ''}`
	});
}

function extract_raw_cfg(all) {
	let out = { profiles: [], rules: [], acls: [], servers: [], balancers: [], subscriptions: [], nodes: [] };
	for (let id, sec in (all || {})) {
		if (type(sec) != 'object' || sec == null) continue;
		let item = { ...sec, id };
		if (sec['.type'] == 'profile') push(out.profiles, item);
		else if (sec['.type'] == 'rule') push(out.rules, item);
		else if (sec['.type'] == 'acl') push(out.acls, item);
		else if (sec['.type'] == 'server') push(out.servers, item);
		else if (sec['.type'] == 'balancer') push(out.balancers, item);
		else if (sec['.type'] == 'subscription') push(out.subscriptions, item);
		else if (sec['.type'] == 'node') push(out.nodes, item);
	}
	return out;
}

function build_other_sub_nodes(raw_cfg, exclude_sub_id, uci_node_ids) {
	let by_sub = {};
	let all_by_id = {};
	for (let n in raw_cfg.nodes) {
		all_by_id[n.id] = n;
		if (n.subscription && n.subscription != '') {
			by_sub[n.subscription] ??= [];
			push(by_sub[n.subscription], n);
		}
	}
	for (let s in raw_cfg.subscriptions) {
		if (s.id == exclude_sub_id || !st_mod.match.is_section(s.id)) continue;
		by_sub[s.id] ??= [];
		let arr = st_mod.read_json(`${SUBS_DIR}/${s.id}.json`);
		if (type(arr) != 'array') continue;
		let comp = subfilter_mod.compile({
			name_match: s.name_match,
			include: s.include,
			exclude: s.exclude,
			proto: s.filter_proto,
			transport: s.filter_transport,
			security: s.filter_security,
			filter_info_nodes: s.filter_info_nodes
		});
		let lv_cfg = subfilter_mod.normalize_liveness_method(s.liveness_method);
		let lv_m = lv_cfg.ok ? lv_cfg.method : 'off';
		for (let cn in arr) {
			if (type(cn) != 'object' || !cn.id || uci_node_ids[cn.id]) continue;
			let merged = { ...cn, subscription: s.id, enabled: cn.enabled ?? '1', _from_sub_cache: true };
			all_by_id[cn.id] = merged;
			if (!subfilter_mod.node_visibility(merged, comp, lv_m, null).dyn_eligible) continue;
			push(by_sub[s.id], merged);
		}
	}
	return { by_sub, all_by_id };
}

function find_emptied_dynamic_balancer(raw_cfg, sub_id, prev_dyn_nodes, next_dyn_no_lv, next_dyn_with_lv, other_by_sub) {
	let count_for = (b, sub_pool) => {
		let bcomp = subfilter_mod.compile({
			name_match: b.sub_name_match,
			include: b.sub_include,
			exclude: b.sub_exclude,
			proto: b.sub_proto,
			transport: b.sub_transport,
			security: b.sub_security,
			filter_info_nodes: false
		});
		let seen = {};
		let cnt = 0;
		for (let m in subfilter_mod.to_arr(b.member)) {
			if (m != '' && !seen[m]) { seen[m] = true; cnt++; }
		}
		for (let sid in subfilter_mod.to_arr(b.source_sub)) {
			let list = (sid == sub_id) ? sub_pool : (other_by_sub[sid] || []);
			for (let n in list) {
				if (n.enabled != '1' || n._liveness_protected) continue;
				if (!bcomp.test(n).keep) continue;
				if (!seen[n.id]) { seen[n.id] = true; cnt++; }
			}
		}
		return cnt;
	};

	for (let b in raw_cfg.balancers) {
		if (b.enabled == '0') continue;
		let src_subs = subfilter_mod.to_arr(b.source_sub);
		if (!(sub_id in src_subs)) continue;
		let c_prev = count_for(b, prev_dyn_nodes);
		if (c_prev == 0) continue;
		let c_no_lv = count_for(b, next_dyn_no_lv);
		if (c_no_lv == 0) continue;
		let c_with_lv = count_for(b, next_dyn_with_lv);
		if (c_with_lv == 0)
			return b.name || b.id;
	}
	return null;
}

function classify_probe_result(r) {
	if (!r) return 'failed';
	if (r.ok === true) return 'passed';
	if (r.unsupported && r.reason == 'unsupported_method') return 'skipped';
	if (r.inconclusive && r.reason == 'dns_policy') return 'dns_policy';
	if (r.inconclusive) return 'inconclusive';
	if (r.unsupported) return 'unsupported_core';
	return 'failed';
}

function update_subscription(sub_id, opts) {
	opts ??= {};
	if (!st_mod.match.is_section(sub_id))
		return { ok: false, error: 'invalid subscription id' };

	let cur = uci.cursor();
	let sub = cur.get_all('breakfree', sub_id);
	if (!sub || sub['.type'] != 'subscription')
		return { ok: false, error: `subscription "${sub_id}" not found` };

	let lv_cfg = subfilter_mod.normalize_liveness_method(sub.liveness_method);
	let liveness_method = lv_cfg.method;
	let emit_progress = (info) => {
		if (type(opts.on_progress) == 'function')
			opts.on_progress(info);
	};
	let is_cancelled = () => (opts.cancel_path != null && fs.stat(opts.cancel_path) != null);
	let deadline = clock(true)[0] + +(opts.deadline_sec || 420);

	let save_error = (msg, extra_meta) => {
		if (!opts.dry_run) {
			let pm = read_sub_meta(sub_id);
			let next_meta = {
				...pm,
				last_updated: pm.last_updated || +(sub.last_updated || 0),
				last_count: pm.last_count ?? +(sub.last_count || 0),
				last_format: pm.last_format || sub.last_format || '',
				last_error: msg
			};
			if (extra_meta?.http_code) next_meta.http_code = extra_meta.http_code;
			if (extra_meta?.hwid_state) next_meta.hwid_state = extra_meta.hwid_state;
			if (extra_meta?.via) next_meta.via = extra_meta.via;
			if (extra_meta?.liveness_last_attempt) next_meta.liveness_last_attempt = extra_meta.liveness_last_attempt;
			write_sub_meta(sub_id, next_meta);
		}
		return { ok: false, error: msg };
	};

	if (!lv_cfg.ok)
		return save_error(lv_cfg.error);

	let cache_path = `${SUBS_DIR}/${sub_id}.json`;
	let start_sig = sub_config_sig(sub);
	let start_cache_raw = fs.readfile(cache_path);

	emit_progress({ phase: 'fetch', method: liveness_method, cancellable: true });

	let parsed = null;
	let resp_meta = {};
	let used_via = 'direct';
	if (opts.file) {
		let body = fs.readfile(opts.file);
		if (body == null)
			return save_error(`cannot read file ${opts.file}`);
		parsed = parse_payload(body);
		if (length(parsed.nodes) == 0) {
			save_error('No supported proxy nodes found in subscription.');
			return { ok: false, format: parsed.format, skipped: parsed.skipped, error: 'No supported proxy nodes found in subscription.' };
		}
	}
	else {
		let cfg = st_mod.load_config();
		let fr = fetch_and_parse_sub(sub, cfg, { cancel_path: opts.cancel_path, child_path: opts.child_path });
		if (!fr.ok) {
			if (is_cancelled())
				return { ok: false, cancelled: true, error: 'Cancelled.' };
			save_error(fr.error, { http_code: fr.meta?.http_code, hwid_state: fr.meta?.hwid_state, via: fr.via });
			return {
				ok: false,
				format: fr.format || 'empty',
				skipped: fr.skipped || 0,
				hwid_state: fr.meta?.hwid_state || null,
				error: fr.error
			};
		}
		parsed = fr.parsed;
		resp_meta = fr.meta || {};
		used_via = fr.via || 'direct';
	}

	if (is_cancelled())
		return { ok: false, cancelled: true, error: 'Cancelled.' };

	emit_progress({ phase: 'parse', method: liveness_method, cancellable: true });

	// Protect working cache against HTTP 200 responses that contain ONLY placeholder/info lines
	// (e.g. HWID-rejected panels returning vless://...@0.0.0.0:1).
	let filter_info = (sub.filter_info_nodes != '0');
	let usable_count = 0;
	for (let n in parsed.nodes) {
		if (filter_info ? !subfilter_mod.is_info_node(n).is_info : !subfilter_mod.has_hard_info_signal(n))
			usable_count++;
	}
	if (usable_count == 0) {
		let emsg = 'Subscription returned only placeholder/info entries; keeping previous cache.';
		save_error(emsg, { http_code: resp_meta.http_code, hwid_state: resp_meta.hwid_state, via: used_via });
		return { ok: false, format: parsed.format, skipped: parsed.skipped, error: emsg };
	}

	// Collect existing nodes owned by this subscription (JSON cache + UCI overrides/legacy nodes)
	// BEFORE assigning IDs so provider node renames/reorders preserve existing stable IDs.
	let all = cur.get_all('breakfree') || {};
	let raw_cfg = extract_raw_cfg(all);
	let existing = {};
	let cached_map = {};
	let legacy_uci_ids = [];
	let user_override_ids = {};
	let foreign_ids = {};
	let uci_node_ids = {};
	for (let id, sec in all) {
		if (type(sec) == 'object' && sec['.type'] == 'node') {
			uci_node_ids[id] = true;
			if (sec.subscription != sub_id)
				foreign_ids[id] = true;
		}
	}
	let had_cache = fs.stat(cache_path) != null;
	let cached_prev = st_mod.read_json(cache_path);
	let prev_list = [];
	let prev_order = [];
	if (type(cached_prev) == 'array') {
		for (let cn in cached_prev) {
			if (type(cn) == 'object' && cn.id) {
				existing[cn.id] = cn;
				cached_map[cn.id] = cn;
				push(prev_list, cn);
				push(prev_order, cn.id);
			}
		}
	}
	let uci_sub_overrides = [];
	for (let id, sec in all) {
		if (type(sec) == 'object' && sec['.type'] == 'node' && sec.subscription == sub_id) {
			if (!existing[id]) {
				existing[id] = sec;
				push(prev_list, { ...sec, id });
			}
			if (had_cache || sec.user_override == '1') {
				user_override_ids[id] = true;
				push(uci_sub_overrides, { ...sec, id });
			}
			else {
				push(legacy_uci_ids, id);
			}
		}
	}

	// Build desired map with rename-resilient stable IDs:
	// Pass 1: exact name match against unclaimed previous nodes
	// Pass 2: endpoint match (protocol + address + port + cred, then protocol + address + port)
	// Pass 3: deterministic stable_id(sub_id, key), avoiding claimed and foreign UCI IDs
	let desired = {};
	let order = [];
	let claimed_prev = {};
	let assigned_idx = {};

	let endpoint_sig = (n, with_cred) => {
		let base = `${lc(n.protocol || '')}|${lc(trim(`${n.address || ''}`))}|${trim(`${n.port || ''}`)}`;
		if (!with_cred) return base;
		let cred = trim(`${n.uuid || n.password || n.wg_public_key || ''}`);
		return `${base}|${cred}`;
	};

	// Gives every node the first previous node with the same key that nobody has yet. Nodes that share a key
	// are taken in their previous order.
	let assign_by = (key_of) => {
		let waiting = {};
		for (let pn in prev_list) {
			let k = key_of(pn);
			if (k == '' || claimed_prev[pn.id] || foreign_ids[pn.id]) continue;
			waiting[k] ??= { ids: [], pos: 0 };
			push(waiting[k].ids, pn.id);
		}
		for (let idx = 0; idx < length(parsed.nodes); idx++) {
			if (assigned_idx[idx]) continue;
			let w = waiting[key_of(parsed.nodes[idx])];
			while (w && w.pos < length(w.ids)) {
				let id = w.ids[w.pos++];
				if (claimed_prev[id]) continue; // listed twice
				claimed_prev[id] = true;
				assigned_idx[idx] = id;
				break;
			}
		}
	};
	assign_by((n) => trim(`${n.name || ''}`));
	assign_by((n) => endpoint_sig(n, true));
	assign_by((n) => endpoint_sig(n, false));
	for (let idx = 0; idx < length(parsed.nodes); idx++) {
		let n = parsed.nodes[idx];
		let sid = assigned_idx[idx];
		if (!sid || desired[sid] || foreign_ids[sid]) {
			let key = n.name || `${n.protocol}:${n.address}:${n.port}`;
			sid = stable_id(sub_id, key);
			let suffix = 1;
			while (desired[sid] || foreign_ids[sid]) {
				suffix++;
				sid = stable_id(sub_id, `${key}#${suffix}`);
			}
		}
		desired[sid] = n;
		push(order, sid);
	}

	let added = 0;
	let changed = 0;
	let removed = 0;
	let unchanged = 0;
	let summary_nodes = [];
	let next_cache = [];

	for (let sid in order) {
		let n = desired[sid];
		let prev = cached_map[sid] || existing[sid];
		let rec = { id: sid, enabled: (prev?.enabled == '0') ? '0' : '1', subscription: sub_id };
		for (let k in NODE_FIELDS)
			if (n[k] != null && `${n[k]}` != '')
				rec[k] = `${n[k]}`;
		// Preserve local user metadata (group, detour, core) across subscription refreshes
		for (let pk in [ 'group', 'detour', 'core' ])
			if (prev && prev[pk] != null && `${prev[pk]}` != '')
				rec[pk] = `${prev[pk]}`;
		// Preserve prior matching _liveness only temporarily for non-candidate untouched records when probe fields match
		if (liveness_method != 'off' && prev && type(prev._liveness) == 'object' && prev._liveness != null &&
			prev._liveness.method == liveness_method && !probe_fields_differ(prev, rec))
			rec._liveness = { method: liveness_method, state: prev._liveness.state };
		push(next_cache, rec);

		if (!prev) {
			added++;
			push(summary_nodes, { id: sid, name: n.name, protocol: n.protocol, status: 'added' });
		}
		else if (node_differs(prev, n)) {
			changed++;
			push(summary_nodes, { id: sid, name: n.name, protocol: n.protocol, status: 'changed' });
		}
		else {
			unchanged++;
			push(summary_nodes, { id: sid, name: n.name, protocol: n.protocol, status: 'unchanged' });
		}
	}

	for (let sid, sec in existing) {
		if (!desired[sid]) {
			removed++;
			push(summary_nodes, { id: sid, name: sec.name || sid, protocol: sec.protocol || '', status: 'removed' });
		}
	}

	// Build reference map across all UCI sections + staged nodes to protect explicitly referenced nodes
	let other_subs = build_other_sub_nodes(raw_cfg, sub_id, uci_node_ids);
	let ref_nodes_map = { ...other_subs.all_by_id };
	for (let rec in next_cache)
		if (!uci_node_ids[rec.id]) ref_nodes_map[rec.id] = { ...rec, _from_sub_cache: true };
	let explicit_refs = subfilter_mod.collect_explicit_refs(raw_cfg, ref_nodes_map);

	// Ordinary subscription filter spec (shared by liveness candidate selection and reload detection)
	let filter_spec = {
		name_match: sub.name_match,
		include: sub.include,
		exclude: sub.exclude,
		proto: sub.filter_proto,
		transport: sub.filter_transport,
		security: sub.filter_security,
		filter_info_nodes: sub.filter_info_nodes
	};
	let fcomp = subfilter_mod.compile(filter_spec);

	// Optional liveness filtering pass
	let liveness_stats = null;
	if (liveness_method != 'off') {
		if (!fcomp.ok) {
			let emsg = `Invalid subscription filter: ${fcomp.error}`;
			save_error(emsg, { http_code: resp_meta.http_code, via: used_via });
			return { ok: false, error: emsg };
		}

		let candidates = [];
		for (let rec in next_cache) {
			if (rec.enabled == '0' || user_override_ids[rec.id]) continue;
			if (!fcomp.test(rec).keep) continue;
			push(candidates, rec);
		}

		let cand_n = length(candidates);
		if (cand_n == 0) {
			liveness_stats = {
				method: liveness_method,
				checked_at: time(),
				candidates: 0,
				tested: 0,
				passed: 0,
				failed: 0,
				unsupported_core: 0,
				skipped: 0,
				dns_policy: 0,
				retained_references: 0
			};
		}
		else {
			if (!opts.probe_fn && !acquire_subprobe_lock(5000, opts.cancel_path)) {
				if (is_cancelled())
					return { ok: false, cancelled: true, error: 'Cancelled.' };
				return { ok: false, busy: true, error: 'Another subscription check is already in progress; try again shortly.' };
			}

			let probe_res = null;
			try {
				let cfg_live = st_mod.load_config();
				let staged_node_map = {};
				for (let n in (cfg_live.nodes || []))
					if (n.subscription != sub_id || user_override_ids[n.id])
						staged_node_map[n.id] = { ...n };
				for (let rec in next_cache)
					if (!user_override_ids[rec.id])
						staged_node_map[rec.id] = { ...rec };

				let run_probe = (node_arr, phase_name) => {
					if (type(opts.probe_fn) == 'function')
						return opts.probe_fn(node_arr, liveness_method, { phase: phase_name, sub_id, cfg: cfg_live, node_map: staged_node_map });
					let probe_mod = load('probe');
					return probe_mod.batch_probe_nodes(node_arr, liveness_method, st_mod, {
						cfg: cfg_live,
						node_map: staged_node_map,
						for_sub: true,
						deadline,
						cancel_path: opts.cancel_path,
						child_path: opts.child_path,
						extra_secrets: [ sub.url || '', sub.hwid || '' ],
						on_progress: (p) => emit_progress({
							phase: phase_name == 'retry' ? 'retry' : (p.phase || 'probe'),
							method: liveness_method,
							done: p.done,
							total: p.total,
							passed: p.passed,
							failed: p.failed,
							skipped: p.skipped,
							cancellable: true
						})
					});
				};

				emit_progress({ phase: 'probe', method: liveness_method, done: 0, total: cand_n, passed: 0, failed: 0, skipped: 0, cancellable: true });
				probe_res = run_probe(candidates, 'probe');

				// One bounded retry for failed network checks (prioritizing referenced nodes)
				if (probe_res?.ok && !is_cancelled() && (deadline - clock(true)[0]) >= 15) {
					let failed_ref = [];
					let failed_other = [];
					for (let rec in candidates) {
						let cls = classify_probe_result(probe_res.results?.[rec.id]);
						if (cls == 'failed') {
							if (explicit_refs[rec.id]) push(failed_ref, rec);
							else push(failed_other, rec);
						}
					}
					let retry_list = [ ...failed_ref, ...failed_other ];
					if (length(retry_list) > 32) retry_list = slice(retry_list, 0, 32);
					if (length(retry_list) > 0) {
						emit_progress({ phase: 'retry', method: liveness_method, done: 0, total: length(retry_list), cancellable: true });
						if (!opts.probe_fn) {
							for (let w = 0; w < 15 && !is_cancelled(); w++) sleep(100);
						}
						if (!is_cancelled() && (deadline - clock(true)[0]) >= 10) {
							let r2 = run_probe(retry_list, 'retry');
							if (r2?.cancelled) {
								probe_res = r2;
							}
							else if (r2?.results) {
								for (let id, rr in r2.results)
									if (rr?.ok === true) probe_res.results[id] = rr;
							}
						}
					}
				}
			}
			catch (e) {
				if (!opts.probe_fn) release_subprobe_lock();
				let emsg = `Liveness check failed unexpectedly: ${e}`;
				save_error(emsg, { http_code: resp_meta.http_code, via: used_via });
				return { ok: false, error: emsg };
			}
			if (!opts.probe_fn) release_subprobe_lock();

			if (probe_res?.cancelled || is_cancelled())
				return { ok: false, cancelled: true, error: 'Cancelled.' };

			if (!probe_res?.ok) {
				let emsg = probe_res?.error || 'Liveness check did not complete; keeping previous cache.';
				save_error(emsg, { http_code: resp_meta.http_code, via: used_via });
				return { ok: false, error: emsg };
			}

			let passed = 0;
			let failed = 0;
			let unsupported_core = 0;
			let skipped = 0;
			let dns_policy = 0;
			let inconclusive = 0;
			let retained_references = 0;

			for (let rec in candidates) {
				let cls = classify_probe_result(probe_res.results?.[rec.id]);
				if (cls == 'passed') {
					passed++;
					delete rec._liveness;
				}
				else if (cls == 'skipped') {
					skipped++;
					delete rec._liveness;
				}
				else if (cls == 'dns_policy') {
					dns_policy++;
					delete rec._liveness;
				}
				else if (cls == 'inconclusive') {
					inconclusive++;
					// Preserve prior matching _liveness verdict (if any) so a transient local DNS/check
					// error neither hides live nodes nor resurrects previously failed ones.
					if (rec._liveness && explicit_refs[rec.id]) retained_references++;
				}
				else if (cls == 'unsupported_core') {
					unsupported_core++;
					rec._liveness = { method: liveness_method, state: 'unsupported_core' };
					if (explicit_refs[rec.id]) retained_references++;
				}
				else {
					failed++;
					rec._liveness = { method: liveness_method, state: 'failed' };
					if (explicit_refs[rec.id]) retained_references++;
				}
			}

			let tested = passed + failed;
			let attempt_stats = {
				method: liveness_method,
				checked_at: time(),
				candidates: cand_n,
				tested,
				passed,
				failed,
				unsupported_core,
				skipped,
				dns_policy,
				inconclusive,
				retained_references
			};

			// Outage & infrastructure fail-safe guards
			if (inconclusive > 0 && passed == 0) {
				let emsg = had_cache
					? 'Liveness check was inconclusive due to a local check error; keeping previous cache.'
					: 'Liveness check was inconclusive due to a local check error.';
				save_error(emsg, { http_code: resp_meta.http_code, via: used_via, liveness_last_attempt: attempt_stats });
				return { ok: false, liveness: attempt_stats, error: emsg };
			}
			if (tested > 0 && passed == 0) {
				let emsg = had_cache
					? `No nodes passed the liveness check (0 of ${tested}); keeping previous cache.`
					: `No nodes passed the liveness check (0 of ${tested}). Try another method or turn checks off and update again.`;
				save_error(emsg, { http_code: resp_meta.http_code, via: used_via, liveness_last_attempt: attempt_stats });
				return { ok: false, liveness: attempt_stats, error: emsg };
			}
			if (tested == 0 && unsupported_core > 0 && skipped == 0 && dns_policy == 0) {
				let emsg = had_cache
					? `None of the ${unsupported_core} nodes are supported by installed proxy engines; keeping previous cache.`
					: `None of the ${unsupported_core} nodes are supported by installed proxy engines.`;
				save_error(emsg, { http_code: resp_meta.http_code, via: used_via, liveness_last_attempt: attempt_stats });
				return { ok: false, liveness: attempt_stats, error: emsg };
			}
			if (tested == 0 && dns_policy > 0 && skipped == 0) {
				let emsg = had_cache
					? 'All node hostnames were blocked by DNS policy; keeping previous cache.'
					: 'All node hostnames were blocked by DNS policy. Import with checks off first so DNS exemptions can be generated.';
				save_error(emsg, { http_code: resp_meta.http_code, via: used_via, liveness_last_attempt: attempt_stats });
				return { ok: false, liveness: attempt_stats, error: emsg };
			}

			// Structural partial-outage guard: never let liveness filtering alone empty a working dynamic balancer
			if (had_cache) {
				let to_dyn_pool = (arr, apply_lv) => {
					let out = [ ...uci_sub_overrides ];
					for (let cn in (arr || [])) {
						if (type(cn) != 'object' || !cn.id || user_override_ids[cn.id]) continue;
						let vis = subfilter_mod.node_visibility(cn, fcomp, apply_lv ? liveness_method : 'off', null);
						if (!vis.dyn_eligible) continue;
						push(out, { ...cn, subscription: sub_id, enabled: cn.enabled ?? '1' });
					}
					return out;
				};
				let emptied = find_emptied_dynamic_balancer(
					raw_cfg,
					sub_id,
					to_dyn_pool(prev_list, true),
					to_dyn_pool(next_cache, false),
					to_dyn_pool(next_cache, true),
					other_subs.by_sub
				);
				if (emptied) {
					let emsg = `Liveness check would leave active balancer "${emptied}" with 0 nodes; keeping previous cache.`;
					save_error(emsg, { http_code: resp_meta.http_code, via: used_via, liveness_last_attempt: attempt_stats });
					return { ok: false, liveness: attempt_stats, error: emsg };
				}
			}

			liveness_stats = attempt_stats;
		}
	}

	// Determine effective visibility changes (separate from raw provider additions, updates, and removals)
	let vis_set = (arr) => {
		let m = {};
		for (let cn in (arr || [])) {
			if (type(cn) != 'object' || !cn.id || user_override_ids[cn.id]) continue;
			let vis = subfilter_mod.node_visibility(cn, fcomp, liveness_method, explicit_refs);
			if (!vis.visible) continue;
			m[cn.id] = vis.protected_ref ? 'protected' : 'visible';
		}
		return m;
	};
	let prev_vis = vis_set(prev_list);
	let next_vis = vis_set(next_cache);
	let liveness_hidden_new = 0;
	let liveness_recovered = 0;
	let effective_vis_changed = false;
	for (let sid, st_v in prev_vis) {
		if (next_vis[sid] != st_v) {
			effective_vis_changed = true;
			if (!next_vis[sid] && desired[sid]) liveness_hidden_new++;
		}
	}
	for (let sid, st_v in next_vis) {
		if (prev_vis[sid] != st_v) {
			effective_vis_changed = true;
			if (!prev_vis[sid] && existing[sid]) liveness_recovered++;
		}
	}

	let order_changed = (length(prev_order) != length(order));
	if (!order_changed) {
		for (let i = 0; i < length(order); i++) {
			if (prev_order[i] != order[i]) { order_changed = true; break; }
		}
	}
	let reload_needed = (added + changed + removed) > 0 || order_changed || effective_vis_changed;

	if (!opts.dry_run) {
		emit_progress({ phase: 'save', method: liveness_method, cancellable: false });
		// Serialize subscription cache writes with rollback.uc snapshot syncs (fail closed on lock timeout)
		if (!acquire_subs_lock(opts.cancel_path)) {
			if (is_cancelled())
				return { ok: false, cancelled: true, error: 'Cancelled.' };
			return save_error('subscription cache lock is busy; please retry');
		}
		if (is_cancelled()) {
			release_subs_lock();
			return { ok: false, cancelled: true, error: 'Cancelled.' };
		}
		// Reject stale commit if subscription config or cache changed concurrently while probing
		let fresh_cur = uci.cursor();
		let fresh_sub = fresh_cur.get_all('breakfree', sub_id);
		let fresh_cache_raw = fs.readfile(cache_path);
		if (!fresh_sub || fresh_sub['.type'] != 'subscription' || sub_config_sig(fresh_sub) != start_sig || fresh_cache_raw != start_cache_raw) {
			release_subs_lock();
			return { ok: false, stale: true, error: 'Subscription changed during update; please retry.' };
		}
		let wrote_ok = write_sub_cache(sub_id, next_cache);
		release_subs_lock();
		if (!wrote_ok)
			return save_error('cannot write subscription cache file');

		// Store runtime sync metadata in subs/<id>.meta.json (no UCI commit / spurious reload on cron ticks)
		let pm = read_sub_meta(sub_id);
		let next_meta = {
			...pm,
			last_updated: time(),
			last_count: length(order),
			last_format: parsed.format,
			last_error: null,
			via: used_via,
			http_code: resp_meta.http_code || 200,
			hwid_state: resp_meta.hwid_state || null
		};
		delete next_meta.liveness_last_attempt;
		if (liveness_stats) {
			next_meta.liveness = {
				...liveness_stats,
				cache_fp: subfilter_mod.cache_fingerprint(next_cache)
			};
		}
		else {
			delete next_meta.liveness;
		}
		if (resp_meta.title != null) next_meta.title = resp_meta.title;
		if (resp_meta.userinfo != null) next_meta.userinfo = resp_meta.userinfo;
		if (resp_meta.provider_interval_hours != null) next_meta.provider_interval_hours = resp_meta.provider_interval_hours;
		write_sub_meta(sub_id, next_meta);
		// Migrate only one-time pre-cache legacy UCI subscription nodes; never delete user overrides
		let deleted_legacy = 0;
		for (let lid in legacy_uci_ids) {
			if (!user_override_ids[lid]) {
				cur.delete('breakfree', lid);
				deleted_legacy++;
			}
		}
		if (deleted_legacy > 0) {
			cur.commit('breakfree');
			fs.chmod('/etc/config/breakfree', 0o600);
		}

		if (reload_needed && opts.apply) {
			emit_progress({ phase: 'apply', method: liveness_method, cancellable: false });
			system('/etc/init.d/breakfree reload </dev/null >/dev/null 2>&1');
		}
	}

	return {
		ok: true,
		subscription: sub_id,
		format: parsed.format,
		added,
		changed,
		removed,
		unchanged,
		skipped: parsed.skipped,
		total: length(order),
		via: used_via,
		title: resp_meta.title || null,
		userinfo: resp_meta.userinfo || null,
		provider_interval_hours: resp_meta.provider_interval_hours || null,
		liveness: liveness_stats,
		liveness_hidden_new,
		liveness_recovered,
		reload_needed,
		nodes: summary_nodes
	};
}

function prune_previews() {
	let now = time();
	for (let fn in (fs.lsdir(PREVIEW_DIR) || [])) {
		let p = `${PREVIEW_DIR}/${fn}`;
		let st = fs.stat(p);
		if (!st || (now - (st.mtime || 0)) > 600)
			fs.unlink(p);
	}
}

function make_preview_token() {
	let rf = fs.open('/dev/urandom', 'r');
	let raw = rf ? rf.read(12) : null;
	if (rf) rf.close();
	if (raw && length(raw) == 12) {
		let hex = '';
		for (let i = 0; i < 12; i++) hex += sprintf('%02x', ord(raw, i));
		return `pv_${hex}`;
	}
	return `pv_${PID}_${time()}`;
}

function reduce_preview_node(n, lv_override, rtt_override) {
	let out = {
		name: sanitize_preview_label(n?.name || '', 200),
		protocol: subfilter_mod.normalize_proto(n?.protocol),
		transport: subfilter_mod.effective_transport(n),
		security: subfilter_mod.effective_security(n),
		_info: subfilter_mod.is_info_node(n).is_info
	};
	if (lv_override != null)
		out.liveness = lv_override;
	if (rtt_override != null && lv_override == 'passed')
		out.rtt_ms = +rtt_override;
	return out;
}

function apply_preview_filter_to_reduced(reduced_nodes, filters, snap_liveness_method) {
	let lv_cfg = subfilter_mod.normalize_liveness_method(filters?.liveness_method);
	if (!lv_cfg.ok) {
		return {
			ok: false,
			field: 'liveness_method',
			error: lv_cfg.error,
			liveness_stale: false,
			counts: { total: length(reduced_nodes || []), kept: 0, filtered: length(reduced_nodes || []), info_hidden: 0, truncated: false },
			nodes: []
		};
	}
	let want_lv = lv_cfg.method;
	let snap_lv = snap_liveness_method || 'off';
	let lv_matches = (want_lv != 'off' && want_lv == snap_lv);
	let liveness_stale = (want_lv != 'off' && want_lv != snap_lv);

	let comp = subfilter_mod.compile({
		name_match: filters?.name_match,
		include: filters?.include,
		exclude: filters?.exclude,
		proto: filters?.filter_proto ?? filters?.proto,
		transport: filters?.filter_transport ?? filters?.transport,
		security: filters?.filter_security ?? filters?.security,
		filter_info_nodes: false
	});
	let filter_info = (filters?.filter_info_nodes == null) ? true : (filters.filter_info_nodes === true || filters.filter_info_nodes == '1' || filters.filter_info_nodes === 1);
	let kept = 0;
	let filtered = 0;
	let info_hidden = 0;
	let liveness_failed = 0;
	let liveness_unsupported = 0;
	let liveness_skipped = 0;
	let liveness_dns_policy = 0;
	let liveness_unchecked = 0;
	let passed = 0;
	let out_nodes = [];

	for (let rn in (reduced_nodes || [])) {
		let keep = false;
		let reason = null;
		let lv_state = null;
		let rtt_ms = null;
		if (!comp.ok) {
			keep = false;
			reason = 'invalid_filter';
			filtered++;
		}
		else if (filter_info && rn._info) {
			keep = false;
			reason = 'info';
			info_hidden++;
		}
		else {
			let tr = comp.test(rn);
			keep = tr.keep;
			reason = tr.reason;
			if (!keep) {
				filtered++;
			}
			else if (want_lv != 'off') {
				if (lv_matches) {
					lv_state = rn.liveness || 'unchecked';
					if (lv_state == 'failed') {
						keep = false;
						reason = 'liveness_failed';
						liveness_failed++;
					}
					else if (lv_state == 'unsupported_core') {
						keep = false;
						reason = 'liveness_unsupported';
						liveness_unsupported++;
					}
					else if (lv_state == 'passed') {
						passed++;
						kept++;
						rtt_ms = rn.rtt_ms ?? null;
					}
					else if (lv_state == 'skipped') {
						liveness_skipped++;
						kept++;
					}
					else if (lv_state == 'dns_policy') {
						liveness_dns_policy++;
						kept++;
					}
					else {
						lv_state = 'unchecked';
						liveness_unchecked++;
						kept++;
					}
				}
				else {
					lv_state = 'unchecked';
					liveness_unchecked++;
					kept++;
				}
			}
			else {
				kept++;
			}
		}
		if (length(out_nodes) < 250) {
			let item = {
				name: rn.name,
				protocol: rn.protocol,
				transport: rn.transport,
				security: rn.security,
				keep,
				reason
			};
			if (lv_state) item.liveness = lv_state;
			if (rtt_ms != null) item.rtt_ms = rtt_ms;
			push(out_nodes, item);
		}
	}
	return {
		ok: comp.ok,
		field: comp.field || null,
		error: comp.error || null,
		liveness_method: want_lv,
		liveness_stale,
		counts: {
			total: length(reduced_nodes || []),
			kept,
			filtered,
			info_hidden,
			liveness_failed,
			liveness_unsupported,
			liveness_skipped,
			liveness_dns_policy,
			liveness_unchecked,
			tested: passed + liveness_failed,
			passed,
			truncated: length(reduced_nodes || []) > 250
		},
		nodes: out_nodes
	};
}

function preview_subscription(sub_id, draft, opts) {
	opts ??= {};
	draft ??= {};
	let cur = uci.cursor();
	let saved = (sub_id && st_mod.match.is_section(sub_id)) ? cur.get_all('breakfree', sub_id) : null;
	if (saved && saved['.type'] != 'subscription') saved = null;

	let emit_progress = (info) => {
		if (type(opts.on_progress) == 'function')
			opts.on_progress(info);
	};
	let is_cancelled = () => (opts.cancel_path != null && fs.stat(opts.cancel_path) != null);
	let deadline = clock(true)[0] + +(opts.deadline_sec || 420);

	let lv_cfg = subfilter_mod.normalize_liveness_method(draft.liveness_method ?? saved?.liveness_method);
	if (!lv_cfg.ok)
		return { ok: false, filter_ok: false, filter_field: 'liveness_method', error: lv_cfg.error };
	let liveness_method = lv_cfg.method;

	let eff = {
		url: trim(`${draft.url || saved?.url || ''}`),
		user_agent: draft.user_agent ?? saved?.user_agent ?? 'auto',
		custom_user_agent: draft.custom_user_agent ?? saved?.custom_user_agent ?? '',
		send_hwid: (draft.send_hwid != null) ? `${draft.send_hwid}` : (saved?.send_hwid ?? '0'),
		hwid: draft.hwid ?? saved?.hwid ?? '',
		device_os: draft.device_os ?? saved?.device_os ?? '',
		ver_os: draft.ver_os ?? saved?.ver_os ?? '',
		device_model: draft.device_model ?? saved?.device_model ?? '',
		fetch_via: draft.fetch_via ?? saved?.fetch_via ?? 'direct',
		fetch_fallback_direct: (draft.fetch_fallback_direct != null) ? `${draft.fetch_fallback_direct}` : (saved?.fetch_fallback_direct ?? '0')
	};

	let fetch_unchanged = saved != null &&
		eff.url == trim(`${saved.url || ''}`) &&
		eff.user_agent == (saved.user_agent || 'auto') &&
		eff.custom_user_agent == (saved.custom_user_agent || '') &&
		eff.send_hwid == (saved.send_hwid || '0') &&
		eff.hwid == (saved.hwid || '') &&
		eff.device_os == (saved.device_os || '') &&
		eff.ver_os == (saved.ver_os || '') &&
		eff.device_model == (saved.device_model || '') &&
		eff.fetch_via == (saved.fetch_via || 'direct') &&
		eff.fetch_fallback_direct == (saved.fetch_fallback_direct || '0');

	let raw_nodes = null;
	let fmt = '';
	let meta_out = {};
	let via_out = 'cache';

	emit_progress({ phase: 'fetch', method: liveness_method, cancellable: true });

	if (!opts.force_fetch && fetch_unchanged && sub_id) {
		let cached = st_mod.read_json(`${SUBS_DIR}/${sub_id}.json`);
		if (type(cached) == 'array' && length(cached) > 0) {
			raw_nodes = cached;
			let sm = read_sub_meta(sub_id);
			fmt = sm.last_format || 'cached';
			meta_out = {
				title: sm.title ? sanitize_preview_label(sm.title, 80) : null,
				userinfo: sm.userinfo || null,
				provider_interval_hours: sm.provider_interval_hours || null
			};
		}
	}

	if (!raw_nodes) {
		let cfg = st_mod.load_config();
		let fr = fetch_and_parse_sub(eff, cfg, { cancel_path: opts.cancel_path, child_path: opts.child_path });
		if (!fr.ok) {
			if (is_cancelled()) return { ok: false, cancelled: true, error: 'Cancelled.' };
			return { ok: false, error: fr.error, hwid_state: fr.meta?.hwid_state || null };
		}
		raw_nodes = fr.parsed.nodes;
		fmt = fr.parsed.format;
		via_out = fr.via || 'direct';
		meta_out = {
			title: fr.meta?.title ? sanitize_preview_label(fr.meta.title, 80) : null,
			userinfo: fr.meta?.userinfo || null,
			provider_interval_hours: fr.meta?.provider_interval_hours || null
		};
	}

	if (is_cancelled())
		return { ok: false, cancelled: true, error: 'Cancelled.' };

	let snap_lv_method = 'off';
	let probe_verdicts = {};
	let probe_rtts = {};

	if (liveness_method != 'off') {
		let comp = subfilter_mod.compile({
			name_match: draft.name_match,
			include: draft.include,
			exclude: draft.exclude,
			proto: draft.filter_proto ?? draft.proto,
			transport: draft.filter_transport ?? draft.transport,
			security: draft.filter_security ?? draft.security,
			filter_info_nodes: draft.filter_info_nodes
		});
		if (comp.ok) {
			let candidates = [];
			for (let idx = 0; idx < length(raw_nodes); idx++) {
				let rn = raw_nodes[idx];
				if (!comp.test(rn).keep) continue;
				let pid = `pv_${idx}`;
				push(candidates, { ...rn, id: pid, enabled: '1' });
			}
			if (length(candidates) > 0) {
				if (!opts.probe_fn && !acquire_subprobe_lock(5000, opts.cancel_path)) {
					if (is_cancelled()) return { ok: false, cancelled: true, error: 'Cancelled.' };
					return { ok: false, busy: true, error: 'Another subscription check is already in progress; try again shortly.' };
				}
				let pres = null;
				try {
					let cfg = st_mod.load_config();
					let staged_map = {};
					for (let n in (cfg.nodes || []))
						if (n.enabled == '1') staged_map[n.id] = { ...n };
					for (let c in candidates)
						staged_map[c.id] = c;
					emit_progress({ phase: 'probe', method: liveness_method, done: 0, total: length(candidates), passed: 0, failed: 0, skipped: 0, cancellable: true });
					if (type(opts.probe_fn) == 'function') {
						pres = opts.probe_fn(candidates, liveness_method, { phase: 'preview', cfg, node_map: staged_map });
					}
					else {
						let probe_mod = load('probe');
						pres = probe_mod.batch_probe_nodes(candidates, liveness_method, st_mod, {
							cfg,
							node_map: staged_map,
							for_sub: true,
							deadline,
							cancel_path: opts.cancel_path,
							child_path: opts.child_path,
							extra_secrets: [ eff.url || '', eff.hwid || '' ],
							on_progress: (p) => emit_progress({
								phase: p.phase || 'probe',
								method: liveness_method,
								done: p.done,
								total: p.total,
								passed: p.passed,
								failed: p.failed,
								skipped: p.skipped,
								cancellable: true
							})
						});
					}
				}
				catch (e) {
					if (!opts.probe_fn) release_subprobe_lock();
					return { ok: false, error: `Liveness check failed: ${e}` };
				}
				if (!opts.probe_fn) release_subprobe_lock();

				if (pres?.cancelled || is_cancelled())
					return { ok: false, cancelled: true, error: 'Cancelled.' };
				if (!pres?.ok)
					return { ok: false, error: pres?.error || 'Liveness check failed.' };

				snap_lv_method = liveness_method;
				for (let c in candidates) {
					let r = pres.results?.[c.id];
					let cls = classify_probe_result(r);
					probe_verdicts[c.id] = (cls == 'inconclusive') ? 'unchecked' : cls;
					if (cls == 'passed' && r?.rtt_ms != null)
						probe_rtts[c.id] = +r.rtt_ms;
				}
			}
			else {
				snap_lv_method = liveness_method;
			}
		}
	}

	let reduced = [];
	for (let idx = 0; idx < length(raw_nodes); idx++) {
		let pid = `pv_${idx}`;
		let lv_st = (snap_lv_method != 'off') ? (probe_verdicts[pid] || 'unchecked') : null;
		push(reduced, reduce_preview_node(raw_nodes[idx], lv_st, probe_rtts[pid]));
	}

	if (!fs.stat(st_mod.RUN)) fs.mkdir(st_mod.RUN, 0o755);
	if (!fs.stat(PREVIEW_DIR)) fs.mkdir(PREVIEW_DIR, 0o700);
	fs.chmod(PREVIEW_DIR, 0o700);
	prune_previews();

	let token = make_preview_token();
	let snap_path = `${PREVIEW_DIR}/${token}.json`;
	let fd = fs.open(snap_path, 'w', 0o600);
	if (fd) {
		fd.write(sprintf('%.J\n', {
			created: time(),
			format: fmt,
			meta: meta_out,
			via: via_out,
			liveness_method: snap_lv_method,
			nodes: reduced
		}));
		fd.close();
		fs.chmod(snap_path, 0o600);
	}

	let eff_draft = { ...draft, liveness_method };
	let applied = apply_preview_filter_to_reduced(reduced, eff_draft, snap_lv_method);
	return {
		ok: true,
		token,
		format: fmt,
		via: via_out,
		meta: meta_out,
		filter_ok: applied.ok,
		filter_field: applied.field,
		filter_error: applied.error,
		liveness_method: applied.liveness_method,
		liveness_stale: applied.liveness_stale,
		counts: applied.counts,
		nodes: applied.nodes
	};
}

function preview_filter(token, sub_id, filters) {
	let reduced = null;
	let snap_lv_method = 'off';
	let expired = false;
	if (type(token) == 'string' && match(token, /^pv_[A-Za-z0-9_]+$/)) {
		let p = `${PREVIEW_DIR}/${token}.json`;
		let snap = st_mod.read_json(p);
		if (snap && type(snap.nodes) == 'array') {
			let created = +(snap.created || 0);
			if (created > 0 && (time() - created) > PREVIEW_TTL_SEC) {
				fs.unlink(p);
				expired = true;
			}
			else {
				reduced = snap.nodes;
				snap_lv_method = snap.liveness_method || 'off';
			}
		}
	}
	if (!reduced && !expired && sub_id && st_mod.match.is_section(sub_id)) {
		let cached = st_mod.read_json(`${SUBS_DIR}/${sub_id}.json`);
		if (type(cached) == 'array') {
			let sm = read_sub_meta(sub_id);
			let lv_meta = (type(sm.liveness) == 'object' && sm.liveness != null) ? sm.liveness : null;
			let fp_ok = !!(lv_meta && (!lv_meta.cache_fp || lv_meta.cache_fp == subfilter_mod.cache_fingerprint(cached)));
			let saved_lv = (fp_ok && lv_meta.method) ? lv_meta.method : 'off';
			snap_lv_method = saved_lv;
			let saved_sub = uci.cursor().get_all('breakfree', sub_id) || {};
			let saved_comp = subfilter_mod.compile({
				name_match: saved_sub.name_match,
				include: saved_sub.include,
				exclude: saved_sub.exclude,
				proto: saved_sub.filter_proto,
				transport: saved_sub.filter_transport,
				security: saved_sub.filter_security,
				filter_info_nodes: saved_sub.filter_info_nodes
			});
			reduced = map(cached, (cn) => {
				let lv_st = null;
				if (saved_lv != 'off') {
					let cv = cn?._liveness;
					if (type(cv) == 'object' && cv != null && cv.method == saved_lv)
						lv_st = (cv.state == 'unsupported_core') ? 'unsupported_core' : 'failed';
					else if (saved_comp.ok && saved_comp.test(cn).keep)
						lv_st = (saved_lv == 'tcp' && subfilter_mod.is_udp_only_node(cn)) ? 'skipped' : 'passed';
					else
						lv_st = 'unchecked';
				}
				return reduce_preview_node(cn, lv_st, null);
			});
		}
	}
	if (!reduced)
		return { ok: false, error: 'Preview snapshot expired; click Preview again.' };
	let applied = apply_preview_filter_to_reduced(reduced, filters || {}, snap_lv_method);
	return {
		ok: applied.ok,
		field: applied.field,
		error: applied.error,
		liveness_method: applied.liveness_method,
		liveness_stale: applied.liveness_stale,
		counts: applied.counts,
		nodes: applied.nodes
	};
}

function update_due(opts) {
	opts ??= {};
	let cur = uci.cursor();
	let all = cur.get_all('breakfree') || {};
	let now = time();
	let total_budget = +(opts.budget_sec || 2700);
	let deadline = clock(true)[0] + total_budget;
	let due = [];

	for (let id, sec in all) {
		if (type(sec) != 'object' || sec['.type'] != 'subscription')
			continue;
		if (sec.enabled != '1' || !sec.url)
			continue;
		let smeta = read_sub_meta(id);
		let hrs = +(sec.update_interval_hours || 24);
		if (sec.update_interval_auto == '1' && +(smeta.provider_interval_hours || 0) >= 1)
			hrs = +(smeta.provider_interval_hours);
		if (hrs < 1) hrs = 1;
		let last = +(smeta.last_updated || sec.last_updated || 0);
		if (!opts.force && last > 0 && (now - last) < (hrs * 3600))
			continue;
		push(due, { id, last });
	}

	// Process oldest-updated subscriptions first so one slow feed cannot starve others
	sort(due, (a, b) => (a.last - b.last) || (a.id < b.id ? -1 : (a.id > b.id ? 1 : 0)));

	let results = [];
	let any_reload = false;
	let failed = 0;
	let deferred = 0;

	for (let item in due) {
		let rem = deadline - clock(true)[0];
		if (length(results) > 0 && rem < 120) {
			deferred++;
			continue;
		}
		let sub_budget = (rem < 420) ? (rem > 60 ? rem : 60) : 420;
		let r = update_subscription(item.id, { dry_run: opts.dry_run, apply: false, deadline_sec: sub_budget });
		push(results, r);
		if (r.ok) {
			if (r.reload_needed) any_reload = true;
		}
		else if (r.busy) {
			deferred++;
		}
		else {
			failed++;
		}
	}

	if (any_reload && opts.apply && !opts.dry_run)
		system('/etc/init.d/breakfree reload </dev/null >/dev/null 2>&1');

	return {
		ok: true,
		checked: length(results),
		failed,
		deferred,
		reload_triggered: any_reload && !!opts.apply && !opts.dry_run,
		results
	};
}

if (global.BREAKFREE_SUB_LIB)
	return {
		parse_payload, resolve_user_agents, stable_id, detect_device_info,
		url_host_scheme, resolve_redirect_url,
		decode_profile_title, parse_userinfo_header, parse_response_headers,
		update_subscription, preview_subscription, preview_filter, update_due,
		delete_subscription_cache, delete_sub_nodes
	};

let cmd = shift(ARGV);
let sub_id = (cmd == 'update') ? shift(ARGV) : null;
let opts = { file: null, dry_run: false, apply: false, force: false };
while (length(ARGV)) {
	let a = shift(ARGV);
	if (a == '--file' && length(ARGV)) opts.file = shift(ARGV);
	else if (a == '--dry-run') opts.dry_run = true;
	else if (a == '--apply') opts.apply = true;
	else if (a == '--force') opts.force = true;
}

if (cmd == 'update' && sub_id) {
	let r = update_subscription(sub_id, opts);
	printf('%.J\n', r);
	exit(r.ok ? 0 : 1);
}
else if (cmd == 'update-due') {
	let r = update_due(opts);
	printf('%.J\n', r);
	exit(0);
}
else {
	fs.stderr.write('usage: subscribe.uc update <sub_id> [--file <path>] [--dry-run] [--apply] | update-due [--apply] [--force]\n');
	exit(2);
}
