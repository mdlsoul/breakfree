#!/usr/bin/ucode -S
// Safe opt-in Encrypted DNS (dnscrypt-proxy2) detection, setup, and rollback for breakfree.
//
// CLI usage:
//   ucode dns.uc detect
//   ucode dns.uc setup [--install] [--probe-domain example.org] [--no-reload]
//   ucode dns.uc rollback [--no-reload]
//
// Library usage:
//   global.BREAKFREE_DNS_LIB = true;
//   let dns = loadfile('/usr/share/breakfree/dns.uc')();

'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
const DIR = getenv('BREAKFREE_DIR') || '/etc/breakfree';
const TOML = getenv('BREAKFREE_TOML') || '/etc/dnscrypt-proxy2/dnscrypt-proxy.toml';
const DNSCRYPT_INIT = getenv('BREAKFREE_DNSCRYPT_INIT') || '/etc/init.d/dnscrypt-proxy';
const BACKUP_JSON = `${DIR}/dns-pre-setup.json`;
const BACKUP_TOML = `${DIR}/dnscrypt-proxy.toml.pre-setup`;
const BLOCKED = `${DIR}/blocked-names.txt`;
const ALLOWED = `${DIR}/allowed-names.txt`;
// Holds the PID of a running setup: until its probes pass, dnscrypt-proxy2 is only a candidate
const SETUP_MARK = '/var/run/breakfree/dns-setup.pid';

const NTP_SERVERS = [
	'/pool.ntp.org/9.9.9.9',
	'/openwrt.pool.ntp.org/9.9.9.9'
];

// Official static SDNS stamps from DNSCrypt/dnscrypt-resolvers (embedded IPv4)
// so dnscrypt-proxy2 boots immediately without needing GitHub public-resolvers.md.
const RESOLVER_CATALOG = [
	{ id: 'cloudflare',               protocol: 'doh',      label: 'Cloudflare (DoH)',                stamp: 'sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5' },
	{ id: 'google',                   protocol: 'doh',      label: 'Google Public DNS (DoH)',         stamp: 'sdns://AgUAAAAAAAAABzguOC44LjggalBisNF41VbxY7E7Gw8ZQ10CWIKRzHVYnf7m6xHI1cMHOC44LjguOAovZG5zLXF1ZXJ5' },
	{ id: 'quad9',                    protocol: 'doh',      label: 'Quad9 (DoH, malware filter)',    stamp: 'sdns://AgMAAAAAAAAABzkuOS45LjkgsBkgdEu7dsmrBT4B4Ht-BQ5HPSD3n3vqQ1-v5DydJC8SZG5zOS5xdWFkOS5uZXQ6NDQzCi9kbnMtcXVlcnk' },
	{ id: 'quad9_nofilter',           protocol: 'doh',      label: 'Quad9 (DoH, unfiltered)',        stamp: 'sdns://AgcAAAAAAAAACDkuOS45LjEwILAZIHRLu3bJqwU-AeB7fgUORz0g95976kNfr-Q8nSQvE2RuczEwLnF1YWQ5Lm5ldDo0NDMKL2Rucy1xdWVyeQ' },
	{ id: 'adguard',                  protocol: 'doh',      label: 'AdGuard DNS (DoH, ad-blocking)', stamp: 'sdns://AgMAAAAAAAAADDk0LjE0MC4xNC4xNCCbNPrD425-Kx_uSEenN2Yi1M4shzeMLqLUYEcj3T_2KQw5NC4xNDAuMTQuMTQKL2Rucy1xdWVyeQ' },
	{ id: 'quad9_dnscrypt',           protocol: 'dnscrypt', label: 'Quad9 (DNSCrypt, malware filter)', stamp: 'sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0' },
	{ id: 'quad9_dnscrypt_nofilter',  protocol: 'dnscrypt', label: 'Quad9 (DNSCrypt, unfiltered)',   stamp: 'sdns://AQcAAAAAAAAADTkuOS45LjEwOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA' },
	{ id: 'adguard_dnscrypt',         protocol: 'dnscrypt', label: 'AdGuard DNS (DNSCrypt, ad-blocking)', stamp: 'sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20' },
	{ id: 'adguard_dnscrypt_nofilter',protocol: 'dnscrypt', label: 'AdGuard DNS (DNSCrypt, unfiltered)', stamp: 'sdns://AQcAAAAAAAAAEjk0LjE0MC4xNC4xNDA6NTQ0MyC16ETWuDo-PhJo62gfvqcN48X6aNvWiBQdvy7AZrLa-iUyLmRuc2NyeXB0LnVuZmlsdGVyZWQubnMxLmFkZ3VhcmQuY29t' },
	{ id: 'cisco_dnscrypt',           protocol: 'dnscrypt', label: 'OpenDNS / Cisco (DNSCrypt)',      stamp: 'sdns://AQEAAAAAAAAADjIwOC42Ny4yMjAuMjIwILc1EUAgbyJdPivYItf9aR6hwzzI1maNDL4Ev6vKQ_t5GzIuZG5zY3J5cHQtY2VydC5vcGVuZG5zLmNvbQ' }
];

const STATIC_RESOLVERS = [
	{ name: 'cloudflare', stamp: RESOLVER_CATALOG[0].stamp },
	{ name: 'google',     stamp: RESOLVER_CATALOG[1].stamp },
	{ name: 'quad9',      stamp: RESOLVER_CATALOG[2].stamp }
];

const DEFAULT_PROVIDERS_BY_PROTO = {
	doh: [ 'cloudflare', 'google', 'quad9' ],
	dnscrypt: [ 'quad9_dnscrypt', 'adguard_dnscrypt_nofilter' ],
	both: [ 'cloudflare', 'quad9', 'quad9_dnscrypt' ]
};

const FOREIGN_PROBES = [
	{ id: 'https-dns-proxy', name: 'https-dns-proxy', proc: /(^|\/)https-dns-proxy$/, init: 'https-dns-proxy', uci: 'https-dns-proxy' },
	{ id: 'chinadns-ng',     name: 'chinadns-ng',     proc: /(^|\/)chinadns-ng$/,     init: 'chinadns-ng',     uci: 'chinadns-ng' },
	{ id: 'adguardhome',     name: 'AdGuard Home',    proc: /(^|\/)[Aa]d[Gg]uard[Hh]ome$/, init: 'adguardhome', uci: 'adguardhome' },
	{ id: 'dnsproxy',        name: 'AdGuard dnsproxy', proc: /(^|\/)dnsproxy$/,       init: 'dnsproxy',        uci: 'dnsproxy' },
	{ id: 'smartdns',        name: 'SmartDNS',        proc: /(^|\/)smartdns$/,        init: 'smartdns',        uci: 'smartdns' },
	{ id: 'unbound',         name: 'Unbound',         proc: /(^|\/)unbound$/,         init: 'unbound',         uci: 'unbound' },
	{ id: 'stubby',          name: 'Stubby',          proc: /(^|\/)stubby$/,          init: 'stubby',          uci: 'stubby' }
];

const toml_mod = loadfile(`${LIB}/load.uc`)()('toml');

function shell_quote(s) {
	return "'" + replace(sprintf('%s', s ?? ''), "'", "'\\''") + "'";
}

function run_sh(cmd) {
	let p = fs.popen(`${cmd} 2>&1`, 'r');
	if (!p)
		return { code: -1, out: 'popen failed' };
	let out = p.read('all') ?? '';
	let code = p.close();
	return { code, out: trim(out) };
}

function mkdir_p(path) {
	if (fs.stat(path))
		return true;
	let cur = '';
	for (let p in split(path, '/')) {
		if (p == '') continue;
		cur += '/' + p;
		if (!fs.stat(cur))
			fs.mkdir(cur, 0o755);
	}
	return fs.stat(path) != null;
}

function read_json(path) {
	let txt = fs.readfile(path);
	if (txt == null)
		return null;
	try { return json(txt); } catch (e) { return null; }
}

function to_list(v) {
	if (type(v) == 'array') return [ ...v ];
	if (type(v) == 'string' && trim(v) != '') return [ v ];
	return [];
}

function find_dnscrypt_bin() {
	for (let b in [ '/usr/sbin/dnscrypt-proxy', '/usr/bin/dnscrypt-proxy' ]) {
		let s = fs.stat(b);
		if (s && s.type == 'file')
			return b;
	}
	return null;
}

// names: first words of all command lines, if the caller has just read them
function scan_processes(names) {
	let running = { dnscrypt: false };
	for (let fp in FOREIGN_PROBES)
		running[fp.id] = false;

	names ??= map(filter(fs.lsdir('/proc') || [], (e) => match(e, /^[0-9]/)),
		(e) => split(fs.readfile(`/proc/${e}/cmdline`) || '', '\0', 2)[0]);
	for (let cmd0 in uniq(names)) {
		if (!cmd0) continue;
		if (match(cmd0, /(^|\/)dnscrypt-proxy$/))
			running.dnscrypt = true;
		for (let fp in FOREIGN_PROBES) {
			if (match(cmd0, fp.proc))
				running[fp.id] = true;
		}
	}
	return running;
}

function enabled_rc_services() {
	let map = {};
	let entries = fs.lsdir('/etc/rc.d') || [];
	for (let e in entries) {
		let m = match(e, /^S[0-9]{2}(.+)$/);
		if (m)
			map[lc(m[1])] = true;
	}
	return map;
}

function load_dnsmasq_uci() {
	let cur = uci.cursor();
	let all = cur.get_all('dhcp') || {};
	let sec = null;
	for (let k, v in all) {
		if (type(v) == 'object' && v['.type'] == 'dnsmasq') {
			sec = v;
			break;
		}
	}
	if (!sec)
		return { exists: false, port: '', noresolv: '0', resolvfile: '', localuse: '', servers: [] };
	return {
		exists: true,
		port: sprintf('%s', sec.port ?? ''),
		noresolv: sprintf('%s', sec.noresolv ?? '0'),
		resolvfile: sprintf('%s', sec.resolvfile ?? ''),
		localuse: sprintf('%s', sec.localuse ?? ''),
		servers: to_list(sec.server)
	};
}

function matches_listen(entry, listen) {
	if (!listen || !entry)
		return false;
	let e = trim(entry);
	if (e == `${listen.host}#${listen.port}`)
		return true;
	if (+listen.port == 53 && e == listen.host)
		return true;
	return false;
}

let _proc_is_le = null;
function detect_proc_le() {
	if (_proc_is_le != null) return _proc_is_le;
	let txt = fs.readfile('/proc/net/tcp') || '';
	if (index(txt, ' 0100007F:') >= 0) { _proc_is_le = true; return true; }
	if (index(txt, ' 7F000001:') >= 0) { _proc_is_le = false; return false; }
	let u = run_sh('uname -m').out;
	_proc_is_le = !match(u, /^(mips|mips64|ppc|s390|sparc)/) || match(u, /el$/);
	return _proc_is_le;
}

function hex_to_ipv4(hex_ip) {
	if (length(hex_ip) != 8) return '';
	let le = detect_proc_le();
	let b0 = hex(substr(hex_ip, le ? 6 : 0, 2));
	let b1 = hex(substr(hex_ip, le ? 4 : 2, 2));
	let b2 = hex(substr(hex_ip, le ? 2 : 4, 2));
	let b3 = hex(substr(hex_ip, le ? 0 : 6, 2));
	return `${b0}.${b1}.${b2}.${b3}`;
}

function port_in_use(host, port) {
	for (let path in [ '/proc/net/udp', '/proc/net/tcp' ]) {
		let txt = fs.readfile(path);
		if (!txt) continue;
		for (let line in split(txt, '\n')) {
			let m = match(trim(line), /^[0-9]+:[ \t]+([0-9A-Fa-f]{8}):([0-9A-Fa-f]{4})[ \t]+/);
			if (!m) continue;
			let ip = hex_to_ipv4(m[1]);
			let pt = hex(m[2]);
			if (pt == +port && (ip == host || ip == '0.0.0.0'))
				return true;
		}
	}
	return false;
}

function pick_free_listen(existing_listen) {
	if (existing_listen && existing_listen.host && existing_listen.port &&
		!(existing_listen.host == '127.0.0.1' && +existing_listen.port == 53))
		return existing_listen;
	let candidates = [
		{ host: '127.0.0.1', port: 5353 },
		{ host: '127.0.0.53', port: 53 },
		{ host: '127.0.0.1', port: 5354 }
	];
	for (let c in candidates) {
		if (!port_in_use(c.host, c.port))
			return c;
	}
	return candidates[0];
}

// Pure classification logic (exported for host unit tests)
function classify(info) {
	let dnscrypt = info.dnscrypt || {};
	let dm = info.dnsmasq || {};
	let servers = dm.servers || [];
	let listen = dnscrypt.listen || null;

	let forwards_dnscrypt = false;
	let foreign_servers = [];
	for (let s in servers) {
		let v = trim(s);
		if (v == '') continue;
		if (matches_listen(v, listen)) {
			forwards_dnscrypt = true;
			continue;
		}
		// Domain-scoped rules like /pool.ntp.org/9.9.9.9 or /lan/ are not foreign global forwarders,
		// but dnsmasq /#/<ip> (incl. /a.com/#/<ip>) and //<ip> are global/non-domain-scoped.
		if (substr(v, 0, 1) == '/' && index(v, '/#/') < 0 && !match(v, /^\/\/.+/))
			continue;
		push(foreign_servers, v);
	}

	let named_foreign = [];
	for (let svc in (info.foreign_services || [])) {
		if (svc.running || svc.enabled) {
			let detail = length(foreign_servers) ? join(', ', foreign_servers) : (svc.running ? 'running' : 'enabled');
			push(named_foreign, {
				id: svc.id,
				name: svc.name,
				running: !!svc.running,
				enabled: !!svc.enabled,
				detail
			});
		}
	}

	let foreign = [ ...named_foreign ];
	let non_default_port = (dm.port != '' && dm.port != '53');
	let custom_noresolv = (dm.noresolv == '1' && !forwards_dnscrypt);
	if (length(foreign) == 0 && (non_default_port || custom_noresolv || length(foreign_servers) > 0)) {
		let parts = [];
		if (non_default_port) push(parts, `port ${dm.port}`);
		if (length(foreign_servers)) push(parts, join(', ', foreign_servers));
		else if (custom_noresolv) push(parts, 'noresolv=1');
		push(foreign, {
			id: 'custom_dnsmasq',
			name: 'Custom dnsmasq forwarders',
			running: true,
			enabled: true,
			detail: join('; ', parts)
		});
	}

	let exclusive_dnscrypt = forwards_dnscrypt && (dm.noresolv == '1') && length(foreign_servers) == 0 && !non_default_port;
	let state;
	if (dnscrypt.running && dnscrypt.attached && exclusive_dnscrypt && length(named_foreign) == 0)
		state = 'ready';
	else if (length(foreign) > 0)
		state = 'foreign';
	else
		state = 'stock';

	let direct_dns;
	let setup_pid = trim(fs.readfile(SETUP_MARK) || '');
	let candidate = match(setup_pid, /^[0-9]+$/) && fs.stat(`/proc/${setup_pid}`) != null;
	if (!candidate && dnscrypt.running && listen && listen.host && listen.port) {
		direct_dns = { host: listen.host, port: +listen.port, source: 'dnscrypt-proxy2' };
	}
	else {
		direct_dns = {
			host: '127.0.0.1',
			port: 53,
			source: length(foreign) ? foreign[0].name : 'dnsmasq'
		};
	}

	return {
		state,
		forwards_dnscrypt,
		foreign,
		foreign_servers,
		direct_dns,
		can_setup: (state == 'stock')
	};
}

function load_resolver_prefs() {
	let cur = uci.cursor();
	let proto = cur.get('breakfree', 'main', 'dnscrypt_protocol') || 'doh';
	if (!(proto in [ 'doh', 'dnscrypt', 'both' ]))
		proto = 'doh';
	let provs = to_list(cur.get('breakfree', 'main', 'dnscrypt_providers'));
	let custom = filter(map(to_list(cur.get('breakfree', 'main', 'dnscrypt_custom_stamps')), (s) => trim(s)), (s) => s != '');
	if (!length(provs) && !length(custom))
		provs = [ ...(DEFAULT_PROVIDERS_BY_PROTO[proto] || DEFAULT_PROVIDERS_BY_PROTO.doh) ];
	return { protocol: proto, providers: provs, custom_stamps: custom };
}

function resolve_selected_servers(prefs) {
	prefs ??= load_resolver_prefs();
	let proto = (prefs.protocol in [ 'doh', 'dnscrypt', 'both' ]) ? prefs.protocol : 'doh';
	let want_ids = to_list(prefs.providers);
	let custom_raw = to_list(prefs.custom_stamps);

	let cat_map = {};
	for (let c in RESOLVER_CATALOG)
		cat_map[c.id] = c;

	let selected = [];
	let seen = {};
	for (let id in want_ids) {
		let c = cat_map[id];
		if (!c || seen[id]) continue;
		if (proto != 'both' && c.protocol != proto) continue;
		seen[id] = true;
		push(selected, { name: c.id, stamp: c.stamp, protocol: c.protocol, is_static: true });
	}

	let idx = 0;
	let public_count = 0;
	let needs_ipv6 = false;
	for (let raw in custom_raw) {
		let s = trim(raw);
		if (s == '' || substr(s, 0, 1) == '#') continue;
		if (match(s, /^sdns:\/\/[A-Za-z0-9_-]{8,}$/)) {
			idx++;
			push(selected, { name: `custom_${idx}`, stamp: s, protocol: 'custom', is_static: true });
		}
		else if (match(s, /^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/) && index(s, '://') < 0) {
			if (!seen[s]) {
				seen[s] = true;
				public_count++;
				if (index(lc(s), 'ipv6') >= 0)
					needs_ipv6 = true;
				push(selected, { name: s, stamp: null, protocol: 'public', is_static: false });
			}
		}
		else {
			return { error: `Invalid custom resolver "${substr(s, 0, 40)}" (expected sdns://... stamp or public resolver name like adguard-dns-doh-ipv6)` };
		}
	}

	if (!length(selected)) {
		for (let id in (DEFAULT_PROVIDERS_BY_PROTO[proto] || DEFAULT_PROVIDERS_BY_PROTO.doh)) {
			let c = cat_map[id];
			if (c)
				push(selected, { name: c.id, stamp: c.stamp, protocol: c.protocol, is_static: true });
		}
	}

	return {
		protocol: proto,
		servers: selected,
		enable_doh: (proto == 'doh' || proto == 'both' || idx > 0 || public_count > 0),
		enable_dnscrypt: (proto == 'dnscrypt' || proto == 'both' || idx > 0 || public_count > 0),
		needs_public_sources: public_count > 0,
		needs_ipv6
	};
}

function detect(names) {
	let procs = scan_processes(names);
	let rc_enabled = enabled_rc_services();
	let dm = load_dnsmasq_uci();
	let bin = find_dnscrypt_bin();
	let toml_exists = fs.stat(TOML) != null;
	let attached = toml_exists ? toml_mod.attached(TOML) : false;
	let listen = toml_exists ? toml_mod.parse_listen(TOML) : null;

	let foreign_services = [];
	for (let fp in FOREIGN_PROBES) {
		let is_run = !!procs[fp.id];
		let is_en = !!rc_enabled[lc(fp.init)];
		push(foreign_services, {
			id: fp.id,
			name: fp.name,
			running: is_run,
			enabled: is_en
		});
	}

	let dnscrypt_info = {
		installed: bin != null,
		bin,
		toml_exists,
		running: !!procs.dnscrypt,
		attached,
		listen: listen ? `${listen.host}:${listen.port}` : null,
		listen_obj: listen
	};

	let cls = classify({
		dnscrypt: { ...dnscrypt_info, listen },
		dnsmasq: dm,
		foreign_services
	});

	let planned = pick_free_listen(dnscrypt_info.running ? listen : null);
	let managed = fs.stat(BACKUP_JSON) != null;
	let prefs = load_resolver_prefs();

	return {
		state: cls.state,
		can_setup: cls.can_setup,
		can_rollback: managed,
		managed_by_breakfree: managed,
		forwards_dnscrypt: cls.forwards_dnscrypt,
		foreign: cls.foreign,
		primary_foreign: length(cls.foreign) ? cls.foreign[0] : null,
		direct_dns: cls.direct_dns,
		planned_listen: `${planned.host}:${planned.port}`,
		planned_listen_obj: planned,
		ntp_exceptions: NTP_SERVERS,
		resolver_config: prefs,
		catalog: map(RESOLVER_CATALOG, (r) => ({ id: r.id, protocol: r.protocol, label: r.label })),
		dnscrypt: {
			installed: dnscrypt_info.installed,
			toml_exists: dnscrypt_info.toml_exists,
			running: dnscrypt_info.running,
			attached: dnscrypt_info.attached,
			listen: dnscrypt_info.listen
		},
		dnsmasq: dm
	};
}

function dns_probe(domain, host, port, attempts) {
	let tries = attempts || 6;
	let d = domain || 'openwrt.org';
	let last_out = '';
	for (let i = 0; i < tries; i++) {
		let r = run_sh(`nslookup -type=a -port=${+port} -timeout=2 -retry=1 ${shell_quote(d)} ${shell_quote(host)}`);
		last_out = r.out;
		let in_ans = false;
		let addrs = [];
		for (let line in split(r.out, '\n')) {
			if (match(line, /^Name:/)) { in_ans = true; continue; }
			if (!in_ans) continue;
			let m = match(line, /^Address([ \t]+[0-9]+)?:[ \t]+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
			if (m && m[2] != '0.0.0.0')
				push(addrs, m[2]);
		}
		if (length(addrs) > 0)
			return { ok: true, addresses: addrs };
		if (i + 1 < tries)
			sleep(1000);
	}
	return { ok: false, error: `DNS probe for ${d} via ${host}:${port} failed`, output: substr(last_out, 0, 300) };
}

function render_dnscrypt_toml(listen, prefs) {
	let resolved = resolve_selected_servers(prefs);
	if (resolved.error)
		return { error: resolved.error };
	let servers = resolved.servers;
	let names = join(', ', map(servers, (r) => `'${r.name}'`));
	let lines = [
		'# Managed by breakfree opt-in Encrypted DNS setup',
		`server_names = [${names}]`,
		`listen_addresses = ['${listen.host}:${listen.port}']`,
		'max_clients = 250',
		'ipv4_servers = true',
		`ipv6_servers = ${resolved.needs_ipv6 ? 'true' : 'false'}`,
		`dnscrypt_servers = ${resolved.enable_dnscrypt ? 'true' : 'false'}`,
		`doh_servers = ${resolved.enable_doh ? 'true' : 'false'}`,
		'require_dnssec = false',
		'require_nolog = false',
		'require_nofilter = false',
		'force_tcp = false',
		'timeout = 2500',
		'keepalive = 30',
		"lb_strategy = 'p2'",
		'lb_estimator = true',
		'cert_refresh_delay = 240',
		'netprobe_timeout = 60',
		'ignore_system_dns = true',
		"bootstrap_resolvers = ['9.9.9.9:53', '1.1.1.1:53', '8.8.8.8:53']",
		'block_unqualified = true',
		'block_undelegated = true',
		'reject_ttl = 10',
		'cache = true',
		'cache_size = 4096',
		'cache_min_ttl = 60',
		'cache_max_ttl = 86400',
		'cache_neg_min_ttl = 30',
		'cache_neg_max_ttl = 300',
		"blocked_query_response = 'a:0.0.0.0,aaaa:::' # breakfree",
		'',
		'[blocked_names]',
		`blocked_names_file = '${BLOCKED}' # breakfree`,
		'',
		'[allowed_names]',
		`allowed_names_file = '${ALLOWED}' # breakfree`
	];
	let static_servers = filter(servers, (r) => r.is_static && r.stamp);
	if (length(static_servers)) {
		push(lines, '');
		push(lines, '[static]');
		for (let r in static_servers) {
			push(lines, `[static.'${r.name}']`);
			push(lines, `stamp = '${r.stamp}'`);
		}
	}
	if (resolved.needs_public_sources) {
		push(lines, '');
		push(lines, '[sources]');
		push(lines, "[sources.'public-resolvers']");
		push(lines, "urls = ['https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md', 'https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md', 'https://cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers@master/v3/public-resolvers.md']");
		push(lines, "cache_file = '/var/cache/dnscrypt-proxy/public-resolvers.md'");
		push(lines, "minisign_key = 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'");
		push(lines, 'refresh_delay = 73');
	}
	return { text: join('\n', lines) + '\n', servers };
}

function save_resolver_prefs(prefs) {
	let proto = (prefs.protocol in [ 'doh', 'dnscrypt', 'both' ]) ? prefs.protocol : 'doh';
	let provs = to_list(prefs.providers);
	let custom = filter(map(to_list(prefs.custom_stamps), (s) => trim(s)), (s) => s != '' && substr(s, 0, 1) != '#');
	let cur = uci.cursor();
	cur.set('breakfree', 'main', 'dnscrypt_protocol', proto);
	if (length(provs))
		cur.set('breakfree', 'main', 'dnscrypt_providers', provs);
	else
		cur.delete('breakfree', 'main', 'dnscrypt_providers');
	if (length(custom))
		cur.set('breakfree', 'main', 'dnscrypt_custom_stamps', custom);
	else
		cur.delete('breakfree', 'main', 'dnscrypt_custom_stamps');
	cur.commit('breakfree');
	if (fs.stat('/etc/config/breakfree'))
		fs.chmod('/etc/config/breakfree', 0o600);
}

function reconfigure(opts) {
	opts ??= {};
	let d = detect();
	let prefs = {
		protocol: opts.protocol || d.resolver_config.protocol || 'doh',
		providers: (opts.providers != null) ? to_list(opts.providers) : d.resolver_config.providers,
		custom_stamps: (opts.custom_stamps != null) ? to_list(opts.custom_stamps) : d.resolver_config.custom_stamps
	};

	let check_sel = resolve_selected_servers(prefs);
	if (check_sel.error)
		return { ok: false, error: check_sel.error, detect: d };

	// When DNS is not yet managed by breakfree, only persist preferences if stock (never touch foreign DNS)
	if (!d.managed_by_breakfree) {
		if (d.state == 'foreign')
			return { ok: false, blocked_by_foreign: true, error: 'Existing third-party DNS service detected. breakfree will not modify it.', detect: d };
		save_resolver_prefs(prefs);
		return { ok: true, saved_only: true, message: 'DNS preferences saved. Click "Set up Encrypted DNS" to apply.', detect: detect() };
	}

	let bin = find_dnscrypt_bin();
	if (!bin)
		return { ok: false, error: 'dnscrypt-proxy2 binary not found', detect: d };

	let existing_listen = fs.stat(TOML) ? toml_mod.parse_listen(TOML) : null;
	let listen = (existing_listen && existing_listen.host && existing_listen.port &&
		!(existing_listen.host == '127.0.0.1' && +existing_listen.port == 53))
		? existing_listen
		: (d.planned_listen_obj || pick_free_listen(null));
	let rendered = render_dnscrypt_toml(listen, prefs);
	if (rendered.error)
		return { ok: false, error: rendered.error, detect: d };

	mkdir_p('/var/cache/dnscrypt-proxy');
	let staged = `${TOML}.breakfree-reconf`;
	fs.writefile(staged, rendered.text);
	let chk = run_sh(`${shell_quote(bin)} -check -config ${shell_quote(staged)}`);
	if (chk.code != 0) {
		fs.unlink(staged);
		return { ok: false, error: `dnscrypt-proxy2 check failed: ${substr(chk.out, 0, 300)}`, detect: d };
	}

	let prev_toml = fs.readfile(TOML);
	fs.rename(staged, TOML);
	run_sh(`${shell_quote(DNSCRYPT_INIT)} restart`);

	let p1 = dns_probe(opts.probe_domain || 'openwrt.org', listen.host, listen.port, 8);
	if (!p1.ok) {
		if (prev_toml != null)
			fs.writefile(TOML, prev_toml);
		run_sh(`${shell_quote(DNSCRYPT_INIT)} restart`);
		return {
			ok: false,
			rolled_back: true,
			error: `${p1.error}; restored previous working Encrypted DNS servers`,
			detect: detect()
		};
	}

	save_resolver_prefs(prefs);
	run_sh(`${shell_quote(`${LIB}/dnscrypt.sh`)} sync >/dev/null 2>&1 || true`);
	run_sh('killall -HUP dnsmasq >/dev/null 2>&1 || true');
	return {
		ok: true,
		listen: `${listen.host}:${listen.port}`,
		servers: map(rendered.servers, (s) => s.name),
		message: `Encrypted DNS updated (${length(rendered.servers)} active server(s)) and verified.`,
		detect: detect()
	};
}

function restore_dnsmasq_uci(snap) {
	if (!snap || !snap.dnsmasq)
		return { ok: false, error: 'DNS snapshot is missing dnsmasq configuration.' };
	let dm = snap.dnsmasq;
	run_sh('uci -q delete dhcp.@dnsmasq[0].server || true');
	run_sh('uci -q delete dhcp.@dnsmasq[0].noresolv || true');
	run_sh('uci -q delete dhcp.@dnsmasq[0].resolvfile || true');
	run_sh('uci -q delete dhcp.@dnsmasq[0].localuse || true');

	if (dm.noresolv != '' && dm.noresolv != null) {
		let r = run_sh(`uci set dhcp.@dnsmasq[0].noresolv=${shell_quote(dm.noresolv)}`);
		if (r.code != 0)
			return { ok: false, error: `Failed to restore dnsmasq noresolv: ${trim(r.out) || 'uci set failed'}` };
	}
	if (dm.resolvfile != '' && dm.resolvfile != null) {
		let r = run_sh(`uci set dhcp.@dnsmasq[0].resolvfile=${shell_quote(dm.resolvfile)}`);
		if (r.code != 0)
			return { ok: false, error: `Failed to restore dnsmasq resolvfile: ${trim(r.out) || 'uci set failed'}` };
	}
	if (dm.localuse != '' && dm.localuse != null) {
		let r = run_sh(`uci set dhcp.@dnsmasq[0].localuse=${shell_quote(dm.localuse)}`);
		if (r.code != 0)
			return { ok: false, error: `Failed to restore dnsmasq localuse: ${trim(r.out) || 'uci set failed'}` };
	}
	for (let s in (dm.servers || [])) {
		let r = run_sh(`uci add_list dhcp.@dnsmasq[0].server=${shell_quote(s)}`);
		if (r.code != 0)
			return { ok: false, error: `Failed to restore dnsmasq server entry: ${trim(r.out) || 'uci add_list failed'}` };
	}
	let cr = run_sh('uci commit dhcp');
	if (cr.code != 0)
		return { ok: false, error: `Failed to commit dhcp UCI config: ${trim(cr.out) || 'uci commit failed'}` };
	let dr = run_sh('/etc/init.d/dnsmasq restart');
	if (dr.code != 0)
		return { ok: false, error: `Failed to restart dnsmasq: ${trim(dr.out) || 'dnsmasq restart failed'}` };
	return { ok: true };
}

function rollback(opts) {
	let snap = read_json(BACKUP_JSON);
	if (!snap)
		return { ok: false, error: 'No breakfree DNS setup snapshot found to restore.' };
	if (snap.toml_existed && !fs.stat(BACKUP_TOML))
		return { ok: false, error: `Backup file ${BACKUP_TOML} is missing; cannot restore ${TOML}.`, detect: detect() };

	let rr = restore_dnsmasq_uci(snap);
	if (!rr.ok)
		return { ok: false, error: rr.error, detect: detect() };

	if (snap.toml_existed) {
		let orig = fs.readfile(BACKUP_TOML);
		if (orig == null || fs.writefile(TOML, orig) == null)
			return { ok: false, error: `Failed to restore ${TOML} from backup.`, detect: detect() };
	}
	else if (!snap.toml_existed && fs.stat(TOML)) {
		if (!fs.unlink(TOML))
			return { ok: false, error: `Failed to remove ${TOML}.`, detect: detect() };
	}

	if (fs.stat(DNSCRYPT_INIT)) {
		if (!snap.dnscrypt_enabled)
			run_sh(`${shell_quote(DNSCRYPT_INIT)} disable || true`);
		if (!snap.dnscrypt_running)
			run_sh(`${shell_quote(DNSCRYPT_INIT)} stop || true`);
		else {
			let dcr = run_sh(`${shell_quote(DNSCRYPT_INIT)} restart`);
			if (dcr.code != 0)
				return { ok: false, error: `Failed to restart dnscrypt-proxy: ${trim(dcr.out) || 'restart failed'}`, detect: detect() };
		}
	}

	fs.unlink(BACKUP_JSON);
	fs.unlink(BACKUP_TOML);
	fs.unlink('/etc/uci-defaults/99-breakfree-dns');

	if (!opts?.no_reload) {
		run_sh('/etc/init.d/breakfree reload || ucode /usr/share/breakfree/generate.uc --guard-only || true');
	}

	return {
		ok: true,
		message: 'Previous DNS configuration restored.',
		detect: detect()
	};
}

function run_setup(opts) {
	let d = detect();

	if (d.state == 'ready')
		return { ok: true, already_ready: true, message: 'Encrypted DNS is already active.', detect: d };

	// User already configured dnscrypt-proxy2 + dnsmasq manually; just attach # breakfree keys without overwriting
	if (d.dnscrypt.running && d.forwards_dnscrypt && !d.dnscrypt.attached) {
		let att = run_sh(`${shell_quote(`${LIB}/dnscrypt.sh`)} attach`);
		if (att.code != 0)
			return { ok: false, error: `Failed to attach breakfree keys to dnscrypt-proxy.toml: ${substr(att.out, 0, 300)}`, detect: detect() };
		if (!opts.no_reload)
			run_sh('/etc/init.d/breakfree reload || ucode /usr/share/breakfree/generate.uc --guard-only || true');
		return { ok: true, attached_only: true, message: 'Attached breakfree domain guard to existing dnscrypt-proxy2.', detect: detect() };
	}

	if (d.state == 'foreign') {
		let names = join(', ', map(d.foreign, (f) => f.name));
		return {
			ok: false,
			blocked_by_foreign: true,
			foreign: d.foreign,
			error: `Existing DNS service detected (${names}). Automatic setup is blocked to avoid breaking your configuration.`,
			detect: d
		};
	}

	let bin = find_dnscrypt_bin();
	if (!bin) {
		if (!opts.install_pkg) {
			return {
				ok: false,
				needs_package: true,
				error: 'Package dnscrypt-proxy2 is not installed. Install it first or enable automatic package installation.',
				detect: d
			};
		}
		let inst = run_sh(
			'if command -v apk >/dev/null 2>&1; then ' +
			'  [ -s /etc/apk/repositories.d/distfeeds.list ] || { echo "missing /etc/apk/repositories.d/distfeeds.list"; exit 1; }; ' +
			'  apk update --repositories-file /etc/apk/repositories.d/distfeeds.list >/dev/null 2>&1 || true; ' +
			'  apk add --repositories-file /etc/apk/repositories.d/distfeeds.list dnscrypt-proxy2; ' +
			'elif command -v opkg >/dev/null 2>&1; then ' +
			'  [ -s /etc/opkg/distfeeds.conf ] || { echo "missing /etc/opkg/distfeeds.conf"; exit 1; }; ' +
			'  td=$(mktemp -d /tmp/breakfree-dns-opkg.XXXXXX); cd_e="$td/conf.d"; mkdir -p "$cd_e"; oc="$td/opkg.conf"; ' +
			'  awk \'!/^[[:space:]]*(#|$)/ && !/^[[:space:]]*src(\\/gz)?[[:space:]]/\' /etc/opkg.conf > "$oc" 2>/dev/null || : > "$oc"; ' +
			'  awk \'/^[[:space:]]*src(\\/gz)?[[:space:]]+/ && $2 != "breakfree"\' /etc/opkg/distfeeds.conf >> "$oc"; ' +
			'  OPKG_CONF_DIR="$cd_e" opkg -f "$oc" update >/dev/null 2>&1 || true; ' +
			'  OPKG_CONF_DIR="$cd_e" opkg -f "$oc" install dnscrypt-proxy2; rc=$?; rm -rf "$td"; exit $rc; ' +
			'else echo "no supported package manager (apk/opkg)"; exit 1; fi'
		);
		bin = find_dnscrypt_bin();
		if (inst.code != 0 || !bin) {
			return {
				ok: false,
				error: `Failed to install dnscrypt-proxy2: ${substr(inst.out, 0, 300)}`,
				detect: detect()
			};
		}
	}

	mkdir_p(DIR);
	mkdir_p('/etc/dnscrypt-proxy2');
	mkdir_p('/var/cache/dnscrypt-proxy');
	if (!fs.stat(BLOCKED)) fs.writefile(BLOCKED, '');
	if (!fs.stat(ALLOWED)) fs.writefile(ALLOWED, '');

	let listen = d.planned_listen_obj || pick_free_listen(null);
	let staged = `${TOML}.breakfree-setup`;
	let rendered = render_dnscrypt_toml(listen, opts.prefs || load_resolver_prefs());
	if (rendered.error)
		return { ok: false, error: rendered.error, detect: d };
	fs.writefile(staged, rendered.text);

	let chk = run_sh(`${shell_quote(bin)} -check -config ${shell_quote(staged)}`);
	if (chk.code != 0) {
		fs.unlink(staged);
		return {
			ok: false,
			error: `dnscrypt-proxy2 configuration check failed: ${substr(chk.out, 0, 300)}`,
			detect: detect()
		};
	}

	// Save snapshot ONLY if not already present (preserves original pre-breakfree state)
	let created_snap = false;
	if (!fs.stat(BACKUP_JSON)) {
		let rc_en = enabled_rc_services();
		let toml_existed = fs.stat(TOML) != null;
		if (toml_existed)
			fs.writefile(BACKUP_TOML, fs.readfile(TOML) || '');
		let snap = {
			created_at: time(),
			dnsmasq: d.dnsmasq,
			toml_existed,
			dnscrypt_enabled: !!rc_en['dnscrypt-proxy'],
			dnscrypt_running: d.dnscrypt.running
		};
		fs.writefile(BACKUP_JSON, sprintf('%.J\n', snap));
		fs.chmod(BACKUP_JSON, 0o600);
		created_snap = true;
	}

	let restore_dnscrypt_only = () => {
		let snap = read_json(BACKUP_JSON);
		let ok = (snap != null);
		if (snap?.toml_existed) {
			let orig = fs.stat(BACKUP_TOML) ? fs.readfile(BACKUP_TOML) : null;
			if (orig == null || fs.writefile(TOML, orig) == null)
				ok = false;
		}
		else if (snap && !snap.toml_existed && fs.stat(TOML)) {
			if (!fs.unlink(TOML))
				ok = false;
		}
		if (fs.stat(DNSCRYPT_INIT)) {
			if (!snap?.dnscrypt_enabled) run_sh(`${shell_quote(DNSCRYPT_INIT)} disable || true`);
			if (!snap?.dnscrypt_running) run_sh(`${shell_quote(DNSCRYPT_INIT)} stop || true`);
			else if (run_sh(`${shell_quote(DNSCRYPT_INIT)} restart`).code != 0)
				ok = false;
		}
		if (created_snap && ok) {
			fs.unlink(BACKUP_JSON);
			fs.unlink(BACKUP_TOML);
		}
		return ok;
	};

	// Step 1: Start dnscrypt-proxy2 and probe BEFORE touching dnsmasq
	fs.rename(staged, TOML);
	run_sh(`${shell_quote(DNSCRYPT_INIT)} enable || true`);
	run_sh(`${shell_quote(DNSCRYPT_INIT)} restart`);

	let p1 = dns_probe(opts.probe_domain || 'openwrt.org', listen.host, listen.port, 8);
	if (!p1.ok) {
		let rb_ok = restore_dnscrypt_only();
		return {
			ok: false,
			rolled_back: rb_ok,
			stage: 'dnscrypt_probe',
			error: rb_ok
				? `${p1.error}; previous configuration kept untouched`
				: `${p1.error}; automatic rollback of dnscrypt-proxy failed, backup snapshots preserved`,
			detect: detect()
		};
	}

	// Write one-shot sysupgrade DNS repair script BEFORE mutating /etc/config/dhcp.
	// While dnscrypt-proxy is installed, exit 1 keeps the file across normal reboots.
	// After a stock sysupgrade (dnscrypt-proxy wiped), it runs at S10 before dnsmasq
	// (S19), removes breakfree's dead forwarder so DNS works immediately, and exits 0.
	let listen_str = `${listen.host}#${listen.port}`;
	let repair_lines = [
		'#!/bin/sh',
		'# Auto-generated by breakfree Encrypted DNS setup; removed by rollback.',
		'[ -x /usr/sbin/dnscrypt-proxy ] || [ -x /usr/bin/dnscrypt-proxy ] && exit 1',
		`for s in ${shell_quote(listen_str)} ${join(' ', map(NTP_SERVERS, shell_quote))}; do`,
		'\tuci -q del_list dhcp.@dnsmasq[0].server="$s" 2>/dev/null || true',
		'done',
		'has_global=0',
		'for s in $(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null || true); do',
		'\tcase "$s" in /*) ;; *) has_global=1 ;; esac',
		'done',
		'[ "$has_global" -eq 0 ] && uci -q delete dhcp.@dnsmasq[0].noresolv 2>/dev/null || true',
		'uci commit dhcp 2>/dev/null || true',
		'logger -t breakfree -p daemon.warning "dnscrypt-proxy missing after upgrade; restored standard dnsmasq DNS" 2>/dev/null || true',
		'exit 0'
	];
	mkdir_p('/etc/uci-defaults');
	fs.writefile('/etc/uci-defaults/99-breakfree-dns', join('\n', repair_lines) + '\n');
	fs.chmod('/etc/uci-defaults/99-breakfree-dns', 0o755);

	// Step 2: Wire dnsmasq safely with NTP cold-boot exceptions
	let kept_scoped = [];
	for (let s in (d.dnsmasq.servers || [])) {
		let v = trim(s);
		if (substr(v, 0, 1) == '/' && !(v in NTP_SERVERS))
			push(kept_scoped, v);
	}
	run_sh('uci -q delete dhcp.@dnsmasq[0].server || true');
	run_sh("uci set dhcp.@dnsmasq[0].noresolv='1'");
	run_sh(`uci add_list dhcp.@dnsmasq[0].server=${shell_quote(listen_str)}`);
	for (let ns in NTP_SERVERS)
		run_sh(`uci add_list dhcp.@dnsmasq[0].server=${shell_quote(ns)}`);
	for (let ks in kept_scoped)
		run_sh(`uci add_list dhcp.@dnsmasq[0].server=${shell_quote(ks)}`);
	run_sh('uci commit dhcp');
	run_sh('/etc/init.d/dnsmasq restart');

	// Step 3: Verify dnsmasq on 127.0.0.1:53; auto-rollback both on failure
	let p2 = dns_probe(opts.probe_domain || 'openwrt.org', '127.0.0.1', 53, 6);
	if (!p2.ok) {
		let rb = rollback({ no_reload: true });
		return {
			ok: false,
			rolled_back: !!rb?.ok,
			stage: 'dnsmasq_probe',
			error: rb?.ok
				? `${p2.error}; automatically restored previous DNS configuration`
				: `${p2.error}; automatic rollback failed (${rb?.error || 'unknown error'}), backup snapshots preserved`,
			detect: detect()
		};
	}

	fs.unlink(SETUP_MARK); // verified: the reload below may use it
	if (!opts.no_reload) {
		run_sh('/etc/init.d/breakfree reload || ucode /usr/share/breakfree/generate.uc --guard-only || true');
	}

	return {
		ok: true,
		listen: `${listen.host}:${listen.port}`,
		ntp_exceptions: NTP_SERVERS,
		probe: p2,
		message: `Encrypted DNS active on ${listen.host}:${listen.port}.`,
		detect: detect()
	};
}

// A reload that happens meanwhile (cron, WAN up, another tab) must not point the core at a resolver
// that a failed setup is about to remove.
function setup(opts) {
	opts ??= {};
	mkdir_p('/var/run/breakfree');
	fs.writefile(SETUP_MARK, `${fs.readlink('/proc/self')}`);
	let res;
	try { res = run_setup(opts); }
	catch (e) { res = { ok: false, error: `DNS setup failed: ${e}` }; }
	fs.unlink(SETUP_MARK);
	if (res.detect) res.detect = detect();
	return res;
}

if (global.BREAKFREE_DNS_LIB)
	return { classify, detect, setup, rollback, reconfigure, load_resolver_prefs, resolve_selected_servers, render_dnscrypt_toml, pick_free_listen, dns_probe, NTP_SERVERS, STATIC_RESOLVERS, RESOLVER_CATALOG };

let args = [ ...ARGV ];
let cmd = shift(args);
let cli_opts = { install_pkg: false, no_reload: false, probe_domain: null };
while (length(args)) {
	let a = shift(args);
	if (a == '--install') cli_opts.install_pkg = true;
	else if (a == '--no-reload') cli_opts.no_reload = true;
	else if (a == '--probe-domain' && length(args)) cli_opts.probe_domain = shift(args);
}

if (cmd == 'detect') {
	printf('%.J\n', detect());
	exit(0);
}
else if (cmd == 'setup') {
	let r = setup(cli_opts);
	printf('%.J\n', r);
	exit(r.ok ? 0 : 1);
}
else if (cmd == 'rollback') {
	let r = rollback(cli_opts);
	printf('%.J\n', r);
	exit(r.ok ? 0 : 1);
}
else {
	fs.stderr.write('usage: dns.uc detect|setup|rollback [--install] [--probe-domain HOST] [--no-reload]\n');
	exit(2);
}
