// Built-in zapret2 (nfqws2) integration for breakfree:
// - Automatic resolution & exclusion of all configured proxy node IPs
// - Validation of port lists & unsafe options (e.g., timestamp fooling)
// - Coordinated non-overlapping nftables marks (0x40000000 / 0x20000000)

'use strict';

import * as fs from 'fs';

const NODES_EXCLUDE = '/etc/breakfree/zapret-nodes-exclude.txt';
const HOSTS_EXCLUDE = '/etc/breakfree/zapret-hosts-exclude.txt';
const IPS_EXCLUDE = '/etc/breakfree/zapret-ips-exclude.txt';
const QUEUE_NUM = 300;

function find_nfqws2() {
	for (let b in [ '/usr/bin/nfqws2', '/usr/sbin/nfqws2', '/opt/zapret2/nfq2/nfqws2' ]) {
		let st = fs.stat(b);
		if (st && st.type == 'file')
			return b;
	}
	return null;
}

function find_fake_dir() {
	for (let d in [ '/usr/share/nfqws2/fake', '/opt/zapret2/files/fake' ]) {
		let st = fs.stat(d);
		if (st && st.type == 'directory')
			return d;
	}
	return '/usr/share/nfqws2/fake';
}

function find_lua_inits() {
	let names = [ 'zapret-lib.lua', 'zapret-antidpi.lua', 'zapret-auto.lua' ];
	let dirs = [ '/usr/share/nfqws2/lua', '/opt/zapret2/lua' ];
	let out = [];
	for (let name in names) {
		for (let d in dirs) {
			let p = `${d}/${name}`;
			if (fs.stat(p)) {
				push(out, `--lua-init=@${p}`);
				break;
			}
		}
	}
	return out;
}

function valid_ports(spec) {
	if (type(spec) != 'string' || trim(spec) == '')
		return { ok: true, list: [], nft: '' };
	if (match(spec, /[ \t\r\n]/))
		return { ok: false, error: 'port list must not contain spaces (use comma-separated ports, e.g. 80,443)' };
	if (lc(trim(spec)) == 'all')
		return { ok: true, list: [ '1-65535' ], nft: '1-65535' };
	let parts = split(spec, ',');
	let out = [];
	for (let p in parts) {
		let m = match(p, /^([0-9]+)([-:]([0-9]+))?$/);
		if (!m)
			return { ok: false, error: `invalid port token "${p}"` };
		let a = +m[1];
		let b = m[3] ? +m[3] : a;
		if (a < 1 || b > 65535 || a > b)
			return { ok: false, error: `port out of range "${p}"` };
		push(out, m[3] ? `${a}-${b}` : `${a}`);
	}
	return { ok: true, list: out, nft: join(', ', out) };
}

function valid_mark(hex_str, fallback) {
	let s = trim(hex_str || fallback);
	if (!match(s, /^0x[0-9a-fA-F]+$/))
		return fallback;
	return s;
}

function shell_quote(s) {
	return "'" + replace(s, "'", "'\\''") + "'";
}

// Addresses by host name, as the last run wrote them
function known_node_ips() {
	let out = {}, host = null;
	for (let line in split(fs.readfile(NODES_EXCLUDE) || '', '\n')) {
		if (substr(line, 0, 7) == '# node:') host = null;
		else if (substr(line, 0, 8) == '# host: ') out[host = substr(line, 8)] = [];
		else if (host && line != '' && substr(line, 0, 1) != '#') push(out[host], line);
	}
	return out;
}

function collect_node_ips(nodes, match_mod, dnscrypt_listen) {
	let v4 = [];
	let v6 = [];
	let entries = [];
	let seen_host = {};
	let last_known = known_node_ips();
	let stale = [];
	let queries = {};
	let dns_host = dnscrypt_listen?.host || '127.0.0.1';
	let dns_arg = dnscrypt_listen?.port ? `-port=${dnscrypt_listen.port}` : '';

	let safe_label = (s) => {
		let src = `${s || ''}`;
		let out = '';
		let n = length(src);
		for (let i = 0; i < n; i++) {
			let c = ord(src, i);
			out += (c < 0x20 || c == 0x7f) ? ' ' : chr(c);
		}
		return trim(out);
	};
	let hosts = [];
	for (let n in nodes ?? []) {
		let addr = trim(n.address || '');
		if (!addr || index(addr, '/') >= 0)
			continue;
		if (substr(addr, 0, 1) == '[' && substr(addr, -1) == ']')
			addr = substr(addr, 1, length(addr) - 2);
		let low = lc(addr);
		if (seen_host[low])
			continue;
		seen_host[low] = true;
		push(hosts, { addr, low, label: safe_label(n.name || n.id), name: !match_mod.is_ip_or_cidr(addr) && match_mod.is_domain(low) });
	}

	// Eight at a time: with the DNS server down, every name would wait for its own timeout
	let names = filter(hosts, (h) => h.name);
	for (let i = 0; i < length(names); i += 8) {
		let batch = slice(names, i, i + 8);
		for (let h in batch)
			queries[h.low] = fs.popen(`nslookup -timeout=2 -retry=1 ${dns_arg} ${shell_quote(h.addr)} ${shell_quote(dns_host)} 2>&1`, 'r');
		for (let h in batch) {
			let p = queries[h.low];
			queries[h.low] = p ? (p.read('all') ?? '') : '';
			if (p) p.close();
		}
	}

	for (let h in hosts) {
		if (!h.name) {
			if (!match_mod.is_ip_or_cidr(h.addr)) continue;
			let list = (index(h.addr, ':') >= 0) ? v6 : v4;
			if (!(h.addr in list) && length(list) < 256) push(list, h.addr);
			push(entries, `# node: ${h.label} (literal)\n${h.addr}`);
			continue;
		}
		let found = [];
		let in_ans = false;
		for (let line in split(queries[h.low], '\n')) {
			if (match(line, /^Name:/)) { in_ans = true; continue; }
			if (!in_ans) continue;
			let m = match(line, /^Address([ \t]+[0-9]+)?:[ \t]+([0-9.]+|[0-9a-fA-F:]+:[0-9a-fA-F:.]+)([ \t\r]|$)/);
			if (!m || !match_mod.is_ip_or_cidr(lc(m[2])) || m[2] == '0.0.0.0' || m[2] == '::' || match(lc(m[2]), /^(198\.18\.|2001:2:)/)) continue;
			if (!(m[2] in found)) push(found, m[2]);
		}
		for (let ip in found) {
			let list = (index(ip, ':') >= 0) ? v6 : v4;
			if (!(ip in list) && length(list) < 256) push(list, ip);
		}
		// The DNS server is down, or gave only FakeDNS addresses: zapret2 leaves the last known ones alone. They
		// are not in v4 and v6, because traffic to those bypasses the proxy, and the server may have moved.
		if (!length(found) && (in_ans || match(queries[h.low], / timed out|onnection refused|is unreachable|: (SERVFAIL|REFUSED)/)))
			for (let ip in (found = last_known[h.low] ?? []))
				push(stale, ip);
		if (length(found))
			push(entries, `# node: ${h.label}\n# host: ${h.low}\n${join('\n', slice(found, 0, 16))}`);
	}

	return {
		v4,
		v6,
		for_zapret: {
			v4: uniq([ ...v4, ...filter(stale, (ip) => index(ip, ':') < 0) ]),
			v6: uniq([ ...v6, ...filter(stale, (ip) => index(ip, ':') >= 0) ])
		},
		file_content: length(entries) ? (`# Auto-generated by breakfree - proxy node endpoints excluded from zapret2\n${join('\n', entries)}\n`) : '# Auto-generated by breakfree - no proxy node endpoints resolved\n'
	};
}

function normalize_custom_args(raw) {
	if (type(raw) != 'string')
		return '';
	let out = [];
	for (let line in split(raw, '\n')) {
		let s = trim(replace(line, /\r$/, ''));
		if (s == '' || substr(s, 0, 1) == '#')
			continue;
		s = trim(replace(s, /[ \t]*\\$/, ''));
		if (s == '')
			continue;
		s = replace(s, /[ \t]+/g, ' ');
		push(out, s);
	}
	return join(' ', out);
}

// --ipset=list:ID and --ipset-exclude=list:ID in custom_args mean the managed list ID.
function custom_list_ids(zcfg) {
	if (zcfg.strategy_preset != 'custom') return [];
	let out = [];
	for (let tok in split(normalize_custom_args(zcfg.custom_args || ''), ' ')) {
		let m = match(tok, /^--ipset(-exclude)?=list:(.*)$/);
		if (m && !(m[2] in out)) push(out, m[2]);
	}
	return out;
}

// list_files: { ID: path }, only for lists that exist
function resolve_list_refs(norm_custom, list_files, errors) {
	return join(' ', map(split(norm_custom, ' '), (tok) => {
		let m = match(tok, /^(--ipset(-exclude)?=)list:(.*)$/);
		if (!m) return tok;
		if (!list_files?.[m[3]]) {
			push(errors, `zapret.custom_args: there is no IP list with the ID "${m[3]}"`);
			return tok;
		}
		return m[1] + list_files[m[3]];
	}));
}

function inject_custom_exclusions(norm_custom, excl_ip, has_hosts_exclude) {
	if (!length(excl_ip) && !has_hosts_exclude)
		return norm_custom;
	let tokens = split(norm_custom, ' ');
	let profiles = [];
	let seps = [];
	let cur = [];
	for (let tok in tokens) {
		if (tok == '') continue;
		if (tok == '--new' || substr(tok, 0, 6) == '--new=') {
			push(profiles, cur);
			push(seps, tok);
			cur = [];
		}
		else {
			push(cur, tok);
		}
	}
	push(profiles, cur);

	let out = [];
	for (let pi = 0; pi < length(profiles); pi++) {
		let p_toks = profiles[pi];
		if (length(p_toks)) {
			let seg = join(' ', p_toks);
			let add = [];
			for (let ex in excl_ip) {
				if (index(seg, ex) < 0)
					push(add, ex);
			}
			if (has_hosts_exclude && index(seg, `--hostlist-exclude=${HOSTS_EXCLUDE}`) < 0)
				push(add, `--hostlist-exclude=${HOSTS_EXCLUDE}`);

			if (!length(add)) {
				push(out, seg);
			}
			else {
				// Keep leading global flags (--blob=..., --lua-init=...) before profile-scoped exclusions
				let idx = 0;
				while (idx < length(p_toks) && (match(p_toks[idx], /^--(blob|lua-init)=/) != null))
					idx++;
				let rebuilt = [ ...slice(p_toks, 0, idx), ...add, ...slice(p_toks, idx) ];
				push(out, join(' ', rebuilt));
			}
		}
		if (pi < length(seps))
			push(out, seps[pi]);
	}
	return join(' ', out);
}

function preset_args(zcfg, has_nodes_exclude, has_ips_exclude, has_hosts_exclude, extra_ipset_files, list_files, errors) {
	let preset = zcfg.strategy_preset || 'tls_multisplit';
	let excl_ip = [];
	if (zcfg.auto_exclude_nodes == '1' && has_nodes_exclude)
		push(excl_ip, `--ipset-exclude=${NODES_EXCLUDE}`);
	if (has_ips_exclude)
		push(excl_ip, `--ipset-exclude=${IPS_EXCLUDE}`);
	for (let f in (extra_ipset_files ?? []))
		if (type(f) == 'string' && f != '')
			push(excl_ip, `--ipset-exclude=${f}`);
	let excl_ip_str = join(' ', excl_ip);
	let excl_str = has_hosts_exclude
		? trim(`${excl_ip_str} --hostlist-exclude=${HOSTS_EXCLUDE}`)
		: excl_ip_str;
	let join_parts = (parts) => join(' ', filter(parts, (x) => type(x) == 'string' && trim(x) != ''));

	let norm_custom = normalize_custom_args(zcfg.custom_args || '');
	if (preset == 'custom' && norm_custom != '') {
		// Preserve user exclusions (nodes, IPs, IP lists, domains) across every custom profile
		// while keeping leading --blob=... / --lua-init=... global flags at the front.
		return inject_custom_exclusions(resolve_list_refs(norm_custom, list_files, errors), excl_ip, has_hosts_exclude);
	}

	let fake_dir = find_fake_dir();
	let has_quic = fs.stat(`${fake_dir}/quic_initial_www_google_com.bin`) != null;
	let has_stun = fs.stat(`${fake_dir}/stun.bin`) != null;

	if (preset == 'tls_quic_messengers') {
		let blobs = [];
		let profiles = [];
		if (has_stun)
			push(blobs, `--blob=stunbin:@${fake_dir}/stun.bin`);
		if (has_quic)
			push(blobs, `--blob=quicfake:@${fake_dir}/quic_initial_www_google_com.bin`);

		// 1. TCP 5222 (Noise / XMPP)
		push(profiles, join_parts([
			'--filter-tcp=5222', excl_str,
			'--payload=known,unknown',
			'--lua-desync=multisplit:pos=3,midsld,sld+1:seqovl=1:payload=all'
		]));

		// 2. HTTPS TCP 443 and alternative HTTPS ports (proven client-safe tcp_seq split/fake)
		if (has_stun)
			push(profiles, join_parts([
				'--filter-tcp=443,2053,2083,2087,2096,8443', excl_str,
				'--lua-desync=fake:blob=stunbin:tcp_seq=0x80000000:repeats=1',
				'--lua-desync=multisplit:pos=1:seqovl=654:seqovl_pattern=stunbin'
			]));
		else
			push(profiles, join_parts([
				'--filter-tcp=443,2053,2083,2087,2096,8443', excl_str,
				'--lua-desync=multisplit:pos=1,midsld:seqovl=1'
			]));

		// 3. QUIC / HTTP3 UDP 443
		if (has_quic)
			push(profiles, join_parts([
				'--filter-udp=443 --filter-l7=quic', excl_ip_str,
				'--payload=quic_initial --lua-desync=fake:blob=quicfake:repeats=1'
			]));

		// 4. WebRTC STUN/TURN calls (UDP 3478-3481, 5349): 1st packet IP-fragmented only
		push(profiles, join_parts([
			'--filter-udp=3478-3481,5349', excl_ip_str,
			'--payload=stun,unknown --out-range=<n2',
			'--lua-desync=send:ipfrag:ipfrag_pos_udp=8 --lua-desync=drop'
		]));

		// 5. Voice and ephemeral WebRTC UDP (19294-19344, 49152-65535): 1st packet 4-byte zero fake
		push(profiles, join_parts([
			'--filter-udp=19294-19344,49152-65535 --filter-l7=discord,stun', excl_ip_str,
			'--payload=discord_ip_discovery,stun --out-range=<n2',
			'--lua-desync=fake:blob=0x00000000:repeats=1'
		]));

		return (length(blobs) ? (join(' ', blobs) + ' ') : '') + join(' --new ', profiles);
	}

	if (preset == 'tls_quic_split' && has_quic) {
		return join(' ', [
			`--blob=quicfake:@${fake_dir}/quic_initial_www_google_com.bin`,
			join_parts([ '--filter-tcp=443', excl_str, '--lua-desync=multisplit:pos=1,midsld:seqovl=1 --new' ]),
			join_parts([ '--filter-udp=443 --filter-l7=quic', excl_ip_str, '--payload=quic_initial --lua-desync=fake:blob=quicfake:repeats=1' ])
		]);
	}

	// Safe default preset: TCP 443 multisplit (no client-dependent timestamp fooling)
	return join_parts([ '--filter-tcp=443', excl_str, '--lua-desync=multisplit:pos=1,midsld:seqovl=1' ]);
}

function validate_and_render(zcfg, wan_ifaces, node_ips, extra_ipset_files, list_files) {
	let errors = [];
	let warnings = [];

	let tcp_p = valid_ports(zcfg.ports_tcp || '80,443');
	let udp_p = valid_ports(zcfg.ports_udp || '443');
	if (!tcp_p.ok)
		push(errors, `zapret.ports_tcp: ${tcp_p.error}`);
	if (!udp_p.ok)
		push(errors, `zapret.ports_udp: ${udp_p.error}`);

	// Auto-expand and interval-merge nftables NFQUEUE ports for the WebRTC preset
	if (zcfg.strategy_preset == 'tls_quic_messengers' && tcp_p.ok && udp_p.ok) {
		let merge_ports = (pobj, extras) => {
			let ivs = [];
			let add_tok = (tok) => {
				let m = match(tok, /^([0-9]+)(-([0-9]+))?$/);
				if (m)
					push(ivs, [ +m[1], m[3] ? +m[3] : +m[1] ]);
			};
			for (let tok in pobj.list) add_tok(tok);
			for (let tok in extras) add_tok(tok);
			sort(ivs, (a, b) => a[0] != b[0] ? (a[0] - b[0]) : (a[1] - b[1]));
			let merged = [];
			for (let iv in ivs) {
				if (length(merged) && iv[0] <= merged[length(merged) - 1][1] + 1) {
					if (iv[1] > merged[length(merged) - 1][1])
						merged[length(merged) - 1][1] = iv[1];
				}
				else {
					push(merged, [ iv[0], iv[1] ]);
				}
			}
			pobj.list = map(merged, (iv) => iv[0] == iv[1] ? `${iv[0]}` : `${iv[0]}-${iv[1]}`);
			pobj.nft = join(', ', pobj.list);
		};
		merge_ports(tcp_p, [ '443', '2053', '2083', '2087', '2096', '5222', '8443' ]);
		merge_ports(udp_p, [ '443', '3478-3481', '5349', '19294-19344', '49152-65535' ]);
	}

	let mark_pre = valid_mark(zcfg.mark_pre, '0x40000000');
	let mark_post = valid_mark(zcfg.mark_post, '0x20000000');
	if (((+mark_pre & 0xff) != 0) || ((+mark_post & 0xff) != 0))
		push(errors, 'zapret marks collide with breakfree TProxy (0x1) or core bypass (0xff) low byte');
	if (!+mark_pre || !+mark_post || (+mark_pre & +mark_post) != 0)
		push(errors, 'zapret.mark_pre and zapret.mark_post must be different bits');

	let custom = normalize_custom_args(zcfg.custom_args || '');
	if (zcfg.strategy_preset == 'custom' && match(custom, /tcp_ts/))
		push(warnings, { code: 'zapret_ts_fooling', message: 'zapret2 custom_args uses TCP timestamp fooling (tcp_ts), which breaks clients without TCP timestamps (e.g. Windows). Prefer tcp_seq or multisplit.' });

	let args = preset_args(
		zcfg,
		true,
		length(zcfg.exclude_ips ?? []) > 0,
		length(zcfg.exclude_hosts ?? []) > 0,
		extra_ipset_files,
		list_files,
		errors
	);

	let ifaces = filter(map(wan_ifaces ?? [], (x) => replace(trim(x), /[^A-Za-z0-9_.-]/g, '')), (x) => x != '');
	if (!length(ifaces)) {
		push(warnings, { code: 'zapret_waiting_wan', message: 'No active WAN interface detected yet; zapret2 will attach automatically when WAN comes up.' });
		return {
			ok: length(errors) == 0,
			pending_wan: true,
			bin: find_nfqws2(),
			errors,
			warnings,
			nft: '',
			nfqws_args: ''
		};
	}
	let wan_set = `{ ${join(', ', map(ifaces, (x) => `"${x}"`))} }`;

	let pkt_out_tcp = +(zcfg.pkt_out_tcp || 9);
	let pkt_in_tcp = +(zcfg.pkt_in_tcp || 3);
	let pkt_out_udp = +(zcfg.pkt_out_udp || 5);
	let pkt_in_udp = +(zcfg.pkt_in_udp || 3);

	let v4_excl = node_ips?.v4 ?? [];
	let v6_excl = node_ips?.v6 ?? [];

	let nft = [
		'table inet breakfree_zapret',
		'delete table inet breakfree_zapret',
		'table inet breakfree_zapret {'
	];
	if (length(v4_excl)) {
		push(nft, '  set excluded_nodes_v4 {');
		push(nft, '    type ipv4_addr');
		push(nft, '    flags interval');
		push(nft, '    auto-merge');
		push(nft, `    elements = { ${join(', ', v4_excl)} }`);
		push(nft, '  }');
	}
	if (length(v6_excl)) {
		push(nft, '  set excluded_nodes_v6 {');
		push(nft, '    type ipv6_addr');
		push(nft, '    flags interval');
		push(nft, '    auto-merge');
		push(nft, `    elements = { ${join(', ', v6_excl)} }`);
		push(nft, '  }');
	}
	// Packets that nfqws2 sends itself belong to no connection: conntrack calls them invalid and fw4 drops
	// them ("Prevent NAT leakage"), and it would put IP fragments together again. -401 is before defrag (-400).
	// nfqws2 keeps the mark of the packet it works on, so mark_post means: queued after srcnat, has the WAN
	// address already and needs no NAT. The other rules are for packets sent while it works on a reply.
	// The same rules as in common/nft.sh of zapret2.
	push(nft, '  chain predefrag {');
	push(nft, '    type filter hook output priority -401; policy accept;');
	push(nft, `    meta mark & ${mark_pre} == 0 return`);
	push(nft, `    meta mark & ${mark_post} != 0 notrack comment "breakfree-zapret: nfqws2 packets"`);
	push(nft, '    ip frag-off & 0x1fff != 0 notrack');
	push(nft, '    exthdr frag exists notrack');
	push(nft, '    tcp flags & (syn | rst | ack) == 0 notrack');
	push(nft, '  }');
	push(nft, '  chain postrouting {');
	push(nft, '    type filter hook postrouting priority srcnat + 1; policy accept;');
	push(nft, `    oifname != ${wan_set} return`);
	push(nft, '    meta mark 0x000000ff return');
	push(nft, `    meta mark & ${mark_pre} != 0 return`);
	push(nft, `    meta mark & ${mark_post} != 0 return`);
	if (zcfg.auto_exclude_nodes == '1' && length(v4_excl))
		push(nft, '    ip daddr @excluded_nodes_v4 return');
	if (zcfg.auto_exclude_nodes == '1' && length(v6_excl))
		push(nft, '    ip6 daddr @excluded_nodes_v6 return');
	if (length(tcp_p.list) && pkt_out_tcp > 0)
		push(nft, `    tcp dport { ${tcp_p.nft} } ct original packets 1-${pkt_out_tcp} meta mark set meta mark | ${mark_post} counter queue num ${QUEUE_NUM} bypass comment "breakfree-zapret: tcp out"`);
	if (length(udp_p.list) && pkt_out_udp > 0)
		push(nft, `    udp dport { ${udp_p.nft} } ct original packets 1-${pkt_out_udp} meta mark set meta mark | ${mark_post} counter queue num ${QUEUE_NUM} bypass comment "breakfree-zapret: udp out"`);
	push(nft, '  }');
	// Before dstnat: replies still have the WAN address, the same one nfqws2 sees in outgoing packets
	push(nft, '  chain prerouting {');
	push(nft, '    type filter hook prerouting priority mangle + 5; policy accept;');
	push(nft, `    iifname != ${wan_set} return`);
	if (zcfg.auto_exclude_nodes == '1' && length(v4_excl))
		push(nft, '    ip saddr @excluded_nodes_v4 return');
	if (zcfg.auto_exclude_nodes == '1' && length(v6_excl))
		push(nft, '    ip6 saddr @excluded_nodes_v6 return');
	if (length(tcp_p.list) && pkt_in_tcp > 0)
		push(nft, `    tcp sport { ${tcp_p.nft} } ct reply packets 1-${pkt_in_tcp} counter queue num ${QUEUE_NUM} bypass comment "breakfree-zapret: tcp in"`);
	if (length(udp_p.list) && pkt_in_udp > 0)
		push(nft, `    udp sport { ${udp_p.nft} } ct reply packets 1-${pkt_in_udp} counter queue num ${QUEUE_NUM} bypass comment "breakfree-zapret: udp in"`);
	push(nft, '  }');
	push(nft, '}');

	let lua_inits = find_lua_inits();
	let lua_prefix = length(lua_inits) ? (join(' ', lua_inits) + ' ') : '';

	return {
		ok: length(errors) == 0,
		errors,
		warnings,
		bin: find_nfqws2(),
		queue_num: QUEUE_NUM,
		mark_pre,
		mark_post,
		nfqws_args: `--qnum=${QUEUE_NUM} --fwmark=${mark_pre} ${lua_prefix}${args}`,
		nft: join('\n', nft) + '\n'
	};
}

return {
	NODES_EXCLUDE, HOSTS_EXCLUDE, IPS_EXCLUDE, QUEUE_NUM,
	find_nfqws2, valid_ports, normalize_custom_args, custom_list_ids, collect_node_ips, validate_and_render
};
