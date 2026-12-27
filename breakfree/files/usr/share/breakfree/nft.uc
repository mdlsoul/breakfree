// Atomic nftables generator for breakfree:
// 1. fw4 chain-pre guards (forward/10-breakfree-guard.nft, dstnat/10-breakfree-guard.nft,
//    input_wan/20-breakfree-server.nft)
// 2. Atomic inet breakfree TProxy + DNS hijack table + ordered Device ACLs
//    (disjoint marks: 0x1 TProxy, 0xff core outbound bypass;
//     bits 0x40000000 / 0x20000000 left for zapret2).

'use strict';

const base = loadfile(`${getenv('BREAKFREE_LIB') || '/usr/share/breakfree'}/load.uc`)()('base');
const nft_ifset = base.nft_ifset, strict_drop_rule = base.strict_drop_rule;

const TPROXY_MARK = '0x00000001';
const DIRECT_BYPASS_MARK = '0x000000fe';
const CORE_BYPASS_MARK = '0x000000ff';
// Connection mark of UDP that goes to the core. When an answer comes after the
// application has closed its socket, the client sends an ICMP error to that server. It must not go out
// directly: it would show the server the address of the router.
const CAPTURED_CT = '0x02000000';
const CAPTURED_SET = `ct mark set ct mark or ${CAPTURED_CT}`;

const RESERVED_V4 = [
	'0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
	'169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.168.0.0/16',
	'224.0.0.0/4', '240.0.0.0/4', '255.255.255.255/32'
];

const RESERVED_V6 = [
	'::/128', '::1/128', '::ffff:0:0/96', 'fe80::/10', 'fc00::/7', 'ff00::/8'
];

function valid_port_spec(spec) {
	if (type(spec) != 'string' || trim(spec) == '')
		return null;
	let s = replace(lc(trim(spec)), /[ \t]*,[ \t]*/g, ',');
	if (s == 'all' || s == '1-65535' || s == '1:65535')
		return '1-65535';
	if (match(s, /[ \t\r\n]/))
		return null;
	let parts = split(s, ',');
	let out = [];
	for (let p in parts) {
		let m = match(p, /^([0-9]+)([-:]([0-9]+))?$/);
		if (!m)
			return null;
		let a = +m[1];
		let b = m[3] ? +m[3] : a;
		if (a < 1 || b > 65535 || a > b)
			return null;
		push(out, m[3] ? `${a}-${b}` : `${a}`);
	}
	return length(out) ? join(', ', out) : null;
}

function resolve_capture_ports(mode, custom_spec, fallback_common) {
	if (mode == 'all')
		return '1-65535';
	if (mode == 'common')
		return fallback_common;
	return valid_port_spec(custom_spec || '') || fallback_common;
}

function merge_port_specs(base_spec, extra_specs) {
	if (base_spec == '1-65535')
		return '1-65535';
	let ivs = [];
	let add_spec = (raw) => {
		let s = valid_port_spec(raw);
		if (!s) return false;
		if (s == '1-65535') return true;
		for (let tok in split(s, /[ \t]*,[ \t]*/)) {
			let m = match(tok, /^([0-9]+)(-([0-9]+))?$/);
			if (m)
				push(ivs, [ +m[1], m[3] ? +m[3] : +m[1] ]);
		}
		return false;
	};
	if (base_spec && add_spec(base_spec))
		return '1-65535';
	for (let ex in (extra_specs ?? [])) {
		if (add_spec(ex))
			return '1-65535';
	}
	if (!length(ivs))
		return base_spec;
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
	let tokens = map(merged, (iv) => iv[0] == iv[1] ? `${iv[0]}` : `${iv[0]}-${iv[1]}`);
	return join(', ', tokens);
}

function port_match_expr(spec) {
	if (!spec || spec == '1-65535')
		return '';
	if (index(spec, ',') < 0)
		return `th dport ${spec}`;
	return `th dport { ${spec} }`;
}

// The same network is checked for several sets, and there can be tens of thousands
let _valid_v4 = {}, _valid_v6 = {};

function is_valid_ipv4_or_cidr(s) {
	if (_valid_v4[s] != null) return _valid_v4[s];
	let m = match(s, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(\/([0-9]{1,2}))?$/);
	return _valid_v4[s] = (m != null && +m[1] <= 255 && +m[2] <= 255 && +m[3] <= 255 && +m[4] <= 255
		&& (m[6] == null || +m[6] <= 32));
}

function is_valid_ipv6_or_cidr(s) {
	if (_valid_v6[s] != null) return _valid_v6[s];
	let m = match(s, /^([0-9a-f:]+)(\/([0-9]{1,3}))?$/);
	return _valid_v6[s] = (m != null && index(m[1], ':') >= 0 && (m[3] == null || +m[3] <= 128));
}

function acl_src_expr(acl) {
	let mt = acl.match_type || 'ip';
	let tgt = lc(trim(acl.target || ''));
	if (tgt == '') return null;
	if (mt == 'mac') {
		if (!match(tgt, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
			return null;
		return { expr: `ether saddr ${tgt}`, family: 'any' };
	}
	if (is_valid_ipv4_or_cidr(tgt))
		return { expr: `ip saddr ${tgt}`, family: 'v4' };
	if (is_valid_ipv6_or_cidr(tgt))
		return { expr: `ip6 saddr ${tgt}`, family: 'v6' };
	return null;
}

function collect_valid_cidrs(list, validator) {
	let out = [];
	let seen = {};
	for (let raw in (list || [])) {
		if (!validator(raw) || substr(raw, -2) == '/0' || seen[raw]) continue;
		seen[raw] = true;
		push(out, raw);
	}
	return out;
}

// Named interval sets of the guard table (kernel auto-merge, no 4096 truncation)
// Devices whose traffic went to the core in the last 5 minutes, for the Status page. By MAC, so IPv4 and IPv6
// of one device count once. Always a rule of its own: with a full set or an interface without MAC addresses
// the rule does not match, and in one rule with tproxy the packet would go on to the drop rule.
const DEVICE_SET = [
	'  set active_devices {',
	'    type ether_addr',
	'    size 1024',
	'    flags dynamic,timeout',
	'    timeout 5m',
	'  }'
];
const DEVICE_RULE = '    update @active_devices { ether saddr }';

function render_guard_sets(cfg, protected_cidrs) {
	if (cfg.killswitch.enabled != '1')
		return '';
	protected_cidrs ??= {};
	let pv4 = collect_valid_cidrs(protected_cidrs.v4, is_valid_ipv4_or_cidr);
	let pv6 = collect_valid_cidrs(protected_cidrs.v6, is_valid_ipv6_or_cidr);
	let lines = [];
	if (length(pv4)) {
		push(lines,
			'set breakfree_protected_v4 {',
			'  type ipv4_addr',
			'  flags interval',
			'  auto-merge',
			`  elements = { ${join(', ', pv4)} }`,
			'}'
		);
	}
	if (length(pv6)) {
		push(lines,
			'set breakfree_protected_v6 {',
			'  type ipv6_addr',
			'  flags interval',
			'  auto-merge',
			`  elements = { ${join(', ', pv6)} }`,
			'}'
		);
	}
	return length(lines) ? (join('\n', lines) + '\n') : '';
}

// Chains of the guard table: device rules, protected destinations and the forward hook. The gate chain
// `strict` is separate, see render_guard_table().
function render_guard_forward(cfg, lan_ifaces, fail_closed_acl_ids, protected_cidrs) {
	fail_closed_acl_ids ??= {};
	protected_cidrs ??= {};
	let ks = cfg.killswitch;
	let g = cfg.globals;
	let ifset = nft_ifset(lan_ifaces);
	let lines = [];
	let prot = [];

	// Device ACLs in the same order as in inet breakfree, first match wins: a proxy ACL for one device
	// above a direct ACL for its subnet must keep the device protected when the core is down.
	let acls = [];
	for (let a in (cfg.acls || [])) {
		if (a.enabled != '1') continue;
		let src = acl_src_expr(a);
		if (!src) continue;
		if (a.action == 'block' || fail_closed_acl_ids[a.id]) {
			push(acls, `${src.expr} counter drop comment "breakfree: acl block"`);
		}
		else if (a.action == 'direct') {
			// Devices that bypass the proxy are not limited to protected destinations through it
			push(acls, `${src.expr} return comment "breakfree: acl direct"`);
		}
		else if (a.action == 'proxy') {
			// With a port list the ACL covers only these ports, the next ACL decides about the others
			let atcp = port_match_expr(valid_port_spec(a.tcp_ports || ''));
			let audp = port_match_expr(valid_port_spec(a.udp_ports || ''));
			if (!atcp && !audp) {
				push(acls, `${src.expr} goto protected`);
			}
			else {
				push(acls, `${src.expr} meta l4proto tcp ${atcp ? atcp + ' ' : ''}goto protected`);
				push(acls, `${src.expr} meta l4proto udp ${audp ? audp + ' ' : ''}goto protected`);
				push(acls, `${src.expr} meta l4proto != { tcp, udp } goto protected`);
			}
		}
	}

	if (ks.enabled == '1') {
		if (ks.fake_pool_guard == '1') {
			let v4 = g.fakedns_v4 || '198.18.0.0/16';
			let v6 = g.fakedns_v6 || '2001:2::/48';
			push(lines, `ip daddr ${v4} counter drop comment "breakfree: fake pool v4"`);
			push(lines, `ip6 daddr ${v6} counter drop comment "breakfree: fake pool v6"`);
		}

		// IP/CIDR rules with "Block without proxy" (kill_switch=1): while proxy is up, @capture_v4/v6
		// redirects all ports to TProxy INPUT (never reaching forward); when proxy stops, drop via the guard table's interval sets.
		if (length(collect_valid_cidrs(protected_cidrs.v4, is_valid_ipv4_or_cidr)))
			push(prot, `ip daddr @breakfree_protected_v4 counter drop comment "breakfree: protected cidr v4"`);
		if (length(collect_valid_cidrs(protected_cidrs.v6, is_valid_ipv6_or_cidr)))
			push(prot, `ip6 daddr @breakfree_protected_v6 counter drop comment "breakfree: protected cidr v6"`);

		for (let any in (protected_cidrs.any || [])) {
			let net = lc(any.network || 'tcp,udp');
			let ports = port_match_expr(valid_port_spec(any.ports || ''));
			let l4 = (net == 'tcp' || net == 'udp') ? `meta l4proto ${net} ` : (ports ? 'meta l4proto { tcp, udp } ' : '');
			push(prot, `meta nfproto ${any.v6 ? 'ipv6' : 'ipv4'} ${l4}${ports ? ports + ' ' : ''}counter drop comment "breakfree: protected cidr ${any.v6 ? 'v6' : 'v4'}"`);
		}
	}

	if (length(acls) || length(prot))
		push(lines, `iifname ${ifset} oifname != ${ifset} jump acl`);
	if (ks.enabled == '1' && ks.block_dot == '1') {
		push(lines, 'meta l4proto tcp th dport 853 counter reject with tcp reset comment "breakfree: DoT tcp"');
		push(lines, 'meta l4proto udp th dport 853 counter reject with icmpx type port-unreachable comment "breakfree: DoT udp"');
	}
	if (!length(lines))
		return '';
	return join('\n', [
		'chain protected {', ...prot, '}',
		'chain acl {', ...acls, 'goto protected', '}',
		'chain forward {',
		'type filter hook forward priority filter - 1; policy accept;',
		...lines,
		'jump strict',
		'}'
	]) + '\n';
}

// Loaded by logwrap.sh the moment the core dies
function render_strict_drop(lan_ifaces) {
	return `add rule inet breakfree_guard strict ${strict_drop_rule(lan_ifaces)}\n`;
}

// The kill-switch guard has its own table: `fw4 restart` deletes inet fw4 and builds it again, and a
// named set reloaded inside fw4 can miss packets meanwhile. This table is replaced in one transaction.
function render_guard_table(cfg, lan_ifaces, strict_engaged, fail_closed_acl_ids, protected_cidrs) {
	let chains = render_guard_forward(cfg, lan_ifaces, fail_closed_acl_ids, protected_cidrs);
	let ks_on = (cfg.killswitch.enabled == '1');
	if (chains == '' && !ks_on)
		return '';
	if (chains == '')
		chains = 'chain forward {\ntype filter hook forward priority filter - 1; policy accept;\njump strict\n}';
	return join('\n', filter([
		'table inet breakfree_guard',
		'delete table inet breakfree_guard',
		'table inet breakfree_guard {',
		trim(render_guard_sets(cfg, protected_cidrs)),
		'chain strict {',
		(ks_on && cfg.killswitch.mode == 'strict' && strict_engaged) ? strict_drop_rule(lan_ifaces) : '',
		'}',
		trim(chains),
		'}'
	], (l) => l != '')) + '\n';
}

// Last resort when the requested strict guard cannot be loaded and there is no accepted one: only the gate
function render_minimal_guard(lan_ifaces) {
	return render_guard_table({ killswitch: { enabled: '1', mode: 'strict' }, globals: {}, acls: [] }, lan_ifaces, true, {}, {});
}

// Render fw4 chain-pre/dstnat/10-breakfree-guard.nft
function render_guard_dstnat(cfg, lan_ifaces) {
	let ks = cfg.killswitch;
	if (ks.enabled != '1' || ks.dns_intercept != '1')
		return '';
	let ifset = nft_ifset(lan_ifaces);
	let lines = [];
	let redirect = 'meta l4proto { tcp, udp } th dport 53 fib daddr type != local counter redirect to :53 comment "breakfree: DNS intercept"';
	// First match wins, as for the traffic itself
	for (let a in (cfg.acls || [])) {
		if (a.enabled != '1') continue;
		let src = acl_src_expr(a);
		if (!src) continue;
		push(lines, `iifname ${ifset} ${src.expr} ${a.action == 'direct' ? 'return comment "breakfree: acl direct dns"' : redirect}`);
	}
	push(lines, `iifname ${ifset} ${redirect}`);
	return join('\n', lines) + '\n';
}

// Render fw4 chain-pre/input_wan/20-breakfree-server.nft
function render_server_wan(servers, valid_ids) {
	let lines = [];
	for (let s in servers ?? []) {
		if (s.enabled != '1' || s.firewall_allow != '1')
			continue;
		if (valid_ids != null && !valid_ids[s.id])
			continue;
		let port = +s.port;
		if (!port || port < 1 || port > 65535)
			continue;
		let proto_expr = 'meta l4proto tcp';
		if (s.protocol == 'hysteria2' || s.protocol == 'tuic')
			proto_expr = 'meta l4proto udp';
		else if (s.protocol == 'shadowsocks' || s.protocol == 'socks' || s.protocol == 'mixed')
			proto_expr = 'meta l4proto { tcp, udp }';
		push(lines, `${proto_expr} th dport ${port} counter accept comment "breakfree: server ${s.id}"`);
	}
	return length(lines) ? (join('\n', lines) + '\n') : '';
}

// Sends direct, proxied and blocked UDP to different core listeners. The reason and the class format
// are described at udp_steer_classes() in core.uc. cap: { v4, v6 } lists already in @capture_v4/v6.
// Returns { sets: [], chains: [] }; entry chains are udp_steer_v4 / udp_steer_v6.
function udp_steering_chains(steer, ports, families, drop_rule, cap) {
	let final = steer?.final || 'direct';
	// Merge neighbouring unconditional classes, and drop trailing ones equal to the final decision.
	let plain = (x) => !x.any_v4 && !x.any_v6 && !x.ports && !length(x.src || []);
	let classes = [];
	for (let c in (steer?.classes || [])) {
		let last = length(classes) ? classes[length(classes) - 1] : null;
		if (last && last.kind == c.kind && plain(last) && plain(c)) {
			for (let x in (c.v4 || [])) push(last.v4, x);
			for (let x in (c.v6 || [])) push(last.v6, x);
		}
		else {
			push(classes, { ...c, v4: [ ...(c.v4 || []) ], v6: [ ...(c.v6 || []) ] });
		}
	}
	while (length(classes) && classes[length(classes) - 1].kind == final)
		pop(classes);

	let sets = [];
	let chains = [];
	for (let fam in families) {
		let ip = (fam == 'v6') ? 'ip6' : 'ip';
		let dst = (fam == 'v6') ? '[::1]' : '127.0.0.1';
		let valid = (fam == 'v6') ? is_valid_ipv6_or_cidr : is_valid_ipv4_or_cidr;
		for (let kind in [ 'direct', 'proxy', 'block', 'fake' ])
			push(chains,
				`  chain udp_${kind}_${fam} {`,
				...(kind == 'block' ? [] : [ DEVICE_RULE ]),
				`    meta l4proto udp tproxy ${ip} to ${dst}:${ports[kind]} meta mark set ${TPROXY_MARK} ${CAPTURED_SET} accept`,
				drop_rule,
				'  }'
			);
		let out = [ `  chain udp_steer_${fam} {` ];
		for (let i = 0; i < length(classes); i++) {
			let c = classes[i];
			let cond = '';
			if (length(c.src || [])) {
				let src = filter(c.src, valid);
				if (!length(src)) continue;
				cond += `${ip} saddr { ${join(', ', src)} } `;
			}
			if (!c[`any_${fam}`]) {
				let cidrs = collect_valid_cidrs(c[fam], valid);
				if (!length(cidrs)) continue;
				let name = `udp_class_${i}_${fam}`;
				let elements = join(', ', cidrs);
				if (elements == join(', ', cap?.[fam] || []))
					name = `capture_${fam}`;
				else
					push(sets,
						`  set ${name} {`,
						`    type ${fam == 'v6' ? 'ipv6_addr' : 'ipv4_addr'}`,
						'    flags interval',
						'    auto-merge',
						`    elements = { ${elements} }`,
						'  }'
					);
				cond += `${ip} daddr @${name} `;
			}
			let pexpr = port_match_expr(valid_port_spec(c.ports || ''));
			if (pexpr) cond += `meta l4proto udp ${pexpr} `;
			push(out, `    ${cond}goto udp_${c.kind}_${fam}`);
		}
		push(out, `    goto udp_${final}_${fam}`, '  }');
		push(chains, ...out);
	}
	return { sets, chains };
}

// Traffic totals of the Overview page, in a table of their own next to inet breakfree. `flush table` removes
// only the rules, and declaring an existing named counter keeps its value, so the totals survive every
// reload of these rules and of the firewall. tproxy.sh resets them when a core starts.
// One step after mangle: packets that inet breakfree has dropped do not get here. The mark is compared as a
// whole, because 0xff of the core has the same lowest bit.
// `flush table` also keeps the base chains, and nftables refuses to declare one again with another type, hook
// or priority. To change those, rename the table or delete the old one before this is loaded.
function stats_table(ifset) {
	return [
		'table inet breakfree_stats',
		'flush table inet breakfree_stats',
		'table inet breakfree_stats {',
		'  counter up_tcp { }',
		'  counter up_udp { }',
		'  counter down_tcp { }',
		'  counter down_udp { }',
		'  chain prerouting {',
		'    type filter hook prerouting priority mangle + 1; policy accept;',
		`    iifname ${ifset} meta mark ${TPROXY_MARK} meta l4proto tcp counter name up_tcp`,
		`    iifname ${ifset} meta mark ${TPROXY_MARK} meta l4proto udp counter name up_udp`,
		'  }',
		// Answers of the core to the devices. Its sockets are transparent, others are not
		'  chain output {',
		'    type filter hook output priority mangle + 1; policy accept;',
		`    oifname ${ifset} meta l4proto tcp socket transparent 1 counter name down_tcp`,
		`    oifname ${ifset} meta l4proto udp socket transparent 1 counter name down_udp`,
		'  }',
		'}'
	];
}

// Render atomic inet breakfree table (TProxy + DNS hijack at dstnat - 1 + ordered Device ACLs).
// Captured traffic is dropped whenever no core listens, so no kind of core restart can leak it. In
// per-service mode logwrap.sh deletes the whole table when the core has crashed, which lets
// unprotected traffic go direct; the fw4 guard still blocks protected destinations.
// steer: result of udp_steer_classes() in core.uc.
function render_tproxy_table(cfg, lan_ifaces, node_ips_v4, node_ips_v6, fail_closed_acl_ids, capture_cidrs, extra_ports, has_kernel_ipv6, steer) {
	fail_closed_acl_ids ??= {};
	capture_cidrs ??= {};
	extra_ports ??= {};
	if (has_kernel_ipv6 == null) has_kernel_ipv6 = true;
	let g = cfg.globals;
	let ifset = nft_ifset(lan_ifaces);
	let tport = +(g.tproxy_port || 12345);
	let dport = +(g.dns_port || 1053);
	let ipv6 = (g.ipv6 == '1');
	let udp = (g.udp_tproxy == '1');
	let fakedns_v4 = g.fakedns_v4 || '198.18.0.0/16';
	let fakedns_v6 = g.fakedns_v6 || '2001:2::/48';

	let tcp_ports = merge_port_specs(resolve_capture_ports(g.capture_tcp_mode, g.capture_tcp_ports, '80, 443'), extra_ports.tcp);
	let udp_ports = merge_port_specs(resolve_capture_ports(g.capture_udp_mode, g.capture_udp_ports, '443'), extra_ports.udp);
	let tcp_match = port_match_expr(tcp_ports);
	let udp_match = port_match_expr(udp_ports);
	let bypass_tcp = port_match_expr(valid_port_spec(g.bypass_tcp_ports || ''));
	let bypass_udp = port_match_expr(valid_port_spec(g.bypass_udp_ports || ''));

	let bypass_v4 = [ ...RESERVED_V4, ...(node_ips_v4 ?? []) ];
	let bypass_v6 = [ ...RESERVED_V6, ...(node_ips_v6 ?? []) ];

	let cap_v4 = [];
	let seen_cv4 = {};
	for (let c in (capture_cidrs.v4 ?? [])) {
		if (!is_valid_ipv4_or_cidr(c) || substr(c, -2) == '/0' || seen_cv4[c]) continue;
		seen_cv4[c] = true;
		push(cap_v4, c);
	}
	let cap_v6 = [];
	let seen_cv6 = {};
	for (let c in (capture_cidrs.v6 ?? [])) {
		if (!is_valid_ipv6_or_cidr(c) || substr(c, -2) == '/0' || seen_cv6[c]) continue;
		seen_cv6[c] = true;
		push(cap_v6, c);
	}

	let strict_mode = (cfg.killswitch?.enabled == '1' && cfg.killswitch?.mode == 'strict');
	let drop_rule = `    counter drop comment "breakfree: ${strict_mode ? 'strict killswitch' : 'core not listening'}"`;
	let steering = udp
		? udp_steering_chains(steer, {
			direct: tport,
			proxy: +(g.tproxy_udp_proxy_port || tport + 1),
			block: +(g.tproxy_udp_block_port || tport + 2),
			fake: +(g.tproxy_udp_fake_port || tport + 3)
		}, ipv6 ? [ 'v4', 'v6' ] : [ 'v4' ], drop_rule, { v4: cap_v4, v6: cap_v6 })
		: { sets: [], chains: [] };
	// udp_kind overrides steering by rules: 'proxy' for a proxy ACL, 'fake' for the FakeDNS pool
	let tp_act = (fam, l4, udp_kind) => (l4 == 'udp')
		? `jump udp_${udp_kind || 'steer'}_${fam}`
		: `jump tproxy_${fam}_${l4}`;
	// Without FakeDNS these addresses can only be stale answers cached by a client
	let fakedns_on = (g.fakedns_enabled == '1' && cfg.profile?.fakedns == '1');
	let fake_act = (fam, l4) => fakedns_on ? tp_act(fam, l4, 'fake') : 'drop';

	let dns_nf = (ipv6 || has_kernel_ipv6) ? '' : 'meta nfproto ipv4 ';

	// Emit Device ACLs in strict UCI order!
	// `direct` and `block` (and fail-closed proxy ACLs) skip TProxy & dns_hijack
	// so `block` devices always traverse fw4 forward and hit `breakfree: acl block`.
	// `proxy` ACLs explicitly hijack DNS in order so a higher-priority proxy ACL
	// above a broader direct subnet ACL still uses FakeDNS/core DNS.
	let acl_dns_rules = [];
	let acl_prerouting_rules = [];
	let acl_chains = [];
	for (let a in (cfg.acls || [])) {
		if (a.enabled != '1') continue;
		let src = acl_src_expr(a);
		if (!src) continue;
		if (a.action == 'direct') {
			push(acl_dns_rules, `    iifname ${ifset} ${src.expr} return comment "breakfree: acl direct dns"`);
			push(acl_prerouting_rules, `    ${src.expr} return comment "breakfree: acl direct"`);
		}
		else if (a.action == 'block' || fail_closed_acl_ids[a.id]) {
			push(acl_dns_rules, `    iifname ${ifset} ${src.expr} return comment "breakfree: acl block dns"`);
			push(acl_prerouting_rules, `    ${src.expr} return comment "breakfree: acl block skip tproxy"`);
		}
		else if (a.action == 'proxy') {
			push(acl_dns_rules, `    iifname ${ifset} ${src.expr} ${dns_nf}meta l4proto { tcp, udp } th dport 53 counter redirect to :${dport} comment "breakfree: acl proxy dns"`);
			let atcp = a.tcp_ports ? port_match_expr(valid_port_spec(a.tcp_ports)) : '';
			let audp = a.udp_ports ? port_match_expr(valid_port_spec(a.udp_ports)) : '';
			let own_port = +(g.tproxy_acl_ports?.[a.id] || 0);
			let act = (fam, l4) => {
				if (!own_port) return tp_act(fam, l4, 'proxy');
				let name = `acl_${a.id}_${fam}_${l4}`;
				push(acl_chains,
					`  chain ${name} {`,
					DEVICE_RULE,
					`    meta l4proto ${l4} tproxy ${fam == 'v6' ? 'ip6 to [::1]' : 'ip to 127.0.0.1'}:${own_port} meta mark set ${TPROXY_MARK}${l4 == 'udp' ? ' ' + CAPTURED_SET : ''} accept`,
					drop_rule,
					'  }'
				);
				return `jump ${name}`;
			};
			// The core also blocks this QUIC, but there it could reuse a session opened on another port
			if (g.block_quic == '1' && !a.udp_ports && udp)
				push(acl_prerouting_rules, `    ${src.expr} udp dport { 80, 443 } counter drop comment "breakfree: acl quic block"`);
			if (src.family == 'v4' || src.family == 'any') {
				push(acl_prerouting_rules, `    meta nfproto ipv4 ${src.expr} meta l4proto tcp ${atcp ? atcp + ' ' : ''}counter ${act('v4', 'tcp')} comment "breakfree: tproxy acl tcp"`);
				if (udp)
					push(acl_prerouting_rules, `    meta nfproto ipv4 ${src.expr} meta l4proto udp ${audp ? audp + ' ' : ''}counter ${act('v4', 'udp')} comment "breakfree: tproxy acl udp"`);
			}
			if (ipv6 && (src.family == 'v6' || src.family == 'any')) {
				push(acl_prerouting_rules, `    meta nfproto ipv6 ${src.expr} meta l4proto tcp ${atcp ? atcp + ' ' : ''}counter ${act('v6', 'tcp')} comment "breakfree: tproxy acl tcp"`);
				if (udp)
					push(acl_prerouting_rules, `    meta nfproto ipv6 ${src.expr} meta l4proto udp ${audp ? audp + ' ' : ''}counter ${act('v6', 'udp')} comment "breakfree: tproxy acl udp"`);
			}
		}
	}

	// Fail-closed TProxy helpers: if no socket listens on the port, nft tproxy misses (NFT_BREAK) and
	// the packet falls through to drop instead of leaking to WAN.
	let tcp_chains = [];
	for (let fam in (ipv6 ? [ 'v4', 'v6' ] : [ 'v4' ]))
		push(tcp_chains,
			`  chain tproxy_${fam}_tcp {`,
			DEVICE_RULE,
			`    meta l4proto tcp tproxy ${fam == 'v6' ? 'ip6 to [::1]' : 'ip to 127.0.0.1'}:${tport} meta mark set ${TPROXY_MARK} accept`,
			drop_rule,
			'  }'
		);

	let lines = [
		'table inet breakfree',
		'delete table inet breakfree',
		'table inet breakfree {',
		'  set bypass_v4 {',
		'    type ipv4_addr',
		'    flags interval',
		'    auto-merge',
		`    elements = { ${join(', ', bypass_v4)} }`,
		'  }',
		'  set bypass_v6 {',
		'    type ipv6_addr',
		'    flags interval',
		'    auto-merge',
		`    elements = { ${join(', ', bypass_v6)} }`,
		'  }',
		...(length(cap_v4) ? [
			'  set capture_v4 {',
			'    type ipv4_addr',
			'    flags interval',
			'    auto-merge',
			`    elements = { ${join(', ', cap_v4)} }`,
			'  }'
		] : []),
		...(ipv6 && length(cap_v6) ? [
			'  set capture_v6 {',
			'    type ipv6_addr',
			'    flags interval',
			'    auto-merge',
			`    elements = { ${join(', ', cap_v6)} }`,
			'  }'
		] : []),
		...DEVICE_SET,
		...steering.sets,
		'  chain tproxy_established {',
		DEVICE_RULE,
		`    meta mark set ${TPROXY_MARK} counter accept comment "breakfree: tproxy established tcp"`,
		'  }',
		...tcp_chains,
		...steering.chains,
		...acl_chains,
		'',
		'  chain dns_hijack {',
		'    type nat hook prerouting priority dstnat - 1; policy accept;',
		...acl_dns_rules,
		`    iifname ${ifset} ${dns_nf}meta l4proto { tcp, udp } th dport 53 counter redirect to :${dport} comment "breakfree: dns hijack"`,
		'  }',
		'',
		// A flow that went direct before still has its NAT entry. The answers of the core are then either a second
		// connection with the same addresses, or go to the router itself, which would send the ICMP error then.
		'  chain output {',
		'    type filter hook output priority mangle; policy accept;',
		`    oifname ${ifset} meta l4proto udp ct mark and ${CAPTURED_CT} == 0 fib saddr type != local ${CAPTURED_SET}`,
		`    oifname "lo" meta l4proto udp fib saddr type != local counter drop comment "breakfree: answer for a flow with an old nat entry"`,
		'  }',
		'',
		'  chain prerouting {',
		'    type filter hook prerouting priority mangle; policy accept;',
		`    iifname != ${ifset} return`,
		`    meta mark { ${DIRECT_BYPASS_MARK}, ${CORE_BYPASS_MARK} } return`,
		'    # Fast path for established TProxy TCP sockets (skips per-packet FIB/set/ACL lookups)',
		'    meta l4proto tcp socket transparent 1 goto tproxy_established',
		'    fib daddr type local return',
		`    meta l4proto { icmp, ipv6-icmp } ct mark and ${CAPTURED_CT} == ${CAPTURED_CT} counter drop comment "breakfree: icmp error of proxied udp"`,
		'    meta l4proto { tcp, udp } th dport 53 return',
		// Leave DoT to the fw4 reject rule: with all-port capture the core would re-send it to WAN
		(cfg.killswitch?.enabled == '1' && cfg.killswitch?.block_dot == '1')
			? '    meta l4proto { tcp, udp } th dport 853 return' : '',
		'    ip daddr @bypass_v4 return',
		ipv6 ? '    ip6 daddr @bypass_v6 return' : '    meta nfproto ipv6 return',
		'',
		'    # Ordered Device ACL overrides (first match wins)',
		...acl_prerouting_rules,
		'',
		`    # FakeDNS pools are captured across ALL ports`,
		`    ip daddr ${fakedns_v4} meta l4proto tcp counter ${fake_act('v4', 'tcp')} comment "breakfree: tproxy fake v4 tcp"`,
		udp ? `    ip daddr ${fakedns_v4} meta l4proto udp counter ${fake_act('v4', 'udp')} comment "breakfree: tproxy fake v4 udp"` : '',
		ipv6 ? `    ip6 daddr ${fakedns_v6} meta l4proto tcp counter ${fake_act('v6', 'tcp')} comment "breakfree: tproxy fake v6 tcp"` : '',
		(ipv6 && udp) ? `    ip6 daddr ${fakedns_v6} meta l4proto udp counter ${fake_act('v6', 'udp')} comment "breakfree: tproxy fake v6 udp"` : '',
		'',
		`    # Highest-priority bypass (no-redirect) ports before real-IP capture`,
		bypass_tcp ? `    meta l4proto tcp ${bypass_tcp} return comment "breakfree: bypass tcp ports"` : '',
		(udp && bypass_udp) ? `    meta l4proto udp ${bypass_udp} return comment "breakfree: bypass udp ports"` : '',
		'',
		...(length(cap_v4) || (ipv6 && length(cap_v6)) ? [
			`    # Explicit proxy IP/CIDR rules & remote IP lists capture ALL TCP/UDP ports (e.g. voice calls)`,
			length(cap_v4) ? `    ip daddr @capture_v4 meta l4proto tcp counter ${tp_act('v4', 'tcp')} comment "breakfree: tproxy cidr v4 tcp"` : '',
			(udp && length(cap_v4)) ? `    ip daddr @capture_v4 meta l4proto udp counter ${tp_act('v4', 'udp')} comment "breakfree: tproxy cidr v4 udp"` : '',
			(ipv6 && length(cap_v6)) ? `    ip6 daddr @capture_v6 meta l4proto tcp counter ${tp_act('v6', 'tcp')} comment "breakfree: tproxy cidr v6 tcp"` : '',
			(ipv6 && udp && length(cap_v6)) ? `    ip6 daddr @capture_v6 meta l4proto udp counter ${tp_act('v6', 'udp')} comment "breakfree: tproxy cidr v6 udp"` : '',
			''
		] : []),
		`    # Real destinations on configured capture ports`,
		`    meta nfproto ipv4 meta l4proto tcp ${tcp_match ? tcp_match + ' ' : ''}counter ${tp_act('v4', 'tcp')} comment "breakfree: tproxy real v4 tcp"`,
		udp ? `    meta nfproto ipv4 meta l4proto udp ${udp_match ? udp_match + ' ' : ''}counter ${tp_act('v4', 'udp')} comment "breakfree: tproxy real v4 udp"` : '',
		ipv6 ? `    meta nfproto ipv6 meta l4proto tcp ${tcp_match ? tcp_match + ' ' : ''}counter ${tp_act('v6', 'tcp')} comment "breakfree: tproxy real v6 tcp"` : '',
		(ipv6 && udp) ? `    meta nfproto ipv6 meta l4proto udp ${udp_match ? udp_match + ' ' : ''}counter ${tp_act('v6', 'udp')} comment "breakfree: tproxy real v6 udp"` : '',
		'  }',
		'}',
		...stats_table(ifset)
	];

	return join('\n', filter(lines, (l) => l != '')) + '\n';
}

return {
	TPROXY_MARK, DIRECT_BYPASS_MARK, CORE_BYPASS_MARK, valid_port_spec,
	render_guard_sets, render_guard_forward, render_guard_table, render_minimal_guard, strict_drop_rule, render_strict_drop, render_guard_dstnat, render_server_wan, render_tproxy_table
};
