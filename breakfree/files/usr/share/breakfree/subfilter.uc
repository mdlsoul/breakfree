// Pure subscription node filtering, info-node detection, and UTF-8/Cyrillic-aware matching.
// Zero filesystem I/O so it can run safely in load_config(), subscribe.uc, and preview RPCs.

const MAX_PATTERNS = 16;
const MAX_PATTERN_LEN = 256;
const MAX_NAME_LEN = 512;

const CYR_MAP = {
	'А': 'а', 'Б': 'б', 'В': 'в', 'Г': 'г', 'Д': 'д', 'Е': 'е', 'Ё': 'ё',
	'Ж': 'ж', 'З': 'з', 'И': 'и', 'Й': 'й', 'К': 'к', 'Л': 'л', 'М': 'м',
	'Н': 'н', 'О': 'о', 'П': 'п', 'Р': 'р', 'С': 'с', 'Т': 'т', 'У': 'у',
	'Ф': 'ф', 'Х': 'х', 'Ц': 'ц', 'Ч': 'ч', 'Ш': 'ш', 'Щ': 'щ', 'Ъ': 'ъ',
	'Ы': 'ы', 'Ь': 'ь', 'Э': 'э', 'Ю': 'ю', 'Я': 'я'
};

const CYR_UPPER_KEYS = keys(CYR_MAP);
// Every uppercase Cyrillic letter starts with this byte. Not '\xd0': ucode of OpenWrt 24.10 makes two bytes of it
const CYR_LEAD_BYTE = chr(0xd0);

const BANNER_RE = /(traffic|expire|expired|remaining|days left|gb left|reset|data left|quota|трафик|остал|истека|подписк|not supported|limit reached|device limit|max devices|срок действия|баланс|тариф|обновите|update app)/;

function to_arr(v) {
	if (type(v) == 'array') return v;
	if (type(v) == 'string' && trim(v) != '') return [ v ];
	return [];
}

function fold(s) {
	if (type(s) != 'string' || s == '') return '';
	let out = lc(s);
	// load_config() folds hundreds of names per call
	if (index(out, CYR_LEAD_BYTE) < 0) return out;
	// ucode's lc() only folds ASCII; fold Cyrillic uppercase UTF-8 pairs explicitly
	for (let k in CYR_UPPER_KEYS) {
		if (index(out, k) >= 0)
			out = replace(out, k, CYR_MAP[k]);
	}
	return out;
}

function strip_ctrl(s) {
	if (type(s) != 'string') return '';
	if (!match(s, /[[:cntrl:]]/) && index(s, chr(0)) < 0) return s;
	let out = '';
	let n = length(s);
	for (let i = 0; i < n; i++) {
		let c = ord(s, i);
		if (c < 0x20 || c == 0x7f) continue;
		out += chr(c);
	}
	return out;
}

function normalize_proto(p) {
	let s = lc(trim(`${p || ''}`));
	if (s == 'ss') return 'shadowsocks';
	if (s == 'hy2') return 'hysteria2';
	if (s == 'wg') return 'wireguard';
	return s;
}

function effective_transport(node) {
	let p = normalize_proto(node?.protocol);
	if (p == 'hysteria2' || p == 'tuic') return 'quic';
	if (p == 'wireguard') return 'udp';
	let t = lc(trim(`${node?.transport || ''}`));
	if (t == '' || t == 'raw') return 'tcp';
	return t;
}

function effective_security(node) {
	let p = normalize_proto(node?.protocol);
	if (p == 'hysteria2' || p == 'tuic' || p == 'naive') return 'tls';
	if (p == 'wireguard' || p == 'shadowsocks' || p == 'socks') return 'none';
	let sec = lc(trim(`${node?.security || ''}`));
	if (sec == '') return 'none';
	return sec;
}

function is_doc_or_dummy_host(host) {
	let h = lc(trim(host));
	if (substr(h, 0, 1) == '[' && substr(h, -1) == ']')
		h = substr(h, 1, length(h) - 2);
	if (h == 'localhost' || h == '::1' || h == '0:0:0:0:0:0:0:1')
		return true;
	if (match(h, /^127\.[0-9]+\.[0-9]+\.[0-9]+$/))
		return true;
	if (h == 'example.com' || h == 'example.org' || h == 'example.net' || match(h, /\.invalid$/))
		return true;
	if (match(h, /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/) || match(h, /^2001:0?db8:/))
		return true;
	return false;
}

function has_hard_info_signal(node) {
	if (type(node) != 'object' || node == null) return true;
	let host = trim(`${node.address || ''}`);
	if (substr(host, 0, 1) == '[' && substr(host, -1) == ']')
		host = substr(host, 1, length(host) - 2);
	let lh = lc(host);
	if (lh == '' || lh == '0.0.0.0' || lh == '::' || lh == '0:0:0:0:0:0:0:0' || lh == '255.255.255.255')
		return true;
	if (index(lh, '/') >= 0)
		return true;
	let pstr = trim(`${node.port ?? ''}`);
	if (pstr != '') {
		if (!match(pstr, /^[0-9]+$/)) return true;
		let p = +pstr;
		if (p < 1 || p > 65535) return true;
	}
	else if (trim(`${node.hop_ports || ''}`) == '') {
		return true;
	}
	return false;
}

function is_info_node(node) {
	if (has_hard_info_signal(node))
		return { is_info: true, reason: 'info' };

	let soft = 0;
	let host = trim(`${node.address || ''}`);
	if (is_doc_or_dummy_host(host))
		soft++;

	let p = +(node.port ?? 0);
	if (p == 1)
		soft++;

	let uid = lc(trim(`${node.uuid || ''}`));
	if (uid == '00000000-0000-0000-0000-000000000000')
		soft++;

	// Two signals are needed and the name is the last one, so without another the name does not matter
	if (soft == 0)
		return { is_info: false, reason: null };

	let fname = fold(substr(strip_ctrl(`${node.name || ''}`), 0, MAX_NAME_LEN));
	if (fname != '' && match(fname, BANNER_RE))
		soft++;

	if (soft >= 2)
		return { is_info: true, reason: 'info' };
	return { is_info: false, reason: null };
}

function has_non_ascii_in_bracket(pat) {
	let in_class = false;
	let class_start = -1;
	let esc = false;
	let n = length(pat);
	for (let i = 0; i < n; i++) {
		let c = ord(pat, i);
		if (!in_class && esc) {
			esc = false;
			continue;
		}
		if (!in_class && c == 0x5c) { // '\' outside [...] escapes the next character
			esc = true;
			continue;
		}
		if (!in_class && c == 0x5b) { // '['
			in_class = true;
			class_start = i;
			continue;
		}
		if (in_class) {
			// In POSIX ERE (musl regcomp), '\' inside [...] is a literal character, NOT an escape.
			// Skip nested POSIX bracket expressions like [:alpha:], [.ch.], [=a=]
			if (c == 0x5b && i + 1 < n) {
				let nxt = ord(pat, i + 1);
				if (nxt == 0x3a || nxt == 0x2e || nxt == 0x3d) { // ':', '.', '='
					let j = i + 2;
					while (j + 1 < n) {
						if (ord(pat, j) >= 0x80) return true;
						if (ord(pat, j) == nxt && ord(pat, j + 1) == 0x5d) {
							i = j + 1;
							break;
						}
						j++;
					}
					continue;
				}
			}
			// A leading ']' right after '[' or '[^' is literal in POSIX ERE
			if (c == 0x5d && i > class_start + 1 && !(i == class_start + 2 && ord(pat, class_start + 1) == 0x5e)) {
				in_class = false;
				class_start = -1;
				continue;
			}
			if (c >= 0x80)
				return true;
		}
	}
	return false;
}

function has_unsafe_repetition(pat) {
	// Track arbitrary nesting of (...) groups and quantifiers to bound multiplicative expansion
	// (e.g. rejects ((a{8})){8}, (a+)+, ((a{4})){4}, a{1,200}, a++).
	let stack = [ { max_mul: 1, has_rep: false } ];
	let last_atom_mul = 1;
	let last_atom_has_rep = false;
	let last_was_quant = false;
	let in_class = false;
	let class_start = -1;
	let esc = false;
	let n = length(pat);

	for (let i = 0; i < n; i++) {
		let c = ord(pat, i);
		if (!in_class && esc) {
			esc = false;
			last_atom_mul = 1;
			last_atom_has_rep = false;
			last_was_quant = false;
			continue;
		}
		if (!in_class && c == 0x5c) { // '\' outside [...] escapes the next char; inside [...] it is literal in POSIX ERE
			esc = true;
			continue;
		}
		if (in_class) {
			if (c == 0x5b && i + 1 < n) {
				let nxt = ord(pat, i + 1);
				if (nxt == 0x3a || nxt == 0x2e || nxt == 0x3d) {
					let j = i + 2;
					while (j + 1 < n) {
						if (ord(pat, j) == nxt && ord(pat, j + 1) == 0x5d) { i = j + 1; break; }
						j++;
					}
					continue;
				}
			}
			if (c == 0x5d && i > class_start + 1 && !(i == class_start + 2 && ord(pat, class_start + 1) == 0x5e)) {
				in_class = false;
				class_start = -1;
				last_atom_mul = 1;
				last_atom_has_rep = false;
				last_was_quant = false;
			}
			continue;
		}
		if (c == 0x5b) { // '['
			in_class = true;
			class_start = i;
			continue;
		}
		if (c == 0x28) { // '('
			push(stack, { max_mul: 1, has_rep: false });
			last_atom_mul = 1;
			last_atom_has_rep = false;
			last_was_quant = false;
			continue;
		}
		if (c == 0x29) { // ')'
			if (length(stack) > 1) {
				let grp = pop(stack);
				last_atom_mul = grp.max_mul;
				last_atom_has_rep = grp.has_rep;
				let par = stack[length(stack) - 1];
				if (grp.max_mul > par.max_mul) par.max_mul = grp.max_mul;
				if (grp.has_rep) par.has_rep = true;
			}
			else {
				last_atom_mul = 1;
				last_atom_has_rep = false;
			}
			last_was_quant = false;
			continue;
		}
		// Quantifiers: *, +, ?, {m,n}
		if (c == 0x2a || c == 0x2b || c == 0x3f || c == 0x7b) {
			if (last_was_quant) return true;
			let qmul = 1;
			let is_unbounded = false;
			if (c == 0x2a || c == 0x2b) { // * or +
				qmul = 65;
				is_unbounded = true;
			}
			else if (c == 0x3f) { // ?
				qmul = 2;
			}
			else { // '{'
				let rest = substr(pat, i);
				let bm = match(rest, /^\{([0-9]*)(,([0-9]*))?\}/);
				if (bm) {
					let lo = (bm[1] != '') ? +bm[1] : 0;
					let has_comma = (bm[2] != null && bm[2] != '');
					let hi_s = (bm[3] != null) ? bm[3] : '';
					if (lo > 64) return true;
					if (has_comma && hi_s == '') {
						qmul = 65;
						is_unbounded = true;
					}
					else {
						let hi = (hi_s != '') ? +hi_s : lo;
						if (hi > 64) return true;
						qmul = (hi > 1) ? hi : 1;
					}
					i += length(bm[0]) - 1;
				}
				else {
					last_atom_mul = 1;
					last_atom_has_rep = false;
					last_was_quant = false;
					continue;
				}
			}
			if (last_atom_has_rep && (is_unbounded || (last_atom_mul * qmul) > 32))
				return true;
			let combined = last_atom_mul * qmul;
			if (combined > 65) combined = 65;
			let top = stack[length(stack) - 1];
			if (combined > top.max_mul) top.max_mul = combined;
			if (qmul > 1 || is_unbounded) top.has_rep = true;
			last_atom_mul = combined;
			last_atom_has_rep = (qmul > 1 || is_unbounded || last_atom_has_rep);
			last_was_quant = true;
			continue;
		}
		last_atom_mul = 1;
		last_atom_has_rep = false;
		last_was_quant = false;
	}
	return false;
}

function validate_regex_pattern(pat) {
	if (type(pat) != 'string')
		return { ok: false, error: 'Pattern must be a string.' };
	if (length(pat) > MAX_PATTERN_LEN)
		return { ok: false, error: `Regex pattern exceeds ${MAX_PATTERN_LEN} bytes.` };
	if (match(pat, /\\[1-9]/))
		return { ok: false, error: 'Backreferences (\\1..\\9) are not supported in POSIX ERE filters.' };
	if (match(pat, /\{[0-9]{3,}/) || has_unsafe_repetition(pat))
		return { ok: false, error: 'Unsafe or excessive regex repetition quantifier.' };
	if (has_non_ascii_in_bracket(pat))
		return { ok: false, error: 'Non-ASCII characters or emoji inside [...] character classes match bytewise; use alternation (a|b) instead.' };
	try {
		let re = regexp(fold(pat), 'i');
		return { ok: true, re };
	}
	catch (e) {
		return { ok: false, error: `Invalid regex "${pat}": ${e}` };
	}
}

function compile_pattern_list(raw_list, mode, field_name) {
	let items = filter(map(to_arr(raw_list), (x) => trim(`${x}`)), (x) => x != '');
	if (length(items) > MAX_PATTERNS)
		return { ok: false, field: field_name, error: `Too many ${field_name} patterns (max ${MAX_PATTERNS}).` };
	let compiled = [];
	for (let p in items) {
		if (length(p) > MAX_PATTERN_LEN)
			return { ok: false, field: field_name, error: `Pattern in ${field_name} exceeds ${MAX_PATTERN_LEN} bytes.` };
		if (mode == 'regex') {
			let vr = validate_regex_pattern(p);
			if (!vr.ok)
				return { ok: false, field: field_name, error: vr.error };
			push(compiled, { kind: 'regex', re: vr.re, raw: p });
		}
		else {
			push(compiled, { kind: 'text', needle: fold(p), raw: p });
		}
	}
	return { ok: true, list: compiled };
}

function compile(spec) {
	spec ??= {};
	let mode = (spec.name_match == 'regex') ? 'regex' : 'text';
	let filter_info = (spec.filter_info_nodes == null) ? true : (spec.filter_info_nodes === true || spec.filter_info_nodes == '1' || spec.filter_info_nodes === 1);

	let inc_r = compile_pattern_list(spec.include, mode, 'include');
	if (!inc_r.ok) {
		return {
			ok: false,
			field: inc_r.field,
			error: inc_r.error,
			test: () => ({ keep: false, reason: 'invalid_filter' })
		};
	}
	let exc_r = compile_pattern_list(spec.exclude, mode, 'exclude');
	if (!exc_r.ok) {
		return {
			ok: false,
			field: exc_r.field,
			error: exc_r.error,
			test: () => ({ keep: false, reason: 'invalid_filter' })
		};
	}

	let protos = {};
	let has_proto = false;
	for (let p in to_arr(spec.proto ?? spec.filter_proto)) {
		let np = normalize_proto(p);
		if (np != '') { protos[np] = true; has_proto = true; }
	}

	let transports = {};
	let has_transport = false;
	for (let t in to_arr(spec.transport ?? spec.filter_transport)) {
		let nt = lc(trim(`${t}`));
		if (nt == 'raw') nt = 'tcp';
		if (nt != '') { transports[nt] = true; has_transport = true; }
	}

	let securities = {};
	let has_security = false;
	for (let sc in to_arr(spec.security ?? spec.filter_security)) {
		let ns = lc(trim(`${sc}`));
		if (ns != '') { securities[ns] = true; has_security = true; }
	}

	let inc_list = inc_r.list;
	let exc_list = exc_r.list;

	let matches_any = (list, folded_name) => {
		for (let pat in list) {
			if (pat.kind == 'regex') {
				if (match(folded_name, pat.re)) return true;
			}
			else {
				if (index(folded_name, pat.needle) >= 0) return true;
			}
		}
		return false;
	};

	let test = (node) => {
		if (filter_info && is_info_node(node).is_info)
			return { keep: false, reason: 'info' };

		if (has_proto && !protos[normalize_proto(node?.protocol)])
			return { keep: false, reason: 'proto' };

		if (has_transport && !transports[effective_transport(node)])
			return { keep: false, reason: 'transport' };

		if (has_security && !securities[effective_security(node)])
			return { keep: false, reason: 'security' };

		if (!length(exc_list) && !length(inc_list))
			return { keep: true, reason: null };

		let folded_name = fold(substr(strip_ctrl(`${node?.name || ''}`), 0, MAX_NAME_LEN));
		if (length(exc_list) && matches_any(exc_list, folded_name))
			return { keep: false, reason: 'exclude' };

		if (length(inc_list) && !matches_any(inc_list, folded_name))
			return { keep: false, reason: 'include' };

		return { keep: true, reason: null };
	};

	return {
		ok: true,
		field: null,
		error: null,
		test
	};
}

const LIVENESS_METHODS = [ 'off', 'tcp', 'icmp', 'urltest' ];

function normalize_liveness_method(raw) {
	let s = lc(trim(`${raw ?? ''}`));
	if (s == '' || s == 'off' || s == '0' || s == 'none')
		return { ok: true, method: 'off', error: null };
	if (s in [ 'tcp', 'icmp', 'urltest' ])
		return { ok: true, method: s, error: null };
	return { ok: false, method: 'off', error: `Invalid liveness_method "${s}" (expected off, tcp, icmp, or urltest).` };
}

function is_udp_only_node(node) {
	let p = normalize_proto(node?.protocol);
	if (p in [ 'hysteria2', 'tuic', 'wireguard', 'amneziawg' ])
		return true;
	if (p == 'naive' && (node?.naive_quic == '1' || node?.naive_quic === true))
		return true;
	return false;
}

function liveness_verdict(node, method) {
	if (!method || method == 'off')
		return { keep: true, reason: null };
	let lv = node?._liveness;
	if (type(lv) != 'object' || lv == null || lv.method != method)
		return { keep: true, reason: null };
	if (lv.state == 'failed')
		return { keep: false, reason: 'liveness_failed' };
	if (lv.state == 'unsupported_core')
		return { keep: false, reason: 'liveness_unsupported' };
	return { keep: true, reason: null };
}

function node_visibility(node, comp, lv_method, explicit_refs, pre_verdict) {
	let tr = pre_verdict || ((comp && comp.ok) ? comp.test(node) : { keep: true, reason: null });
	if (!tr.keep)
		return { visible: false, protected_ref: false, dyn_eligible: false, reason: tr.reason };
	let lv = liveness_verdict(node, lv_method);
	if (!lv.keep) {
		if (explicit_refs && explicit_refs[node?.id])
			return { visible: true, protected_ref: true, dyn_eligible: false, reason: lv.reason };
		return { visible: false, protected_ref: false, dyn_eligible: false, reason: lv.reason };
	}
	return { visible: true, protected_ref: false, dyn_eligible: (node?.enabled != '0'), reason: null };
}

function collect_explicit_refs(cfg_like, all_nodes_by_id) {
	let refs = {};
	let add_dest = (d) => {
		let s = trim(`${d || ''}`);
		if (s == '' || s == 'direct' || s == 'active') return;
		if (substr(s, 0, 4) == 'bal:' || substr(s, 0, 6) == 'iface:') return;
		refs[s] = true;
	};
	for (let p in (cfg_like?.profiles || []))
		add_dest(p?.default_node);
	for (let r in (cfg_like?.rules || []))
		if (r?.enabled == '1' && r?.action == 'proxy')
			add_dest(r.node);
	for (let a in (cfg_like?.acls || []))
		if (a?.enabled != '0' && a?.action == 'proxy')
			add_dest(a.node);
	for (let s in (cfg_like?.servers || []))
		if (s?.enabled == '1' && s?.outbound_mode == 'node')
			add_dest(s.outbound_node);
	for (let b in (cfg_like?.balancers || [])) {
		if (b?.enabled == '0') continue;
		let stat = (b._static_member != null) ? b._static_member : b.member;
		for (let m in to_arr(stat))
			add_dest(m);
	}
	for (let sub in (cfg_like?.subscriptions || []))
		add_dest(sub?.fetch_via);

	let queue = keys(refs);
	if (type(all_nodes_by_id) == 'object' && all_nodes_by_id != null) {
		for (let nid, n in all_nodes_by_id) {
			if (n && n.enabled != '0' && !n._from_sub_cache && trim(`${n.detour || ''}`) != '')
				push(queue, nid);
		}
	}
	let visited = {};
	while (length(queue) > 0) {
		let cur_id = shift(queue);
		if (visited[cur_id]) continue;
		visited[cur_id] = true;
		let node = all_nodes_by_id ? all_nodes_by_id[cur_id] : null;
		let det = trim(`${node?.detour || ''}`);
		if (det != '' && !refs[det]) {
			refs[det] = true;
			push(queue, det);
		}
	}
	return refs;
}

function cache_fingerprint(nodes_arr) {
	let h1 = 0x811c9dc5;
	let h2 = 0x01000193;
	let mix = (s) => {
		let n = length(s);
		for (let i = 0; i < n; i++) {
			let c = ord(s, i);
			h1 = ((h1 ^ c) * 16777619) & 0x7fffffff;
			h2 = (((h2 << 5) - h2) ^ c) & 0x7fffffff;
		}
	};
	let arr = (type(nodes_arr) == 'array') ? nodes_arr : [];
	mix(`${length(arr)}:`);
	for (let n in arr) {
		if (type(n) != 'object' || !n) continue;
		let lv = (type(n._liveness) == 'object' && n._liveness != null)
			? `${n._liveness.method || ''}:${n._liveness.state || ''}` : '';
		mix(`${n.id || ''}|${n.enabled ?? '1'}|${lv}\n`);
	}
	return sprintf('%08x%08x', h1, h2);
}

return {
	MAX_PATTERNS,
	MAX_PATTERN_LEN,
	LIVENESS_METHODS,
	to_arr,
	fold,
	strip_ctrl,
	normalize_proto,
	effective_transport,
	effective_security,
	has_hard_info_signal,
	is_info_node,
	validate_regex_pattern,
	compile,
	normalize_liveness_method,
	is_udp_only_node,
	liveness_verdict,
	node_visibility,
	collect_explicit_refs,
	cache_fingerprint
};
